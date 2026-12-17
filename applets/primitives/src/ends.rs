// SPDX-License-Identifier: GPL-3.0-or-later
use rustbox_sys::primitives::{Access, Sys};
use super::{options, stream, write_fd};
use alloc::{boxed::Box, collections::VecDeque, string::String};

fn count(raw: &[u8]) -> Result<usize, String> {
    let end = raw
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(raw.len());
    if end == 0 {
        return Err("missing count".into());
    }
    let mut value = 0usize;
    for b in &raw[..end] {
        value = value.saturating_mul(10).saturating_add((b - b'0') as usize);
    }
    let multiplier = match &raw[end..] {
        b"" => 1,
        b"b" => 512,
        [unit, rest @ ..] => {
            let exp = b"KMGTPEZYRQ"
                .iter()
                .position(|&u| u == unit.to_ascii_uppercase())
                .filter(|_| unit.is_ascii_uppercase() || matches!(unit, b'k' | b'm'))
                .ok_or("invalid count suffix")?;
            let base: usize = match rest {
                b"" | b"iB" => 1024,
                b"B" => 1000,
                _ => return Err("invalid count suffix".into()),
            };
            base.saturating_pow(exp as u32 + 1)
        }
    };
    Ok(value.saturating_mul(multiplier))
}

// Copy or skip the first N units. Preserve read-ahead on shared seekable stdin.
fn prefix(
    reader: &stream::Reader,
    mut n: usize,
    delim: Option<u8>,
    skip: bool,
) -> Result<(), String> {
    let mut buf = [0; 16384];
    while n > 0 || skip {
        let want = if delim.is_none() && !skip {
            n.min(buf.len())
        } else {
            buf.len()
        };
        let len = reader.read(&mut buf[..want])?;
        if len == 0 {
            break;
        }
        let bytes = &buf[..len];
        let mut used = n.min(len);
        if let Some(delim) = delim {
            used = 0;
            while used < len && n > 0 {
                if bytes[used] == delim {
                    n -= 1;
                }
                used += 1;
            }
        } else {
            n -= used;
        }
        if skip {
            write_fd(1, &bytes[used..])?;
        } else {
            write_fd(1, &bytes[..used])?;
            if used < len {
                reader.rewind_stdin(len - used);
            }
        }
    }
    Ok(())
}

// Search each block once. The final byte belongs to the last record even
// when it is a separator, so it never starts another record.
struct Backward<'a> {
    reader: &'a stream::Reader,
    buf: &'a mut [u8],
    offset: u64,
    pos: usize,
    end: usize,
}

impl<'a> Backward<'a> {
    fn new(reader: &'a stream::Reader, buf: &'a mut [u8], size: u64) -> Self {
        Self { reader, buf, offset: size, pos: 0, end: 0 }
    }

    fn previous(&mut self, sep: u8) -> Result<u64, String> {
        loop {
            if let Some(i) = rustbox_sedes::bytes::memrchr(sep, &self.buf[..self.pos]) {
                self.pos = i;
                return Ok(self.offset + i as u64 + 1);
            }
            if self.offset == 0 {
                return Ok(0);
            }
            let len = self.offset.min(self.buf.len() as u64) as usize;
            self.offset -= len as u64;
            if self.reader.read_at(self.offset, &mut self.buf[..len])? != len {
                return Err("short read".into());
            }
            self.pos = len - usize::from(self.end == 0);
            self.end = len;
        }
    }
}

fn stream_range(reader: &stream::Reader, mut off: u64, end: u64, buf: &mut [u8]) -> Result<(), String> {
    while off < end {
        let len = (end - off).min(buf.len() as u64) as usize;
        if reader.read_at(off, &mut buf[..len])? != len {
            return Err("short read".into());
        }
        write_fd(1, &buf[..len])?;
        off += len as u64;
    }
    Ok(())
}

pub(crate) fn tac(reader: &stream::Reader, size: u64, sep: u8) -> Result<(), String> {
    let mut buf = Box::new([0; 65536]);
    let mut scan = Backward::new(reader, &mut buf[..], size);
    let mut out = Box::new([0; 65536]);
    let mut used = 0;
    let mut end = size;
    while end > 0 {
        let start = scan.previous(sep)?;
        let block_end = scan.offset + scan.end as u64;
        let lo = (start - scan.offset) as usize;
        let hi = (end.min(block_end) - scan.offset) as usize;
        if used + hi - lo > out.len() {
            write_fd(1, &out[..used])?;
            used = 0;
        }
        out[used..used + hi - lo].copy_from_slice(&scan.buf[lo..hi]);
        used += hi - lo;
        // Stream the remainder of a record crossing blocks in bounded space.
        if end > block_end {
            write_fd(1, &out[..used])?;
            used = 0;
            stream_range(reader, block_end, end, &mut out[..])?;
        }
        end = start;
    }
    write_fd(1, &out[..used])
}

// Retain the last N units in a sliding buffer. For records, an unterminated
// final record counts once; a delimiter at EOF does not start another record.
fn suffix(
    reader: &stream::Reader,
    limit: usize,
    delim: Option<u8>,
    emit_old: bool,
    follow: Option<&Sys>,
) -> Result<(), String> {
    if limit == 0 && follow.is_none() {
        return if emit_old {
            prefix(reader, 0, None, true)
        } else {
            Ok(())
        };
    }
    let mut buf = Box::new([0u8; 65536]);
    let regular = reader.regular_size_and_blocks();
    if follow.is_some() && regular.is_none() {
        return Err("cannot follow this input".into());
    }
    if !emit_old && let Some((mut size, blocks)) = regular
        && (follow.is_some() || size > 65536 && blocks > 0)
    {
        let mut start = size;
        if let Some(d) = delim {
            let mut scan = Backward::new(reader, &mut buf[..], size);
            for _ in 0..limit {
                start = scan.previous(d)?;
                if start == 0 {
                    break;
                }
            }
        } else {
            start = size.saturating_sub(limit as u64);
        }
        // Keep the observed EOF as the cursor. A rename cannot redirect this reader.
        loop {
            stream_range(reader, start, size, &mut buf[..])?;
            let Some(sys) = follow else { return Ok(()) };
            sys.nanosleep(1, 0).map_err(|_| "cannot wait for data")?;
            let (next, _) = reader.regular_size_and_blocks().ok_or("cannot stat input")?;
            start = if next < size {
                write_fd(2, b"tail: file truncated\n")?;
                0
            } else {
                size
            };
            size = next;
        }
    }
    let mut pending = VecDeque::new();
    let mut units = 0usize;
    let mut at_start = true;
    loop {
        let len = reader.read(&mut buf[..])?;
        if len == 0 {
            break;
        }
        pending
            .try_reserve(len)
            .map_err(|_| "input exceeds available memory")?;
        pending.extend(&buf[..len]);
        let release = if let Some(delim) = delim {
            for &byte in &buf[..len] {
                if at_start {
                    units += 1;
                }
                at_start = byte == delim;
            }
            let mut release = 0;
            if units > limit {
                for &byte in &pending {
                    release += 1;
                    if byte == delim {
                        units -= 1;
                        if units == limit {
                            break;
                        }
                    }
                }
            }
            release
        } else {
            pending.len().saturating_sub(limit)
        };
        if emit_old {
            write_front(&pending, release)?;
        }
        pending.drain(..release);
    }
    if !emit_old {
        write_front(&pending, pending.len())?;
    }
    Ok(())
}

fn write_front(bytes: &VecDeque<u8>, len: usize) -> Result<(), String> {
    let (a, b) = bytes.as_slices();
    let first = len.min(a.len());
    write_fd(1, &a[..first])?;
    write_fd(1, &b[..len - first])
}

pub(super) fn run(name: &[u8], mut args: &[&[u8]]) -> Result<(), String> {
    let head = name == b"head";
    let mut n = 10;
    let mut special = false;
    let mut records = true;
    if let Some(first) = args.first().and_then(|a| a.strip_prefix(b"-"))
        && !first.is_empty()
        && first.iter().all(u8::is_ascii_digit)
    {
        n = count(first)?;
        args = &args[1..];
    }
    let mut opt = options(
        args,
        &[
            (b'n', b"lines"),
            (b'c', b"bytes"),
            (b'q', b"quiet"),
            (b'q', b"silent"),
            (b'v', b"verbose"),
            (b'z', b"zero-terminated"),
            (b'f', b"follow"),
        ],
        false,
        b"nc",
    )?;
    if opt.info(if head {
        b"Usage: head [-qvz] [-n LINES | -c BYTES] [FILE...]\n"
    } else {
        b"Usage: tail [-qvz] [-n LINES | -c BYTES] [FILE...]\n  -f, --follow  follow one named regular file by descriptor (end counts only)\n"
    })? {
        return Ok(());
    }
    for &(key, raw) in &opt.values {
        records = key == b'n';
        special = raw.starts_with(if head { b"-" } else { b"+" });
        n = count(
            raw.strip_prefix(b"+")
                .or_else(|| raw.strip_prefix(b"-"))
                .unwrap_or(raw),
        )?;
        if !head && special {
            n = n.saturating_sub(1);
        }
    }
    let follow = if opt.flags.contains(&b'f') {
        if head || special || opt.operands.len() != 1 || opt.operands[0] == b"-" {
            return Err("-f requires tail with one regular file and an end count".into());
        }
        Some(Sys::confine(Access::Env)?)
    } else {
        None
    };
    let delim = records.then_some(if opt.flags.contains(&b'z') { 0 } else { b'\n' });
    let header = opt
        .flags
        .iter()
        .rev()
        .find(|&&f| matches!(f, b'q' | b'v'))
        .map_or(opt.operands.len() > 1, |&f| f == b'v');
    if opt.operands.is_empty() {
        opt.operands.push(b"-");
    }
    let files = if follow.is_some() {
        let files = stream::samples(&opt.operands)?;
        if files[0].regular_size()?.is_none() {
            return Err("can only follow a regular file".into());
        }
        files
    } else {
        stream::confine(&opt.operands)?
    };
    let mut failed = false;
    let mut prior = false;
    for (path, file) in opt.operands.iter().zip(files) {
        let reader = match super::filter_input(&file) {
            Ok(r) => r,
            Err(e) => {
                for b in [name, b": ", path, b": ", e.as_bytes(), b"\n"] {
                    write_fd(2, b)?;
                }
                failed = true;
                continue;
            }
        };
        if header {
            if prior {
                write_fd(1, b"\n")?;
            }
            let label = if *path == b"-" {
                b"standard input"
            } else {
                *path
            };
            for b in [
                b"==> ".as_slice(),
                &rustbox_core::quote::quote_shell_escape_colon(label, rustbox_core::locale::LocaleKind::Posix),
                b" <==\n",
            ] {
                write_fd(1, b)?;
            }
            prior = true;
        }
        if head != special {
            prefix(&reader, n, delim, !head)?;
        } else {
            suffix(&reader, n, delim, head, follow.as_ref())?;
        }
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}
