// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{boxed::Box, format, string::String, vec::Vec};

fn count_newlines_swar(bytes: &[u8]) -> u64 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const NL: u64 = 0x0a0a_0a0a_0a0a_0a0a;
    let mut count = 0u64;
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let w = u64::from_ne_bytes(chunk.try_into().unwrap()) ^ NL;
        let hits = w.wrapping_sub(LO) & !w & HI;
        count += u64::from(hits.count_ones());
    }
    for &b in chunks.remainder() {
        count += u64::from(b == b'\n');
    }
    count
}

#[derive(Default)]
struct Counts {
    lines: u64,
    words: u64,
    bytes: u64,
    longest: u64,
}
impl Counts {
    fn read(reader: stream::Reader, flags: &[u8]) -> Result<Self, String> {
        let mut c = Counts::default();
        let scan = flags.iter().any(|k| b"wlL".contains(k));
        if !scan
            && let Some((sz, blocks)) = reader.regular_size_and_blocks()
            && sz > 0
            && blocks > 0
        {
            c.bytes = sz;
            return Ok(c);
        }
        let lines_only = scan && !flags.contains(&b'w') && !flags.contains(&b'L');
        let mut inside = false;
        let mut col = 0;
        let mut buf = Box::new([0u8; 65536]);
        let width = flags.contains(&b'L');
        loop {
            let n = reader.read(&mut buf[..])?;
            if n == 0 {
                break;
            }
            c.bytes += n as u64;
            if !scan {
                continue;
            }
            if lines_only {
                c.lines += count_newlines_swar(&buf[..n]);
                continue;
            }
            for &b in &buf[..n] {
                c.lines += u64::from(b == b'\n');
                let word = !matches!(b, 9..=13 | b' ');
                c.words += u64::from(!inside && word);
                inside = word;
                if width {
                    match b {
                        b'\t' => col += 8 - col % 8,
                        b'\n' | b'\r' | 12 => {
                            c.longest = c.longest.max(col);
                            col = 0;
                        }
                        32..=126 => col += 1,
                        _ => {}
                    }
                }
            }
        }
        c.longest = c.longest.max(col);
        Ok(c)
    }

    fn print(&self, flags: &[u8], width: usize, name: Option<&[u8]>) -> Result<(), String> {
        let mut out = Vec::new();
        for (flag, value) in
            b"lwmcL"
                .iter()
                .zip([self.lines, self.words, self.bytes, self.bytes, self.longest])
        {
            if flags.contains(flag) {
                if !out.is_empty() {
                    out.push(b' ');
                }
                out.extend_from_slice(format!("{value:width$}").as_bytes());
            }
        }
        if let Some(name) = name {
            out.push(b' ');
            out.extend_from_slice(name);
        }
        out.push(b'\n');
        write_fd(1, &out)
    }
}

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut opt = options(
        args,
        &[
            (b'l', b"lines"),
            (b'w', b"words"),
            (b'm', b"chars"),
            (b'c', b"bytes"),
            (b'L', b"max-line-length"),
            (128, b"total"),
        ],
        false,
        &[128],
    )?;
    if opt.info(b"wc [-lwmcL] [--total=auto|always|only|never] [FILE...]\n")? {
        return Ok(());
    }
    if !opt.flags.iter().any(|k| b"lwmcL".contains(k)) {
        opt.flags.extend_from_slice(b"lwc");
    }
    let mode = opt.values.last().map_or(b"auto".as_slice(), |(_, v)| *v);
    if !matches!(mode, b"auto" | b"always" | b"only" | b"never") {
        return Err("wc: invalid total mode".into());
    }
    let implicit = opt.operands.is_empty();
    if implicit {
        opt.operands.push(b"-");
    }
    let files = stream::confine(&opt.operands)?;
    let mut width = 1;
    if mode != b"only"
        && (files.len() > 1 || b"lwmcL".iter().filter(|k| opt.flags.contains(k)).count() > 1)
    {
        let mut size = 0u64;
        for file in &files {
            match file.regular_size() {
                Ok(Some(n)) => size = size.saturating_add(n),
                Ok(None) => width = 7,
                Err(_) => {}
            }
        }
        width = width.max(size.checked_ilog10().unwrap_or(0) as usize + 1);
    }
    let mut total = Counts::default();
    let mut failed = false;
    for (&path, file) in opt.operands.iter().zip(&files) {
        match file.open().and_then(|r| Counts::read(r, &opt.flags)) {
            Ok(c) => {
                if mode != b"only" {
                    c.print(&opt.flags, width, (!implicit).then_some(path))?;
                }
                total.bytes = total
                    .bytes
                    .checked_add(c.bytes)
                    .ok_or("wc: total overflow")?;
                total.words = total
                    .words
                    .checked_add(c.words)
                    .ok_or("wc: total overflow")?;
                total.lines = total
                    .lines
                    .checked_add(c.lines)
                    .ok_or("wc: total overflow")?;
                total.longest = total.longest.max(c.longest);
            }
            Err(e) => {
                for b in [b"wc: ".as_slice(), path, b": ", e.as_bytes(), b"\n"] {
                    write_fd(2, b)?;
                }
                failed = true;
            }
        }
    }
    if mode == b"only" || mode == b"always" || (mode == b"auto" && files.len() > 1) {
        total.print(&opt.flags, width, (mode != b"only").then_some(b"total"))?;
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}
