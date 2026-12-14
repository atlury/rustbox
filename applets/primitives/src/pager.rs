// SPDX-License-Identifier: GPL-3.0-or-later
//! Incremental terminal paging with bounded scrollback and literal search.
use super::{cat, options, stream, write_fd};
use alloc::{string::String, vec, vec::Vec};
use rustbox_core::{locale::LocaleKind, mcel::scan_mcel};
use rustbox_sys::primitives::{Access, Sys, Terminal};

enum Source<'a> {
    Stream(stream::Reader),
    Manual(&'a [u8]),
}
struct Document<'a> {
    input: Source<'a>,
    text: Vec<u8>,
    ends: Vec<usize>,
    carry: Vec<u8>,
    col: usize,
    width: usize,
    eof: bool,
}
impl Document<'_> {
    fn newline(&mut self) {
        self.text.push(b'\n');
        self.ends.push(self.text.len());
        self.col = 0;
    }
    fn fill(&mut self, rows: usize) -> Result<(), String> {
        let mut buf = [0; 8192];
        while !self.eof && self.ends.len() <= rows {
            let pending = self.carry.len();
            buf[..pending].copy_from_slice(&self.carry);
            let n = match &mut self.input {
                Source::Stream(input) => {
                    input.read_until(&mut buf[pending..], Terminal::stopped)?
                }
                Source::Manual(bytes) => {
                    let n = bytes.len().min(buf.len() - pending);
                    buf[pending..pending + n].copy_from_slice(&bytes[..n]);
                    *bytes = &bytes[n..];
                    n
                }
            };
            self.eof = n == 0;
            let end = n + pending;
            let mut i = 0;
            while i < end {
                let c = buf[i];
                if c == b'\n' {
                    self.newline();
                    i += 1;
                    continue;
                }
                if c >= 0xc2
                    && end - i < 4
                    && !self.eof
                    && core::str::from_utf8(&buf[i..end])
                        .is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none())
                {
                    break;
                }
                let g = scan_mcel(&buf[i..end], LocaleKind::Utf8);
                if c == b'\t' {
                    let count = 8 - self.col % 8;
                    for _ in 0..count {
                        if self.col == self.width {
                            self.newline()
                        }
                        self.text.push(b' ');
                        self.col += 1;
                    }
                } else if g.ch.is_none_or(char::is_control) {
                    // A UTF-8 C1 control denotes one character, e.g. U+0085 is M-^E.
                    let c = g.ch.map_or(c, |ch| ch as u8);
                    let size = if c < 128 {
                        2
                    } else if matches!(c, 160..=254) {
                        3
                    } else {
                        4
                    };
                    if self.col + size > self.width {
                        self.newline()
                    }
                    cat::cat_show_byte(true, c, &mut self.text);
                    self.col += size;
                } else {
                    if self.col + g.width > self.width {
                        self.newline()
                    }
                    self.text.extend(&buf[i..i + g.len]);
                    self.col += g.width;
                }
                i += g.len;
            }
            self.carry.clear();
            self.carry.extend_from_slice(&buf[i..end]);
            if self.text.len() > 16 << 20 || self.ends.len() > 1 << 20 {
                return Err("pager scrollback limit reached".into());
            }
        }
        if self.eof && self.ends.last() != Some(&self.text.len()) {
            self.newline()
        }
        Ok(())
    }
    fn search(&mut self, start: usize, needle: &[u8]) -> Result<Option<usize>, String> {
        let mut at = start;
        loop {
            self.fill(at + 1)?;
            if at + 1 >= self.ends.len() {
                return Ok(None);
            }
            if self.text[self.ends[at]..self.ends[at + 1]]
                .windows(needle.len())
                .any(|w| w == needle)
            {
                return Ok(Some(at));
            }
            at += 1;
        }
    }
}

fn pattern(tty: &Terminal) -> Result<Vec<u8>, String> {
    let mut v = Vec::new();
    loop {
        write_fd(1, b"\r\x1b[K/")?;
        write_fd(1, &v)?;
        let key = tty.key()?;
        if Terminal::stopped() {
            return Ok(Vec::new());
        }
        match key {
            b'\n' | b'\r' => return Ok(v),
            27 => return Ok(Vec::new()),
            8 | 127 => {
                v.pop();
            }
            c @ 32..=126 if v.len() < 256 => v.push(c),
            _ => (),
        }
    }
}
pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let p = options(args, &[(b'F', b"quit-if-one-screen")], false, &[])?;
    if p.info(b"less [-F] [FILE...] | more [FILE...]\nSpace next page, b back, Enter next row, g/G first/last, / search, n repeat, q quit.\n")?{return Ok(())}
    let sys = Sys::confine(Access::Env)?;
    if !sys.is_tty(1) {
        let mut files = vec![b"--".as_slice()];
        files.extend(p.operands);
        return cat::run(&files);
    }
    let mut files = p.operands;
    if files.is_empty() {
        files.push(b"-")
    }
    if sys.is_tty(0) && files.contains(&b"-".as_slice()) {
        return Err("expected piped input or a file".into());
    }
    let inputs = files
        .iter()
        .map(|s| stream::Operand::explicit(s))
        .collect::<Vec<_>>();
    let tty = Terminal::pager(&inputs)?;
    show(
        &tty,
        name == b"more",
        p.flags.contains(&b'F'),
        inputs.into_iter().map(|f| f.open().map(Source::Stream)),
    )
}
pub(super) fn manual(tty: &Terminal, bytes: &[u8]) -> Result<(), String> {
    show(
        tty,
        false,
        true,
        core::iter::once(Ok(Source::Manual(bytes))),
    )
}

fn show<'a>(
    tty: &Terminal,
    more: bool,
    one_screen: bool,
    inputs: impl Iterator<Item = Result<Source<'a>, String>>,
) -> Result<(), String> {
    let (rows, cols) = tty.size().map_err(|_| "terminal dimensions unavailable")?;
    let page = if rows == 0 {
        23
    } else {
        usize::from(rows).clamp(2, 4096) - 1
    };
    let width = if cols == 0 {
        80
    } else {
        usize::from(cols).clamp(4, 4096)
    };
    let mut needle = Vec::new();
    for input in inputs {
        let mut d = Document {
            input: input?,
            text: Vec::new(),
            ends: vec![0],
            carry: Vec::new(),
            col: 0,
            width,
            eof: false,
        };
        let mut at = 0;
        let mut absent = false;
        loop {
            d.fill(at + page)?;
            if Terminal::stopped() {
                return Ok(());
            }
            let count = d.ends.len() - 1;
            if count == 0 {
                break;
            }
            at = at.min(count - 1);
            let end = (at + page).min(count);
            let last = d.eof && end == count;
            let auto = last && (more || at == 0 && one_screen);
            if !auto {
                write_fd(1, b"\x1b[H\x1b[2J")?
            }
            write_fd(1, &d.text[d.ends[at]..d.ends[end]])?;
            if auto {
                break;
            }
            write_fd(
                1,
                if absent {
                    b"Pattern not found"
                } else if last {
                    b"(END)"
                } else {
                    b"--More--"
                },
            )?;
            let key = tty.key()?;
            write_fd(1, b"\r\x1b[K")?;
            absent = false;
            match key {
                b'q' | b'Q' => return Ok(()),
                b' ' | b'f' if last => break,
                b' ' | b'f' => at = end,
                b'b' => at = at.saturating_sub(page),
                b'g' => at = 0,
                b'G' => {
                    d.fill(usize::MAX)?;
                    at = (d.ends.len() - 1).saturating_sub(page)
                }
                b'j' | b'\n' | b'\r' if !last => at += 1,
                b'k' => at = at.saturating_sub(1),
                b'/' | b'n' => {
                    if key == b'/' {
                        needle = pattern(tty)?
                    }
                    if !needle.is_empty() {
                        if let Some(line) = d.search(at + 1, &needle)? {
                            at = line
                        } else {
                            absent = true
                        }
                    }
                }
                _ => (),
            }
        }
    }
    Ok(())
}
