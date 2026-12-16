//! Single-file, byte-oriented line editor. Addresses are one-based.
use alloc::{format, rc::Rc, string::String, vec::Vec};
use rustbox_sys::{rewrite::Editor, stream, write_fd};

const LIMIT: usize = 16 << 20;
const LINES: usize = 1 << 18;
type Rows = Vec<Rc<[u8]>>;

#[derive(Default)]
struct Input {
    buf: Vec<u8>,
    off: usize,
}
impl Input {
    fn line(&mut self) -> Result<Option<Vec<u8>>, String> {
        let mut row = Vec::new();
        loop {
            if self.off == self.buf.len() {
                self.buf.resize(8192, 0);
                let n = stream::Reader::stdin().read(&mut self.buf)?;
                self.buf.truncate(n);
                self.off = 0;
                if n == 0 {
                    return if row.is_empty() {
                        Ok(None)
                    } else {
                        Err("incomplete command".into())
                    };
                }
            }
            let part = &self.buf[self.off..];
            let n = rustbox_sedes::bytes::memchr(b'\n', part).unwrap_or(part.len());
            if row.len() + n > LIMIT {
                return Err("line too long".into());
            }
            row.extend_from_slice(&part[..n]);
            self.off += n;
            if n < part.len() {
                self.off += 1;
                return Ok(Some(row));
            }
        }
    }
}

fn address(s: &mut &[u8], dot: usize, end: usize) -> Result<Option<usize>, String> {
    let (v, n) = match s.first() {
        Some(b'.') => (dot, 1),
        Some(b'$') => (end, 1),
        Some(b'0'..=b'9') => {
            let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
            (
                core::str::from_utf8(&s[..n])
                    .ok()
                    .and_then(|d| d.parse().ok())
                    .ok_or("invalid address")?,
                n,
            )
        }
        _ => return Ok(None),
    };
    if v > end {
        return Err("address out of range".into());
    }
    *s = &s[n..];
    Ok(Some(v))
}

#[derive(Clone, Default)]
struct Buffer {
    rows: Rows,
    dot: usize,
    dirty: bool,
    incomplete: bool,
}
impl Buffer {
    fn print(&self, start: usize, number: bool) -> Result<(), String> {
        for i in start..=self.dot {
            if number {
                write_fd(1, format!("{i}\t").as_bytes())?
            }
            write_fd(1, &self.rows[i - 1])?;
            write_fd(1, b"\n")?;
        }
        Ok(())
    }
    fn change(
        &mut self,
        start: usize,
        end: usize,
        cmd: &[u8],
        input: &mut Input,
    ) -> Result<bool, String> {
        let len = self.rows.len();
        match cmd {
            b"d" | b"c" | b"a" | b"i" => {
                let from = if cmd == b"a" { end } else { start - 1 };
                let to = if cmd == b"i" { from } else { end };
                let mut insert = Rows::new();
                let mut bytes = 0;
                if cmd != b"d" {
                    loop {
                        let row = input.line()?.ok_or("incomplete input")?;
                        if row == b"." {
                            break;
                        }
                        bytes += row.len() + 1;
                        if bytes > LIMIT || insert.len() == LINES {
                            return Err("input too large".into());
                        }
                        insert.push(Rc::from(row));
                    }
                }
                if from == to && insert.is_empty() {
                    self.dot = if cmd == b"i" { start.min(len) } else { end };
                    return Ok(false);
                }
                if to == len {
                    self.incomplete = false
                }
                self.dot = from + insert.len() + usize::from(insert.is_empty() && to < len);
                self.rows.splice(from..to, insert);
            }
            b"j" => {
                let total: usize = self.rows[start - 1..end].iter().map(|r| r.len()).sum();
                let mut row = Vec::with_capacity(total);
                for r in &self.rows[start - 1..end] {
                    row.extend_from_slice(r);
                }
                self.rows.splice(start - 1..end, [Rc::from(row)]);
                self.dot = start;
            }
            [b's', ..] => {
                let mut owned: Vec<Vec<u8>> =
                    self.rows[start - 1..end].iter().map(|r| r.to_vec()).collect();
                let (last, print) = super::exec::replace(&mut owned, cmd)?;
                for (dst, src) in self.rows[start - 1..end].iter_mut().zip(owned) {
                    *dst = Rc::from(src);
                }
                self.dot = start + last;
                if print {
                    self.print(self.dot, false)?
                }
            }
            _ => return Err("unsupported command".into()),
        }
        if self.rows.len() > LINES || self.rows.iter().map(|r| r.len() + 1).sum::<usize>() > LIMIT {
            return Err("buffer too large".into());
        }
        self.dirty = true;
        Ok(true)
    }
}

pub fn edit(args: &[&[u8]]) -> Result<(), String> {
    let quiet = args.first() == Some(&b"-s".as_slice());
    let args = &args[usize::from(quiet)..];
    let escaped = args.first() == Some(&b"--".as_slice());
    let args = &args[usize::from(escaped)..];
    let count = |n: usize| {
        if quiet {
            Ok(())
        } else {
            write_fd(1, format!("{n}\n").as_bytes())
        }
    };
    let mut buf = Buffer::default();
    let mut file = match args {
        [] => {
            stream::confine(&[])?;
            None
        }
        [path] if escaped || !path.starts_with(b"-") => {
            let (f, data) = Editor::open(path)?;
            if !data.is_empty() {
                buf.incomplete = !data.ends_with(b"\n");
                for row in data
                    .strip_suffix(b"\n")
                    .unwrap_or(&data)
                    .split(|&c| c == b'\n')
                {
                    if buf.rows.len() == LINES {
                        return Err("too many lines".into());
                    }
                    buf.rows.push(Rc::from(row));
                }
            }
            buf.dot = buf.rows.len();
            count(data.len())?;
            Some(f)
        }
        _ => return Err("usage: ed [-s] [file]".into()),
    };
    let mut input = Input::default();
    let mut undo: Option<Buffer> = None;
    loop {
        let line = input.line()?;
        let mut cmd = line.as_deref().unwrap_or(b"q");
        let len = buf.rows.len();
        let first = address(&mut cmd, buf.dot, len)?;
        let range = cmd.starts_with(b",") || (first.is_none() && cmd.starts_with(b"%"));
        let (start, end) = if range {
            cmd = &cmd[1..];
            (
                first.unwrap_or(1),
                address(&mut cmd, buf.dot, len)?.unwrap_or(len),
            )
        } else if first.is_none() && cmd == b"j" {
            (buf.dot, buf.dot + 1)
        } else if first.is_none() && cmd.is_empty() {
            (buf.dot + 1, buf.dot + 1)
        } else {
            let i = first.unwrap_or(buf.dot);
            (i, i)
        };
        if first.is_none() && !range {
            match cmd {
                b"Q" => return Ok(()),
                b"q" => {
                    return if buf.dirty {
                        write_fd(1, b"?\n")?;
                        Err("unsaved changes".into())
                    } else {
                        Ok(())
                    };
                }
                b"w" | b"wq" => {
                    let mut data = Vec::new();
                    for row in &buf.rows {
                        data.extend_from_slice(row);
                        data.push(b'\n')
                    }
                    if buf.incomplete {
                        data.pop();
                    }
                    file.as_mut().ok_or("no filename")?.save(&data)?;
                    count(data.len())?;
                    buf.dirty = false;
                    if let Some(old) = &mut undo {
                        old.dirty = true
                    }
                    if cmd == b"wq" {
                        return Ok(());
                    }
                    continue;
                }
                b"u" => {
                    core::mem::swap(&mut buf, undo.as_mut().ok_or("nothing to undo")?);
                    continue;
                }
                _ => {}
            }
        }
        if cmd == b"=" {
            let n = if first.is_none() && !range { len } else { end };
            write_fd(1, format!("{n}\n").as_bytes())?;
            continue;
        }
        // Single-address commands use only the last address.
        let (start, end) = match cmd {
            b"a" | b"i" => (end, end),
            b"c" => (start.max(1), end.max(1)),
            _ => (start, end),
        };
        if start > end || end > len || start == 0 && !matches!(cmd, b"a" | b"i") {
            return Err("invalid range".into());
        }
        match cmd {
            b"j" if start == end => continue,
            b"p" | b"n" | b"" => {
                buf.dot = end;
                buf.print(start, cmd == b"n")?
            }
            _ => {
                let old = buf.clone();
                if buf.change(start.max(1), end, cmd, &mut input)? {
                    undo = Some(old)
                }
            }
        }
    }
}
