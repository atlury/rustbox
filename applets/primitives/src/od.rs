// SPDX-License-Identifier: GPL-3.0-or-later
use super::{filter_input, parse_options, stream, write_fd};
use alloc::{string::String, vec::Vec};
const CHAR_NAME: [&[u8]; 33] = [
    b"nul", b"soh", b"stx", b"etx", b"eot", b"enq", b"ack", b"bel", b"bs", b"ht", b"nl", b"vt",
    b"ff", b"cr", b"so", b"si", b"dle", b"dc1", b"dc2", b"dc3", b"dc4", b"nak", b"syn", b"etb",
    b"can", b"em", b"sub", b"esc", b"fs", b"gs", b"rs", b"us", b"sp",
];
#[derive(Clone, Copy)]
struct Format {
    code: u8,
    size: usize,
    width: usize,
    trailer: bool,
}
fn formats(mut s: &[u8], out: &mut Vec<Format>) -> Result<(), String> {
    if s.is_empty() {
        return Err("od: missing type".into());
    }
    while let Some((&code, rest)) = s.split_first() {
        s = rest;
        let size: usize = match code {
            b'a' | b'c' => 1,
            b'd' | b'o' | b'u' | b'x' => {
                let n = s
                    .iter()
                    .position(|b| !b.is_ascii_digit())
                    .unwrap_or(s.len());
                if n > 0 {
                    let value = core::str::from_utf8(&s[..n])
                        .unwrap()
                        .parse()
                        .map_err(|_| "od: invalid datum size")?;
                    s = &s[n..];
                    value
                } else if let Some((&letter, rest)) =
                    s.split_first().filter(|(b, _)| b"CSIL".contains(b))
                {
                    s = rest;
                    match letter {
                        b'C' => 1,
                        b'S' => 2,
                        b'I' => 4,
                        _ => 8,
                    }
                } else {
                    4
                }
            }
            _ => return Err("od: unsupported display type".into()),
        };
        if !matches!(size, 1 | 2 | 4 | 8) {
            return Err("od: unsupported datum size".into());
        }
        let width = match code {
            b'a' | b'c' => 3,
            b'x' => 2 * size,
            b'o' => (8 * size).div_ceil(3),
            b'u' => [3, 5, 10, 20][size.trailing_zeros() as usize],
            _ => [4, 6, 11, 20][size.trailing_zeros() as usize],
        };
        let trailer = s.starts_with(b"z");
        if trailer {
            s = &s[1..];
        }
        out.push(Format {
            code,
            size,
            width,
            trailer,
        });
    }
    Ok(())
}

pub(super) fn size(s: &[u8]) -> Result<u64, String> {
    let (radix, text) = if let Some(t) = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")) {
        (16u64, t)
    } else if s.starts_with(b"0") {
        (8, s)
    } else {
        (10, s)
    };
    let mut n = 0u64;
    let mut end = 0;
    while let Some(digit) = text
        .get(end)
        .and_then(|b| (*b as char).to_digit(radix as u32))
    {
        n = n
            .checked_mul(radix)
            .and_then(|v| v.checked_add(digit as u64))
            .ok_or("od: count overflow")?;
        end += 1;
    }
    if end == 0 {
        return Err("od: invalid count".into());
    }
    let factor = match &text[end..] {
        b"" | b"c" => 1,
        b"b" => 512,
        b"k" | b"K" | b"KiB" => 1024,
        b"kB" | b"KB" => 1000,
        b"m" | b"M" | b"MiB" => 1 << 20,
        b"MB" => 1000000,
        b"g" | b"G" | b"GiB" => 1 << 30,
        b"GB" => 1000000000,
        _ => return Err("od: invalid count suffix".into()),
    };
    n.checked_mul(factor)
        .ok_or_else(|| "od: count overflow".into())
}
#[inline]
pub(super) fn fmt_u64_stack(
    mut val: u64,
    base: u64,
    min_digits: usize,
    buf: &mut [u8; 24],
) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pos = 24usize;
    if val == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while val != 0 {
            pos -= 1;
            buf[pos] = HEX[(val % base) as usize];
            val /= base;
        }
    }
    while 24 - pos < min_digits {
        pos -= 1;
        buf[pos] = b'0';
    }
    &buf[pos..]
}

fn push_address(out: &mut Vec<u8>, radix: u8, offset: u64) {
    let mut stack = [0u8; 24];
    let s = match radix {
        b'd' => fmt_u64_stack(offset, 10, 7, &mut stack),
        b'x' => fmt_u64_stack(offset, 16, 6, &mut stack),
        b'o' => fmt_u64_stack(offset, 8, 7, &mut stack),
        _ => return,
    };
    out.extend_from_slice(s);
}

impl Format {
    #[inline]
    fn render_stack<'a>(&self, data: &[u8], big: bool, stack: &'a mut [u8; 24]) -> &'a [u8] {
        let b = data[0];
        if self.code == b'a' {
            return match b & 127 {
                v @ 0..=32 => CHAR_NAME[v as usize],
                127 => b"del",
                v => {
                    stack[0] = v;
                    &stack[..1]
                }
            };
        }
        if self.code == b'c' {
            return match b {
                0 => b"\\0",
                7..=13 => {
                    stack[0] = b'\\';
                    stack[1] = b"abtnvfr"[(b - 7) as usize];
                    &stack[..2]
                }
                32..=126 => {
                    stack[0] = b;
                    &stack[..1]
                }
                _ => fmt_u64_stack(u64::from(b), 8, 3, stack),
            };
        }
        let mut n = 0u64;
        for (i, &byte) in data.iter().enumerate() {
            let pos = if big { self.size - 1 - i } else { i };
            n |= u64::from(byte) << (pos * 8);
        }
        match self.code {
            b'x' => fmt_u64_stack(n, 16, self.width, stack),
            b'o' => fmt_u64_stack(n, 8, self.width, stack),
            b'u' => fmt_u64_stack(n, 10, 1, stack),
            _ => {
                let shift = 64 - self.size * 8;
                let signed = ((n << shift) as i64) >> shift;
                if signed < 0 {
                    let digits = fmt_u64_stack(signed.unsigned_abs(), 10, 1, stack);
                    let len = digits.len();
                    let start = 24 - len - 1;
                    stack[start] = b'-';
                    &stack[start..]
                } else {
                    fmt_u64_stack(signed as u64, 10, 1, stack)
                }
            }
        }
    }
}
struct Display {
    formats: Vec<Format>,
    width: usize,
    radix: u8,
    big: bool,
    verbose: bool,
    offset: u64,
    previous: Vec<u8>,
    star: bool,
    out: Vec<u8>,
}
impl Display {
    fn flush(&mut self) -> Result<(), String> {
        if !self.out.is_empty() {
            write_fd(1, &self.out)?;
            self.out.clear();
        }
        Ok(())
    }
    fn block(&mut self, data: &[u8]) -> Result<(), String> {
        let start = self.offset;
        self.offset = self
            .offset
            .checked_add(data.len() as u64)
            .ok_or("od: offset overflow")?;
        if !self.verbose && data.len() == self.width && data == self.previous {
            if !self.star {
                self.out.extend_from_slice(b"*\n");
                if self.out.len() >= 32768 {
                    self.flush()?;
                }
                self.star = true;
            }
            return Ok(());
        }
        self.star = false;
        if !self.verbose && data.len() == self.width {
            self.previous.clear();
            self.previous.extend_from_slice(data);
        }
        let max = self
            .formats
            .iter()
            .map(|f| (self.width / f.size) * (f.width + 1))
            .max()
            .unwrap();
        let mut stack = [0u8; 24];
        for (i, f) in self.formats.iter().enumerate() {
            if i == 0 {
                push_address(&mut self.out, self.radix, start);
            } else {
                self.out.resize(
                    self.out.len()
                        + match self.radix {
                            b'n' => 0,
                            b'x' => 6,
                            _ => 7,
                        },
                    b' ',
                );
            }
            let fields = self.width / f.size;
            let total = max - fields * f.width;
            let pad = |n: usize| ((total as u128 * n as u128) / fields as u128) as usize;
            for (j, bytes) in data.chunks(f.size).enumerate() {
                let field = f.render_stack(bytes, self.big, &mut stack);
                let w = f.width + pad(fields - j) - pad(fields - j - 1);
                self.out.resize(self.out.len() + w - field.len(), b' ');
                self.out.extend_from_slice(field);
            }
            if f.trailer {
                let blank = (self.width - data.len()) / f.size;
                self.out
                    .resize(self.out.len() + blank * f.width + pad(blank), b' ');
                self.out.extend_from_slice(b"  >");
                self.out.extend(
                    data.iter()
                        .map(|&b| if (32..=126).contains(&b) { b } else { b'.' }),
                );
                self.out.push(b'<');
            }
            self.out.push(b'\n');
        }
        if self.out.len() >= 32768 {
            self.flush()?;
        }
        Ok(())
    }
}
pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    const ENDIAN: u8 = 128;
    let mut opt = parse_options(
        args,
        &[
            (b'A', b"address-radix"),
            (b'N', b"read-bytes"),
            (b'j', b"skip-bytes"),
            (b't', b"format"),
            (b'w', b"width"),
            (b'v', b"output-duplicates"),
            (ENDIAN, b"endian"),
            (b'a', b""),
            (b'b', b""),
            (b'c', b""),
            (b'd', b""),
            (b'h', b""),
            (b'H', b""),
            (b'i', b""),
            (b'l', b""),
            (b'L', b""),
            (b'o', b""),
            (b's', b""),
            (b'x', b""),
        ],
        false,
        &[b'A', b'N', b'j', b't', ENDIAN],
        b"w",
        b"w",
    )?;
    if opt.info(
        b"od [-abcdhHilLosvx] [-A doxn] [-j SKIP] [-N BYTES] [-t TYPE] [-w[WIDTH]] [FILE...]\n",
    )? {
        return Ok(());
    }
    let mut types = Vec::new();
    let mut specs = opt
        .values
        .iter()
        .filter(|(k, _)| *k == b't')
        .map(|(_, v)| *v);
    for &flag in &opt.flags {
        let spec: &[u8] = match flag {
            b'a' => b"a",
            b'b' => b"o1",
            b'c' => b"c",
            b'd' => b"u2",
            b'h' | b'x' => b"x2",
            b'H' => b"x4",
            b'i' => b"d4",
            b'l' | b'L' => b"d8",
            b'o' => b"o2",
            b's' => b"d2",
            b't' => specs.next().unwrap(),
            _ => continue,
        };
        formats(spec, &mut types)?;
    }
    if types.is_empty() {
        formats(b"o2", &mut types)?;
    }
    let mut radix = b'o';
    let mut skip = 0;
    let mut left = u64::MAX;
    let mut big = false;
    let mut width = if opt.flags.contains(&b'w') {
        32
    } else {
        16usize
    };
    for &(k, v) in &opt.values {
        match k {
            b'A' => {
                radix = match v {
                    [b] if b"doxn".contains(b) => *b,
                    _ => return Err("od: invalid address radix".into()),
                }
            }
            b'N' => left = size(v)?,
            b'j' => skip = size(v)?,
            b'w' => {
                width = if v.is_empty() {
                    32
                } else {
                    usize::try_from(size(v)?).map_err(|_| "od: invalid width")?
                }
            }
            ENDIAN => {
                big = match v {
                    b"big" => true,
                    b"little" => false,
                    _ => return Err("od: invalid byte order".into()),
                }
            }
            _ => {}
        }
    }
    let unit = types.iter().map(|f| f.size).max().unwrap();
    if width == 0 || width % unit != 0 {
        write_fd(2, b"od: width adjusted to datum size\n")?;
        width = unit;
    }
    if width > isize::MAX as usize / 32 {
        return Err("od: display width too large".into());
    }
    let mut display = Display {
        formats: types,
        width,
        radix,
        big,
        verbose: opt.flags.contains(&b'v'),
        offset: skip,
        previous: Vec::new(),
        star: false,
        out: Vec::with_capacity(32768),
    };
    if opt.operands.is_empty() {
        opt.operands.push(b"-");
    }
    let failed = rows(b"od", &opt.operands, skip, left, width, &mut |data| {
        display.block(data)
    })?;
    if radix != b'n' {
        push_address(&mut display.out, radix, display.offset);
        display.out.push(b'\n');
    }
    display.flush()?;
    if failed {
        stream::exit(1);
    }
    Ok(())
}

/// Read a concatenated operand sequence once. Short reads and file boundaries
/// may split a row, but only the final row delivered to the renderer is short.
pub(super) fn rows(
    command: &[u8],
    names: &[&[u8]],
    mut skip: u64,
    mut left: u64,
    width: usize,
    consume: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<bool, String> {
    let files = stream::confine(names)?;
    let mut buf = [0; 16384];
    let mut block = Vec::new();
    let mut failed = false;
    for (name, file) in names.iter().zip(files) {
        if left == 0 && skip == 0 {
            break;
        }
        let reader = match filter_input(&file) {
            Ok(r) => r,
            Err(e) => {
                for b in [command, b": ", name, b": ", e.as_bytes(), b"\n"] {
                    let _ = write_fd(2, b);
                }
                failed = true;
                continue;
            }
        };
        while left > 0 || skip > 0 {
            let want = (skip.saturating_add(left)).min(buf.len() as u64) as usize;
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            let discard = skip.min(n as u64) as usize;
            skip -= discard as u64;
            let mut data = &buf[discard..n];
            left -= data.len() as u64;
            while !data.is_empty() {
                let take = (width - block.len()).min(data.len());
                block
                    .try_reserve(take)
                    .map_err(|_| "cannot buffer display row")?;
                block.extend_from_slice(&data[..take]);
                data = &data[take..];
                if block.len() == width {
                    consume(&block)?;
                    block.clear();
                }
            }
        }
    }
    if skip != 0 {
        return Err("cannot skip past end of input".into());
    }
    if !block.is_empty() {
        consume(&block)?;
    }
    Ok(failed)
}
