// SPDX-License-Identifier: GPL-3.0-or-later
use super::{filter_input, parse_options, stream, write_fd};
use alloc::{format, string::String, vec, vec::Vec};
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

fn size(s: &[u8]) -> Result<u64, String> {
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
fn address(radix: u8, offset: u64) -> Vec<u8> {
    match radix {
        b'd' => format!("{offset:07}").into_bytes(),
        b'x' => format!("{offset:06x}").into_bytes(),
        b'o' => format!("{offset:07o}").into_bytes(),
        _ => Vec::new(),
    }
}
impl Format {
    fn render(&self, data: &[u8], big: bool) -> Vec<u8> {
        let b = data[0];
        if self.code == b'a' {
            return match b & 127 {
                v @ 0..=32 => CHAR_NAME[v as usize].to_vec(),
                127 => b"del".to_vec(),
                v => vec![v],
            };
        }
        if self.code == b'c' {
            return match b {
                0 => b"\\0".to_vec(),
                7..=13 => vec![b'\\', b"abtnvfr"[(b - 7) as usize]],
                32..=126 => vec![b],
                _ => format!("{b:03o}").into_bytes(),
            };
        }
        let mut n = 0u64;
        for (i, &b) in data.iter().enumerate() {
            let pos = if big { self.size - 1 - i } else { i };
            n |= u64::from(b) << (pos * 8);
        }
        match self.code {
            b'x' => format!("{n:0width$x}", width = self.width),
            b'o' => format!("{n:0width$o}", width = self.width),
            b'u' => format!("{n}"),
            _ => {
                let shift = 64 - self.size * 8;
                format!("{}", ((n << shift) as i64) >> shift)
            }
        }
        .into_bytes()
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
}
impl Display {
    fn block(&mut self, data: &[u8]) -> Result<(), String> {
        let start = self.offset;
        self.offset = self
            .offset
            .checked_add(data.len() as u64)
            .ok_or("od: offset overflow")?;
        if !self.verbose && data.len() == self.width && data == self.previous {
            if !self.star {
                write_fd(1, b"*\n")?;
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
        let mut out = Vec::new();
        for (i, f) in self.formats.iter().enumerate() {
            if i == 0 {
                out.extend(address(self.radix, start));
            } else {
                out.resize(
                    out.len()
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
                let field = f.render(bytes, self.big);
                let w = f.width + pad(fields - j) - pad(fields - j - 1);
                out.resize(out.len() + w - field.len(), b' ');
                out.extend(field);
            }
            if f.trailer {
                let blank = (self.width - data.len()) / f.size;
                out.resize(out.len() + blank * f.width + pad(blank), b' ');
                out.extend_from_slice(b"  >");
                out.extend(
                    data.iter()
                        .map(|&b| if (32..=126).contains(&b) { b } else { b'.' }),
                );
                out.push(b'<');
            }
            out.push(b'\n');
        }
        write_fd(1, &out)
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
    };
    if opt.operands.is_empty() {
        opt.operands.push(b"-");
    }
    let files = stream::confine(&opt.operands)?;
    let mut buf = [0; 16384];
    let mut block = Vec::new();
    let mut failed = false;
    for (name, file) in opt.operands.iter().zip(files) {
        if left == 0 && skip == 0 {
            break;
        }
        let reader = match filter_input(&file) {
            Ok(r) => r,
            Err(e) => {
                for b in [b"od: ".as_slice(), name, b": ", e.as_bytes(), b"\n"] {
                    write_fd(2, b)?;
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
                    .map_err(|_| "od: cannot buffer display row")?;
                block.extend_from_slice(&data[..take]);
                data = &data[take..];
                if block.len() == width {
                    display.block(&block)?;
                    block.clear();
                }
            }
        }
    }
    if skip != 0 {
        return Err("od: cannot skip past end of input".into());
    }
    if !block.is_empty() {
        display.block(&block)?;
    }
    if radix != b'n' {
        let mut end = address(radix, display.offset);
        end.push(b'\n');
        write_fd(1, &end)?;
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}
