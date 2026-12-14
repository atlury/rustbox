// SPDX-License-Identifier: GPL-3.0-or-later
//! od, hexdump and xxd share buffering, limits and integer conversion.
use super::*;
use crate::od::{fmt_u64_stack, rows, size};
use rustbox_core::base_encoding::{append_hex_lower, decode_hex_nibble};

fn hex(out: &mut Vec<u8>, data: &[u8], upper: bool) {
    let start = out.len();
    append_hex_lower(out, data);
    if upper {
        out[start..].make_ascii_uppercase()
    }
}

fn ascii(out: &mut Vec<u8>, data: &[u8]) {
    out.extend(
        data.iter()
            .map(|&b| if (32..=126).contains(&b) { b } else { b'.' }),
    );
}

// Accept contiguous addresses only. Reject gaps or backwards seeks on stdout.
fn reverse(input: &[u8], plain: bool, cols: usize, group: usize) -> Result {
    let files = stream::confine(&[input])?;
    let mut lines = Records::new(filter_input(&files[0])?);
    let mut line = Vec::new();
    let mut bytes = Vec::new();
    let mut high = None;
    let mut offset = 0;
    while lines.next(10, &mut line)? {
        let data = if plain {
            line.as_slice()
        } else {
            let mut parts = line.splitn(2, |b| *b == b':');
            let addr = parts.next().unwrap();
            if usize::from_str_radix(
                core::str::from_utf8(addr).map_err(|_| "invalid address")?,
                16,
            ) != Ok(offset)
            {
                return Err("expected contiguous xxd addresses".into());
            }
            let rest = parts
                .next()
                .and_then(|s| s.strip_prefix(b" "))
                .ok_or("missing hex data")?;
            let len = cols * 2 + (cols - 1) / group;
            &rest[..rest.len().min(len)]
        };
        bytes.clear();
        for &c in data {
            if c.is_ascii_whitespace() {
                continue;
            }
            let n = decode_hex_nibble(c).ok_or("invalid hexadecimal byte")?;
            if let Some(h) = high.take() {
                bytes.push(h << 4 | n)
            } else {
                high = Some(n)
            }
        }
        if !plain && (high.is_some() || bytes.len() > cols) {
            return Err("bad xxd row".into());
        }
        write_fd(1, &bytes)?;
        offset += bytes.len();
    }
    if high.is_some() {
        return Err("odd hex digit count".into());
    }
    Ok(())
}

pub(super) fn run(name: &[u8], args: &[&[u8]]) -> Result {
    let x = name == b"xxd";
    let mut p = options(
        args,
        if x {
            &[
                (b'p', b"plain"),
                (b'u', b"uppercase"),
                (b'c', b"cols"),
                (b'g', b"groupsize"),
                (b'l', b"len"),
                (b's', b"seek"),
                (b'r', b"reverse"),
                (b'i', b"include"),
            ]
        } else {
            &[
                (b'C', b"canonical"),
                (b'X', b"one-byte-hex"),
                (b'b', b"one-byte-octal"),
                (b'c', b"one-byte-char"),
                (b'x', b"two-bytes-hex"),
                (b'o', b"two-bytes-octal"),
                (b'd', b"two-bytes-decimal"),
                (b'n', b"length"),
                (b's', b"skip"),
                (b'v', b"no-squeezing"),
            ]
        },
        false,
        if x { b"cgls" } else { b"ns" },
    )?;
    if p.info(if x {
        b"xxd [-rpu | -i] [-c COLS] [-g GROUP] [-s SKIP] [-l LEN] [FILE]\n"
    } else {
        b"hexdump [-C|-X|-b|-c|-d|-o|-x] [-v] [-n LEN] [-s SKIP] [FILE...]\n"
    })? {
        return Ok(());
    }
    let has = |b| p.flags.contains(&b);
    let plain = has(b'p');
    let include = has(b'i');
    if x && (p.operands.len() > 1 || include && (plain || has(b'r'))) {
        return Err("invalid xxd mode or operands".into());
    }
    let cols = value(&p, b'c').map(count).transpose()?.unwrap_or(if plain {
        30
    } else if include {
        12
    } else {
        16
    });
    if cols > 4096 {
        return Err("xxd columns exceed 4096".into());
    }
    let group = match value(&p, b'g') {
        None => 2,
        Some(b"0") => cols,
        Some(n) => count(n)?,
    };
    let skip = value(&p, b's').map(size).transpose()?.unwrap_or(0);
    let limit = value(&p, if x { b'l' } else { b'n' })
        .map(size)
        .transpose()?
        .unwrap_or(u64::MAX);
    if p.operands.is_empty() {
        p.operands.push(b"-")
    }
    if has(b'r') {
        if skip != 0 || limit != u64::MAX {
            return Err("reverse seeks and limits unsupported".into());
        }
        return reverse(p.operands[0], plain, cols, group);
    }
    let mut formats = p.flags.iter().filter(|c| b"CXbcxod".contains(c));
    let mode = formats.next().copied().unwrap_or_default();
    if !x && formats.next().is_some() {
        return Err("use one hexdump format".into());
    }
    let mut previous = Vec::new();
    let mut star = false;
    let mut off = skip;
    let mut out = Vec::new();
    let mut scratch = [0; 24];
    let addr = if mode == b'C' || x { 8 } else { 7 };
    let named = include && p.operands[0] != b"-";
    let mut var = Vec::new();
    if named {
        if p.operands[0].first().is_some_and(u8::is_ascii_digit) {
            var.extend(b"__")
        }
        var.extend(
            p.operands[0]
                .iter()
                .map(|&c| if c.is_ascii_alphanumeric() { c } else { b'_' }),
        );
        out.extend(b"unsigned char ");
        out.extend(&var);
        out.extend(b"[] = {\n");
    }
    let failed = rows(name, &p.operands, skip, limit, cols, &mut |data| {
        let start = off;
        off = off
            .checked_add(data.len() as u64)
            .ok_or("offset overflow")?;
        if !x && !has(b'v') && data.len() == 16 {
            if data == previous {
                if !star {
                    out.extend(b"*\n");
                    star = true
                }
                return Ok(());
            }
            previous.clear();
            previous.extend(data);
            star = false;
        }
        if include {
            if start != skip {
                out.extend(b",\n")
            }
            for (i, &b) in data.iter().enumerate() {
                if i == 0 {
                    out.extend(b"  ")
                } else {
                    out.extend(b", ")
                }
                out.extend(b"0x");
                hex(&mut out, &[b], has(b'u'));
            }
        } else if plain {
            hex(&mut out, data, has(b'u'));
        } else {
            out.extend(fmt_u64_stack(start, 16, addr, &mut scratch));
            if x {
                out.push(b':');
                let before = out.len();
                for chunk in data.chunks(group) {
                    out.push(32);
                    hex(&mut out, chunk, has(b'u'))
                }
                out.resize(before + cols * 2 + cols.div_ceil(group) + 2, 32);
                ascii(&mut out, data);
            } else if mode == b'C' {
                for i in 0..16 {
                    if i % 8 == 0 {
                        out.push(32)
                    }
                    out.push(32);
                    if let Some(&b) = data.get(i) {
                        hex(&mut out, &[b], false)
                    } else {
                        out.extend(b"  ")
                    }
                }
                out.extend(b"  |");
                ascii(&mut out, data);
                out.push(b'|');
            } else {
                let (unit, width, base, min) = match mode {
                    b'b' | b'c' => (1, 4, 8, 3),
                    b'X' => (1, 3, 16, 2),
                    b'x' => (2, 8, 16, 4),
                    b'o' => (2, 8, 8, 6),
                    b'd' => (2, 8, 10, 5),
                    _ => (2, 5, 16, 4),
                };
                for chunk in data.chunks(unit) {
                    let n = chunk[0] as u64 + ((chunk.get(1).copied().unwrap_or(0) as u64) << 8);
                    let field = match (mode, chunk[0]) {
                        (b'c', 0) => b"\\0".as_slice(),
                        (b'c', 7..=13) => {
                            out.extend(b"  \\");
                            out.push(b"abtnvfr"[(n - 7) as usize]);
                            continue;
                        }
                        (b'c', 32..=126) => chunk,
                        _ => fmt_u64_stack(n, base, min, &mut scratch),
                    };
                    out.resize(out.len() + width - field.len(), 32);
                    out.extend(field);
                }
                out.resize(out.len() + (16 - data.len()) / unit * width, 32);
            }
        }
        if !include {
            out.push(10)
        }
        if out.len() >= 32768 {
            write_fd(1, &out)?;
            out.clear()
        }
        Ok(())
    })?;
    if !x && off != skip {
        out.extend(fmt_u64_stack(off, 16, addr, &mut scratch));
        out.push(10);
    }
    if include {
        out.push(10);
        if named {
            out.extend(b"};\nunsigned int ");
            out.extend(var);
            out.extend(format!("_len = {};\n", off - skip).as_bytes());
        }
    }
    write_fd(1, &out)?;
    if failed {
        stream::exit(1)
    }
    Ok(())
}
