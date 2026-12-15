// SPDX-License-Identifier: GPL-3.0-or-later
use super::{filter_input, parse_options, records::Records, stream, write_fd};
use alloc::{format, string::String, vec::Vec};

struct Key {
    fields: usize,
    skip: usize,
    width: usize,
}
impl Key {
    fn slice<'a>(&self, mut bytes: &'a [u8]) -> &'a [u8] {
        let blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\n');
        for _ in 0..self.fields {
            let pos = bytes.iter().position(|b| !blank(b)).unwrap_or(bytes.len());
            bytes = &bytes[pos..];
            let Some(end) = bytes.iter().position(blank) else {
                return b"";
            };
            bytes = &bytes[end..];
        }
        bytes = &bytes[self.skip.min(bytes.len())..];
        &bytes[..self.width.min(bytes.len())]
    }
}

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    const GROUP: u8 = 128;
    let opt = parse_options(
        args,
        &[
            (b'c', b"count"),
            (b'd', b"repeated"),
            (b'D', b"all-repeated"),
            (b'f', b"skip-fields"),
            (b'i', b"ignore-case"),
            (b's', b"skip-chars"),
            (b'u', b"unique"),
            (b'w', b"check-chars"),
            (b'z', b"zero-terminated"),
            (GROUP, b"group"),
        ],
        false,
        b"fsw",
        &[b'D', GROUP],
        &[],
    )?;
    if opt.info(
        b"uniq [-cdiuzD] [-f FIELDS] [-s CHARS] [-w CHARS] [--group[=METHOD]] [INPUT [OUTPUT]]\n",
    )? {
        return Ok(());
    }
    let (name, output) = match opt.operands.as_slice() {
        [] => (b"-".as_slice(), None),
        [n] => (*n, None),
        [n, out] => (*n, Some(*out)),
        _ => return Err("uniq: too many operands".into()),
    };
    let mut key = Key {
        fields: 0,
        skip: 0,
        width: usize::MAX,
    };
    let has = |c| opt.flags.contains(&c);
    let all = has(b'D');
    let groups = has(GROUP);
    let repeated = has(b'd');
    let unique = has(b'u');
    let counts = has(b'c');
    if counts && all || groups && (counts || unique || repeated || all) {
        return Err("uniq: incompatible group options".into());
    }
    let mut method: &[u8] = if groups { b"separate" } else { b"none" };
    for &(k, v) in &opt.values {
        if matches!(k, b'f' | b's' | b'w') {
            if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                return Err("uniq: invalid field or character count".into());
            }
            let n = v.iter().fold(0usize, |s, b| {
                s.saturating_mul(10).saturating_add((b - b'0') as usize)
            });
            match k {
                b'f' => key.fields = n,
                b's' => key.skip = n,
                _ => key.width = n,
            }
        } else {
            if !(matches!(v, b"prepend" | b"separate")
                || k == GROUP && matches!(v, b"append" | b"both")
                || k == b'D' && v == b"none")
            {
                return Err("uniq: unknown group method".into());
            }
            method = v;
        }
    }
    let delim = if has(b'z') { 0 } else { b'\n' };
    let run = |reader: stream::Reader, fd| {
        let mut input = Records::new(reader);
        let mut first = Vec::new();
        let mut next = Vec::new();
        let mut exists = input.next(delim, &mut first)?;
        let mut printed = false;
        let write_line = |bytes: &[u8]| -> Result<(), String> {
            write_fd(fd, bytes)?;
            write_fd(fd, &[delim])
        };
        while exists {
            let mut count = 1u64;
            if groups {
                if matches!(method, b"both" | b"prepend") || printed && method == b"separate" {
                    write_fd(fd, &[delim])?;
                }
                write_line(&first)?;
                printed = true;
            }
            loop {
                exists = input.next(delim, &mut next)?;
                if !exists {
                    break;
                }
                let a = key.slice(&first);
                let b = key.slice(&next);
                if !(if has(b'i') {
                    a.eq_ignore_ascii_case(b)
                } else {
                    a == b
                }) {
                    break;
                }
                count += 1;
                if all && count == 2 {
                    if method == b"prepend" || printed && method == b"separate" {
                        write_fd(fd, &[delim])?;
                    }
                    if !unique {
                        write_line(&first)?;
                    }
                    printed = true;
                }
                if all && unique {
                    write_line(&first)?;
                    core::mem::swap(&mut first, &mut next);
                }
                if groups || all && !unique {
                    write_line(&next)?;
                }
            }
            if groups && (method == b"append" || !exists && method == b"both") {
                write_fd(fd, &[delim])?;
            }
            if !all && !groups && (!unique || count == 1) && (!repeated || count > 1) {
                if counts {
                    write_fd(fd, format!("{count:7} ").as_bytes())?;
                }
                write_line(&first)?;
            }
            core::mem::swap(&mut first, &mut next);
        }
        Ok(())
    };
    if let Some(out) = output {
        stream::filter_output(name, out, run)
    } else {
        let pins = stream::confine(&[name])?;
        run(filter_input(&pins[0])?, 1)
    }
}
