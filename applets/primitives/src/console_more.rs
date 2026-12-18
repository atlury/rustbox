// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    Options, common::current_locale, filter_input, options, records::Records, stream, write_fd,
};
use alloc::{format, string::String, vec, vec::Vec};
use rustbox_core::{locale::LocaleKind, mcel::scan_mcel};
use rustbox_sys::primitives::{Access, Sys, Terminal};

mod dump;
mod extras;
mod gpgv;
mod roff;
mod uuid;
mod vi;

type Result<T = ()> = core::result::Result<T, String>;

fn value<'a>(p: &Options<'a>, flag: u8) -> Option<&'a [u8]> {
    p.values.iter().rev().find(|x| x.0 == flag).map(|x| x.1)
}

fn count(v: &[u8]) -> Result<usize> {
    core::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .ok_or_else(|| "expected a positive number".into())
}

pub fn run(name: &[u8], args: &[&[u8]]) -> Result {
    match name {
        b"hexdump" | b"xxd" => dump::run(name, args),
        b"uuidgen" => uuid::generate(args),
        b"uuidparse" => uuid::parse(args),
        b"rev" | b"column" => text(name, args),
        b"man" | b"nroff" => roff::run(name, args),
        b"cal" | b"ncal" | b"script" | b"utmpdump" => extras::run(name, args),
        b"gpgv" => gpgv::run(args),
        b"vi" => vi::run(args),
        b"clear" | b"reset" => {
            if args == [b"--help".as_slice()] {
                return write_fd(1, b"clear [-x] | reset\n");
            }
            if name == b"reset" && args.is_empty() {
                match Terminal::probe_stdin() {
                    Ok(true) => super::ports::environment(b"stty", &[b"sane"])?,
                    Ok(false) => {}
                    Err(e) => return Err(format!("reset: standard input: Linux errno {e}")),
                }
                return write_fd(1, b"\x1bc");
            }
            if name != b"clear" || (!args.is_empty() && args != [b"-x".as_slice()]) {
                return Err("unsupported terminal option".into());
            }
            stream::confine(&[])?;
            write_fd(
                1,
                if args.is_empty() {
                    b"\x1b[H\x1b[2J\x1b[3J"
                } else {
                    b"\x1b[H\x1b[2J"
                },
            )
        }
        _ => Err("unknown console command".into()),
    }
}

fn width(mut s: &[u8], locale: LocaleKind) -> usize {
    let mut n = 0;
    while !s.is_empty() {
        let g = scan_mcel(s, locale);
        n += g.width;
        s = &s[g.len..];
    }
    n
}

fn text(name: &[u8], args: &[&[u8]]) -> Result {
    let rev = name == b"rev";
    let mut p = options(
        args,
        if rev {
            &[(b'0', b"zero")]
        } else {
            &[
                (b't', b"table"),
                (b's', b"separator"),
                (b'o', b"output-separator"),
                (b'N', b"table-columns"),
                (b'c', b"output-width"),
                (b'x', b"fillrows"),
                (b'e', b"keep-empty-lines"),
            ]
        },
        false,
        b"soNc",
    )?;
    if p.info(if rev {
        b"rev [-0] [FILE...]\n"
    } else {
        b"column [-t [-s SEPS] [-o SEP] [-N HEADERS]] [-c WIDTH] [-xe] [FILE...]\n"
    })? {
        return Ok(());
    }
    let sys = Sys::confine(Access::Env)?;
    let locale = current_locale(&sys);
    let delimiter = if p.flags.contains(&b'0') { 0 } else { 10 };
    let table = p.flags.contains(&b't') || value(&p, b'N').is_some();
    let sep = value(&p, b's');
    let output = value(&p, b'o').unwrap_or(b"  ");
    let columns = value(&p, b'c')
        .map(count)
        .transpose()?
        .or_else(|| sys.env_var(b"COLUMNS").and_then(|s| count(&s).ok()))
        .unwrap_or(80);
    let mut rows: Vec<Vec<Vec<u8>>> = Vec::new();
    if let Some(header) = value(&p, b'N') {
        rows.push(header.split(|&c| c == b',').map(<[u8]>::to_vec).collect());
    }
    if p.operands.is_empty() {
        p.operands.push(b"-");
    }
    let mut size = 0;
    let mut line = Vec::new();
    for input in stream::confine(&p.operands)? {
        let mut records = Records::new(filter_input(&input)?);
        while records.next(delimiter, &mut line)? {
            if rev {
                // Reverse each code point in place before reversing the full line.
                if locale == LocaleKind::Utf8 {
                    let mut i = 0;
                    while i < line.len() {
                        let len = scan_mcel(&line[i..], locale).len;
                        line[i..i + len].reverse();
                        i += len;
                    }
                }
                line.reverse();
                if records.terminated() {
                    line.push(delimiter)
                }
                write_fd(1, &line)?;
            } else if p.flags.contains(&b'e') || !line.trim_ascii().is_empty() {
                size += line.len() + 32;
                if size > 32 << 20 {
                    return Err("column table exceeds 32 MiB".into());
                }
                let mut row = Vec::new();
                for field in
                    line.split(|c| table && sep.map_or(c.is_ascii_whitespace(), |s| s.contains(c)))
                {
                    if table && sep.is_none() && field.is_empty() {
                        continue;
                    }
                    size += 32;
                    if size > 32 << 20 {
                        return Err("column table exceeds 32 MiB".into());
                    }
                    row.push(field.to_vec())
                }
                rows.push(row)
            }
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    let mut widths = Vec::new();
    for row in &rows {
        widths.resize(widths.len().max(row.len()), 0);
        for (max, s) in widths.iter_mut().zip(row) {
            *max = (*max).max(width(s, locale))
        }
    }
    let step = if table { 0 } else { (widths[0] / 8 + 1) * 8 };
    let nc = if table {
        1
    } else {
        (columns / step).clamp(1, rows.len())
    };
    let nr = rows.len().div_ceil(nc);
    for i in 0..nr {
        line.clear();
        if table {
            for (j, cell) in rows[i].iter().enumerate() {
                line.extend(cell);
                if j + 1 != rows[i].len() {
                    if line.len() + widths[j] + output.len() > 32 << 20 {
                        return Err("padded column row exceeds 32 MiB".into());
                    }
                    line.resize(line.len() + widths[j] - width(cell, locale), b' ');
                    line.extend(output);
                }
            }
        } else {
            for j in 0..nc {
                let ix = if p.flags.contains(&b'x') {
                    i * nc + j
                } else {
                    j * nr + i
                };
                let Some(row) = rows.get(ix) else { break };
                if j > 0 {
                    line.resize(
                        line.len() + step
                            - width(
                                &rows[if p.flags.contains(&b'x') {
                                    ix - 1
                                } else {
                                    ix - nr
                                }][0],
                                locale,
                            ),
                        b' ',
                    );
                }
                line.extend(&row[0]);
            }
        }
        line.push(10);
        write_fd(1, &line)?;
    }
    Ok(())
}
