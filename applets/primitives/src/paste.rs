// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, records::Records, stream, write_fd};
use alloc::{string::String, vec::Vec};

fn delimiters(raw: &[u8]) -> Result<Vec<Option<u8>>, String> {
    let mut list = Vec::new();
    let mut bytes = raw.iter().copied();
    while let Some(b) = bytes.next() {
        list.push(if b == b'\\' {
            match bytes.next().ok_or("paste: trailing backslash")? {
                b'0' => None,
                b'b' => Some(8),
                b'f' => Some(12),
                b'n' => Some(10),
                b'r' => Some(13),
                b't' => Some(9),
                b'v' => Some(11),
                other => Some(other),
            }
        } else {
            Some(b)
        });
    }
    if list.is_empty() {
        list.push(None);
    }
    Ok(list)
}

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut opt = options(
        args,
        &[
            (b'd', b"delimiters"),
            (b's', b"serial"),
            (b'z', b"zero-terminated"),
        ],
        false,
        b"d",
    )?;
    if opt.info(b"paste [-sz] [-d LIST] [FILE...]\n")? {
        return Ok(());
    }
    let seps = delimiters(opt.values.last().map_or(b"\t".as_slice(), |(_, v)| *v))?;
    let delim = if opt.flags.contains(&b'z') { 0 } else { b'\n' };
    if opt.operands.is_empty() {
        opt.operands.push(b"-");
    }
    let files = stream::confine(&opt.operands)?;
    let mut line = Vec::new();
    if opt.flags.contains(&b's') {
        let mut failed = false;
        for (name, file) in opt.operands.iter().zip(files) {
            let mut input = match super::filter_input(&file) {
                Ok(r) => Records::new(r),
                Err(e) => {
                    for part in [b"paste: ".as_slice(), name, b": ", e.as_bytes(), b"\n"] {
                        write_fd(2, part)?;
                    }
                    failed = true;
                    continue;
                }
            };
            let mut index = 0;
            let mut first = true;
            while input.next(delim, &mut line)? {
                if !first {
                    if let Some(sep) = seps[index] {
                        write_fd(1, &[sep])?;
                    }
                    index = (index + 1) % seps.len();
                }
                first = false;
                write_fd(1, &line)?;
            }
            write_fd(1, &[delim])?;
        }
        if failed {
            stream::exit(1);
        }
    } else {
        let mut sources = Vec::new();
        let mut columns = Vec::new();
        let mut stdin = None;
        for (&name, file) in opt.operands.iter().zip(files) {
            if name == b"-"
                && let Some(index) = stdin
            {
                columns.push(index);
                continue;
            }
            let index = sources.len();
            sources.push(Records::new(super::filter_input(&file)?));
            if name == b"-" {
                stdin = Some(index);
            }
            columns.push(index);
        }
        let mut row = Vec::new();
        loop {
            row.clear();
            let mut any = false;
            for (i, &column) in columns.iter().enumerate() {
                if i > 0
                    && let Some(sep) = seps[(i - 1) % seps.len()]
                {
                    row.push(sep);
                }
                if sources[column].next(delim, &mut line)? {
                    row.extend_from_slice(&line);
                    any = true;
                }
            }
            if !any {
                break;
            }
            row.push(delim);
            write_fd(1, &row)?;
        }
    }
    Ok(())
}
