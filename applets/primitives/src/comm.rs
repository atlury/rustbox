// SPDX-License-Identifier: GPL-3.0-or-later
use super::{filter_input, options, records::Records, stream, write_fd};
use alloc::{format, string::String, vec::Vec};
use core::cmp::Ordering;

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    const CHECK: u8 = 128;
    const UNCHECK: u8 = 129;
    const SEP: u8 = 130;
    const TOTAL: u8 = 131;
    let opt = options(
        args,
        &[
            (b'1', b""),
            (b'2', b""),
            (b'3', b""),
            (b'z', b"zero-terminated"),
            (CHECK, b"check-order"),
            (UNCHECK, b"nocheck-order"),
            (SEP, b"output-delimiter"),
            (TOTAL, b"total"),
        ],
        false,
        &[SEP],
    )?;
    if opt.info(b"comm [-123z] [--check-order|--nocheck-order] [--output-delimiter=STR] [--total] FILE1 FILE2\n")?{return Ok(());}
    let [first, second] = opt.operands.as_slice() else {
        return Err("comm: expected two inputs".into());
    };
    if opt.values.iter().any(|(_, s)| *s != opt.values[0].1) {
        return Err("comm: multiple output delimiters".into());
    }
    let both_stdin = *first == b"-" && *second == b"-";
    let pins = stream::confine(&opt.operands)?;
    let mut readers = Vec::new();
    readers.push(Records::new(filter_input(&pins[0])?));
    if !both_stdin {
        readers.push(Records::new(filter_input(&pins[1])?));
    }
    let sources = [0, usize::from(!both_stdin)];
    let delim = if opt.flags.contains(&b'z') { 0 } else { b'\n' };
    let sep = opt.values.last().map_or(
        b"\t".as_slice(),
        |(_, v)| if v.is_empty() { b"\0" } else { v },
    );
    let visible = b"123".map(|k| !opt.flags.contains(&k));
    let mode = opt
        .flags
        .iter()
        .rev()
        .find(|&&k| k == CHECK || k == UNCHECK)
        .copied();
    let mut lines = [Vec::new(), Vec::new()];
    let mut live = [false; 2];
    let mut warned = [false; 2];
    let mut counts = [0u64; 3];
    let mut previous = Vec::new();
    for i in 0..2 {
        live[i] = readers[sources[i]].next(delim, &mut lines[i])?;
    }
    let mut unpaired = false;
    while live[0] || live[1] {
        let col = match (live[0], live[1]) {
            (false, _) => 1,
            (_, false) => 0,
            _ => match lines[0].cmp(&lines[1]) {
                Ordering::Less => 0,
                Ordering::Greater => 1,
                Ordering::Equal => 2,
            },
        };
        counts[col] += 1;
        unpaired |= col != 2;
        if visible[col] {
            for &enabled in &visible[..col] {
                if enabled {
                    write_fd(1, sep)?;
                }
            }
            write_fd(1, &lines[usize::from(col == 1)])?;
            write_fd(1, &[delim])?;
        }
        for i in 0..2 {
            if col != 2 && col != i {
                continue;
            }
            core::mem::swap(&mut previous, &mut lines[i]);
            live[i] = readers[sources[i]].next(delim, &mut lines[i])?;
            if live[i]
                && !warned[i]
                && mode != Some(UNCHECK)
                && (mode == Some(CHECK) || unpaired)
                && lines[i] < previous
            {
                write_fd(
                    2,
                    format!("comm: file {} is not in sorted order\n", i + 1).as_bytes(),
                )?;
                warned[i] = true;
                if mode == Some(CHECK) {
                    stream::exit(1);
                }
            }
        }
    }
    if opt.flags.contains(&TOTAL) {
        for n in counts {
            write_fd(1, format!("{n}").as_bytes())?;
            write_fd(1, sep)?;
        }
        write_fd(1, b"total")?;
        write_fd(1, &[delim])?;
    }
    if warned.contains(&true) {
        return Err("comm: input is not in sorted order".into());
    }
    Ok(())
}
