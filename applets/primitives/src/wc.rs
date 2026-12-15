// SPDX-License-Identifier: GPL-3.0-or-later
use super::{common::inherited_locale, options, stream, write_fd};
use alloc::{format, string::String, vec::Vec};
use rustbox_core::{
    locale::LocaleKind,
    wc_core::{WcCounts, WcStream},
};
use rustbox_sys::primitives::Sys;

fn read_counts(
    reader: stream::Reader,
    flags: &[u8],
    locale: LocaleKind,
    posixly_correct: bool,
) -> Result<WcCounts, String> {
    let need_chars = flags.contains(&b'm') && locale == LocaleKind::Utf8;
    let need_words = flags.contains(&b'w');
    let need_width = flags.contains(&b'L');
    let need_lines = flags.contains(&b'l');
    let scan = need_chars || need_words || need_width || need_lines;
    if !scan
        && let Some((sz, blocks)) = reader.regular_size_and_blocks()
        && sz > 0
        && blocks > 0
    {
        return Ok(WcCounts {
            bytes: sz,
            chars: sz,
            ..WcCounts::default()
        });
    }
    let lines_only = need_lines && !need_chars && !need_words && !need_width;
    let mut buf = [0u8; 32768];
    if !scan || lines_only {
        let mut c = WcCounts::default();
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            c.bytes += n as u64;
            if lines_only {
                c.lines += rustbox_sedes::bytes::count_byte(b'\n', &buf[..n]) as u64;
            }
        }
        c.chars = c.bytes;
        return Ok(c);
    }
    let mut st = WcStream::new();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        st.feed(&buf[..n], locale, posixly_correct, need_width);
    }
    Ok(st.finish(locale, posixly_correct, need_width))
}

fn print_counts(c: &WcCounts, flags: &[u8], width: usize, name: Option<&[u8]>) -> Result<(), String> {
    let mut out = Vec::new();
    for (flag, value) in b"lwmcL"
        .iter()
        .zip([c.lines, c.words, c.chars, c.bytes, c.max_line_length])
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
    if opt.info(b"Usage: wc [-lwmcL] [--total=auto|always|only|never] [FILE...]\n")? {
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
    let locale = inherited_locale();
    let posixly_correct = Sys::inherited_env(b"POSIXLY_CORRECT").is_some();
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
    let mut total = WcCounts::default();
    let mut failed = false;
    for (&path, file) in opt.operands.iter().zip(&files) {
        match file
            .open()
            .and_then(|r| read_counts(r, &opt.flags, locale, posixly_correct))
        {
            Ok(c) => {
                if mode != b"only" {
                    print_counts(&c, &opt.flags, width, (!implicit).then_some(path))?;
                }
                total.bytes = total
                    .bytes
                    .checked_add(c.bytes)
                    .ok_or("wc: total overflow")?;
                total.chars = total
                    .chars
                    .checked_add(c.chars)
                    .ok_or("wc: total overflow")?;
                total.words = total
                    .words
                    .checked_add(c.words)
                    .ok_or("wc: total overflow")?;
                total.lines = total
                    .lines
                    .checked_add(c.lines)
                    .ok_or("wc: total overflow")?;
                total.max_line_length = total.max_line_length.max(c.max_line_length);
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
        print_counts(&total, &opt.flags, width, (mode != b"only").then_some(b"total"))?;
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}
