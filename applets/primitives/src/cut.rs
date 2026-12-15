// SPDX-License-Identifier: GPL-3.0-or-later
use super::{common::inherited_locale, options, records::Records, stream, write_fd};
use alloc::{string::String, vec::Vec};
use rustbox_core::{locale::LocaleKind, mcel::decode_utf8_char};

#[inline]
fn utf8_char_slices<'a>(
    record: &'a [u8],
    selections: &[Range],
    sep: &[u8],
    emit_sep: bool,
    out_buf: &mut Vec<u8>,
) {
    let mut byte_idx = 0usize;
    let mut char_pos = 1usize;
    let mut first = true;
    for r in selections {
        while byte_idx < record.len() && char_pos < r.lo {
            let step = decode_utf8_char(&record[byte_idx..]).map_or(1, |(_, n)| n);
            byte_idx += step;
            char_pos += 1;
        }
        if byte_idx >= record.len() {
            break;
        }
        let start = byte_idx;
        while byte_idx < record.len() && char_pos <= r.hi {
            let step = decode_utf8_char(&record[byte_idx..]).map_or(1, |(_, n)| n);
            byte_idx += step;
            char_pos += 1;
        }
        let slice = &record[start..byte_idx];
        if !slice.is_empty() {
            if !first && emit_sep {
                out_buf.extend_from_slice(sep);
            }
            out_buf.extend_from_slice(slice);
            first = false;
        }
    }
}

#[derive(Clone, Copy)]
struct Range {
    lo: usize,
    hi: usize,
}
fn number(s: &[u8]) -> Result<usize, String> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return Err("cut: invalid range".into());
    }
    let n = s
        .iter()
        .try_fold(0usize, |n, b| {
            n.checked_mul(10)?.checked_add((b - b'0') as usize)
        })
        .ok_or("cut: range overflow")?;
    if n == 0 {
        Err("cut: positions start at 1".into())
    } else {
        Ok(n)
    }
}
fn ranges(spec: &[u8], complement: bool) -> Result<Vec<Range>, String> {
    let mut ranges = Vec::new();
    for item in spec.split(|b| matches!(b, b',' | b' ' | b'\t')) {
        let (lo, hi) = if let Some(i) = item.iter().position(|&b| b == b'-') {
            if item.len() == 1 {
                return Err("cut: missing endpoint".into());
            }
            (
                if i == 0 { 1 } else { number(&item[..i])? },
                if i + 1 == item.len() {
                    usize::MAX
                } else {
                    number(&item[i + 1..])?
                },
            )
        } else {
            let n = number(item)?;
            (n, n)
        };
        if hi < lo {
            return Err("cut: decreasing range".into());
        }
        ranges.push(Range { lo, hi });
    }
    ranges.sort_unstable_by_key(|r| r.lo);
    ranges.dedup_by(|next, prev| {
        if next.lo > prev.hi {
            return false;
        }
        prev.hi = prev.hi.max(next.hi);
        true
    });
    if !complement {
        return Ok(ranges);
    }
    let mut out = Vec::new();
    let mut start = 1;
    for r in ranges {
        if start < r.lo {
            out.push(Range {
                lo: start,
                hi: r.lo - 1,
            });
        }
        if r.hi == usize::MAX {
            return Ok(out);
        }
        start = r.hi + 1;
    }
    out.push(Range {
        lo: start,
        hi: usize::MAX,
    });
    Ok(out)
}
// GNU treats a file as one field list when both separators are the same.
// A final delimiter ends the last field, and a lone unterminated field is
// passed through unless -s was given.
fn same_delimiter(
    input: &mut Records,
    ranges: &[Range],
    delim: u8,
    sep: &[u8],
    suppress: bool,
) -> Result<(), String> {
    let mut field = Vec::new();
    let mut index = 0;
    let mut selected = false;
    let mut spans = ranges.iter().peekable();
    while input.next(delim, &mut field)? {
        index += 1;
        if index == 1 && !input.terminated() {
            if !suppress {
                write_fd(1, &field)?;
                write_fd(1, &[delim])?;
            }
            return Ok(());
        }
        while spans.peek().is_some_and(|r| r.hi < index) {
            spans.next();
        }
        if spans.peek().is_some_and(|r| r.lo <= index) {
            if selected {
                write_fd(1, sep)?;
            }
            selected = true;
            write_fd(1, &field)?;
        }
    }
    if index > 0 && (!suppress || selected || index > 1) {
        write_fd(1, &[delim])?;
    }
    Ok(())
}
pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    const COMPLEMENT: u8 = 128;
    const OUTPUT: u8 = 129;
    let mut opt = options(
        args,
        &[
            (b'b', b"bytes"),
            (b'c', b"characters"),
            (b'f', b"fields"),
            (b'd', b"delimiter"),
            (b'n', b""),
            (b's', b"only-delimited"),
            (b'z', b"zero-terminated"),
            (COMPLEMENT, b"complement"),
            (OUTPUT, b"output-delimiter"),
        ],
        false,
        &[b'b', b'c', b'f', b'd', OUTPUT],
    )?;
    if opt.info(b"cut {-b LIST|-c LIST|-f LIST} [-snz] [-d DELIM] [--complement] [--output-delimiter=STR] [FILE...]\n")? {return Ok(());}
    let mut modes = opt.values.iter().filter(|(k, _)| b"bcf".contains(k));
    let &(mode, spec) = modes
        .next()
        .ok_or("cut: select bytes, characters or fields")?;
    if modes.next().is_some() {
        return Err("cut: multiple lists".into());
    }
    let selections = ranges(spec, opt.flags.contains(&COMPLEMENT))?;
    let value = |key| {
        opt.values
            .iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    };
    let field = match value(b'd').unwrap_or(b"\t") {
        [] => 0,
        [b] => *b,
        _ => return Err("cut: delimiter must be one byte".into()),
    };
    let explicit = value(OUTPUT);
    let default = [field];
    let sep = match explicit {
        Some([]) => b"\0",
        Some(s) => s,
        None => &default,
    };
    let suppress = opt.flags.contains(&b's');
    if mode != b'f' && (suppress || value(b'd').is_some()) {
        return Err("cut: delimiter options require fields".into());
    }
    let delim = if opt.flags.contains(&b'z') { 0 } else { b'\n' };
    if opt.operands.is_empty() {
        opt.operands.push(b"-");
    }
    let utf8_chars = mode == b'c' && inherited_locale() == LocaleKind::Utf8;
    let files = stream::confine(&opt.operands)?;
    let mut record = Vec::new();
    let mut out_buf = Vec::with_capacity(65536);
    let mut failed = false;
    for (name, file) in opt.operands.iter().zip(files) {
        let mut input = match super::filter_input(&file) {
            Ok(r) => Records::new(r),
            Err(e) => {
                if !out_buf.is_empty() {
                    write_fd(1, &out_buf)?;
                    out_buf.clear();
                }
                for part in [b"cut: ".as_slice(), name, b": ", e.as_bytes(), b"\n"] {
                    write_fd(2, part)?;
                }
                failed = true;
                continue;
            }
        };
        if mode == b'f' && field == delim {
            if !out_buf.is_empty() {
                write_fd(1, &out_buf)?;
                out_buf.clear();
            }
            same_delimiter(&mut input, &selections, delim, sep, suppress)?;
            continue;
        }
        while input.next(delim, &mut record)? {
            if mode == b'f' {
                let Some(first_hit) = rustbox_sedes::bytes::memchr(field, &record) else {
                    if suppress {
                        continue;
                    }
                    out_buf.extend_from_slice(&record);
                    out_buf.push(delim);
                    if out_buf.len() >= 65536 {
                        write_fd(1, &out_buf)?;
                        out_buf.clear();
                    }
                    continue;
                };
                let mut spans = selections.iter().peekable();
                let mut first = true;
                let mut pos = 1usize;
                let mut start = 0usize;
                let mut next_hit = Some(first_hit);
                loop {
                    let end = next_hit.map_or(record.len(), |h| start + h);
                    while spans.peek().is_some_and(|s| s.hi < pos) {
                        spans.next();
                    }
                    let Some(cur_span) = spans.peek() else {
                        break;
                    };
                    if cur_span.lo <= pos {
                        if !first {
                            out_buf.extend_from_slice(sep);
                        }
                        out_buf.extend_from_slice(&record[start..end]);
                        first = false;
                    }
                    if next_hit.is_none() {
                        break;
                    }
                    start = end + 1;
                    pos += 1;
                    next_hit = rustbox_sedes::bytes::memchr(field, &record[start..]);
                }
            } else if utf8_chars && !record.is_ascii() {
                utf8_char_slices(&record, &selections, sep, explicit.is_some(), &mut out_buf);
            } else {
                let mut first = true;
                for r in &selections {
                    if r.lo > record.len() {
                        break;
                    }
                    let slice = &record[r.lo - 1..r.hi.min(record.len())];
                    if !first && !slice.is_empty() && explicit.is_some() {
                        out_buf.extend_from_slice(sep);
                    }
                    if !slice.is_empty() {
                        out_buf.extend_from_slice(slice);
                        first = false;
                    }
                }
            }
            out_buf.push(delim);
            if out_buf.len() >= 65536 {
                write_fd(1, &out_buf)?;
                out_buf.clear();
            }
        }
    }
    if !out_buf.is_empty() {
        write_fd(1, &out_buf)?;
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod r4_tests {
    use super::{ranges, utf8_char_slices};
    use alloc::vec::Vec;

    #[test]
    fn utf8_char_mode_slices_multibyte_codepoints_and_delimiters() {
        let sel = ranges(b"2-3,5", false).unwrap();
        let mut out = Vec::new();
        utf8_char_slices("aé世b🚀c".as_bytes(), &sel, b":", true, &mut out);
        assert_eq!(out, "é世:🚀".as_bytes());
    }
}
