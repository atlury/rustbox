// SPDX-License-Identifier: GPL-3.0-or-later
use super::{common::inherited_locale, options, records::Records, stream, write_fd};
use alloc::{string::String, vec::Vec};
use rustbox_core::{locale::LocaleKind, mcel::decode_utf8_char};

#[derive(Default)]
struct Cursor {
    position: usize,
    range: usize,
    emitted: Option<usize>,
}

impl Cursor {
    // A no-partial byte range selects a scalar iff it selects its final byte.
    fn select(
        &mut self,
        mut data: &[u8],
        ranges: &[Range],
        chars: bool,
        utf8: bool,
        sep: &[u8],
        out: &mut Vec<u8>,
    ) {
        let plain = !utf8 || data.is_ascii();
        while !data.is_empty() {
            let Some(r) = ranges.get(self.range) else {
                self.position = 1; // Nonempty input still needs a terminator.
                return;
            };
            if self.position >= r.hi {
                self.range += 1;
                continue;
            }
            let n = if plain {
                let stop = if self.position < r.lo - 1 {
                    r.lo - 1
                } else {
                    r.hi
                };
                data.len().min(stop - self.position)
            } else {
                decode_utf8_char(data).map_or(1, |(_, n)| n)
            };
            self.position = self
                .position
                .saturating_add(if chars && !plain { 1 } else { n });
            while ranges.get(self.range).is_some_and(|r| r.hi < self.position) {
                self.range += 1;
            }
            if ranges
                .get(self.range)
                .is_some_and(|r| r.lo <= self.position)
            {
                if self.emitted.is_some_and(|i| i != self.range) {
                    out.extend_from_slice(sep);
                }
                self.emitted = Some(self.range);
                out.extend_from_slice(&data[..n]);
            }
            data = &data[n..];
        }
    }
}

fn positions(
    input: stream::Reader,
    ranges: &[Range],
    delim: u8,
    chars: bool,
    utf8: bool,
    sep: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let mut buf = alloc::vec![0; 65536];
    let mut cursor = Cursor::default();
    let mut carry = 0;
    loop {
        let n = input.read(&mut buf[carry..])?;
        let len = carry + n;
        carry = if utf8 && n > 0 {
            (1..=3.min(len))
                .find(|&k| rustbox_core::wc_core::incomplete_utf8_tail(&buf[len - k..len]))
                .unwrap_or(0)
        } else {
            0
        };
        let mut part = &buf[..len - carry];
        while let Some(i) = rustbox_sedes::bytes::memchr(delim, part) {
            cursor.select(&part[..i], ranges, chars, utf8, sep, out);
            out.push(delim);
            cursor = Cursor::default();
            part = &part[i + 1..];
            if out.len() >= 65536 {
                write_fd(1, out)?;
                out.clear();
            }
        }
        cursor.select(part, ranges, chars, utf8, sep, out);
        if n == 0 && cursor.position != 0 {
            out.push(delim);
        }
        if !out.is_empty() {
            write_fd(1, out)?;
            out.clear();
        }
        if n == 0 {
            return Ok(());
        }
        buf.copy_within(len - carry..len, 0);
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
    const OUTPUT: u8 = b'O';
    let mut opt = options(
        args,
        &[
            (b'b', b"bytes"),
            (b'c', b"characters"),
            (b'f', b"fields"),
            (b'F', b""),
            (b'w', b"whitespace-delimited"),
            (b'd', b"delimiter"),
            (b'n', b"no-partial"),
            (b's', b"only-delimited"),
            (b'z', b"zero-terminated"),
            (COMPLEMENT, b"complement"),
            (OUTPUT, b"output-delimiter"),
        ],
        false,
        &[b'b', b'c', b'f', b'F', b'd', OUTPUT],
    )?;
    if opt.info(b"cut {-b LIST|-c LIST|-f LIST|-F LIST} [-snzw] [-d DELIM] [--complement] [--output-delimiter=STR] [FILE...]\n")? {return Ok(());}
    let mut modes = opt.values.iter().filter(|(k, _)| b"bcfF".contains(k));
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
    let fields = matches!(mode, b'f' | b'F');
    let blanks = opt.flags.contains(&b'w') || (mode == b'F' && value(b'd').is_none());
    if blanks && value(b'd').is_some() {
        return Err("cut: -d and -w are mutually exclusive".into());
    }
    let explicit = value(OUTPUT);
    let default = [field];
    let sep = match explicit {
        Some([]) => b"\0",
        Some(s) => s,
        None if mode == b'F' => b" ",
        None => &default,
    };
    let suppress = opt.flags.contains(&b's');
    if !fields && (suppress || blanks || value(b'd').is_some()) {
        return Err("cut: delimiter options require fields".into());
    }
    let delim = if opt.flags.contains(&b'z') { 0 } else { b'\n' };
    if opt.operands.is_empty() {
        opt.operands.push(b"-");
    }
    let utf8 =
        (mode == b'c' || opt.flags.contains(&b'n')) && inherited_locale() == LocaleKind::Utf8;
    let files = stream::confine(&opt.operands)?;
    let mut record = Vec::new();
    let mut out_buf = Vec::with_capacity(65536);
    let mut failed = false;
    for (name, file) in opt.operands.iter().zip(files) {
        let reader = match super::filter_input(&file) {
            Ok(r) => r,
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
        if !fields {
            positions(
                reader,
                &selections,
                delim,
                mode == b'c',
                utf8,
                if explicit.is_some() { sep } else { b"" },
                &mut out_buf,
            )?;
            continue;
        }
        let mut input = Records::new(reader);
        if !blanks && field == delim {
            if !out_buf.is_empty() {
                write_fd(1, &out_buf)?;
                out_buf.clear();
            }
            same_delimiter(&mut input, &selections, delim, sep, suppress)?;
            continue;
        }
        while input.next(delim, &mut record)? {
            let find = |s: &[u8]| {
                if blanks {
                    s.iter().position(|b| matches!(b, b' ' | b'\t'))
                } else {
                    rustbox_sedes::bytes::memchr(field, s)
                }
            };
            let mut hit = find(&record);
            if hit.is_none() {
                if suppress {
                    continue;
                }
                out_buf.extend_from_slice(&record);
            } else {
                let mut spans = selections.iter().peekable();
                let mut first = true;
                let mut pos = 1usize;
                let (mut start, mut previous) = (0, 0);
                loop {
                    let end = hit.map_or(record.len(), |h| start + h);
                    while spans.peek().is_some_and(|s| s.hi < pos) {
                        spans.next();
                    }
                    let Some(span) = spans.peek() else { break };
                    if span.lo <= pos {
                        if !first {
                            // The archived -F extension preserves internal separators.
                            out_buf.extend_from_slice(if mode == b'F' && span.lo < pos {
                                &record[previous..start]
                            } else {
                                sep
                            });
                        }
                        out_buf.extend_from_slice(&record[start..end]);
                        first = false;
                    }
                    if hit.is_none() {
                        break;
                    }
                    previous = end;
                    start = end + 1;
                    if blanks {
                        while matches!(record.get(start), Some(b' ' | b'\t')) {
                            start += 1;
                        }
                    }
                    pos += 1;
                    hit = find(&record[start..]);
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
    use super::{Cursor, ranges};
    use alloc::vec::Vec;

    #[test]
    fn utf8_char_mode_slices_multibyte_codepoints_and_delimiters() {
        let sel = ranges(b"2-3,5", false).unwrap();
        let mut out = Vec::new();
        Cursor::default().select("aé世b🚀c".as_bytes(), &sel, true, true, b":", &mut out);
        assert_eq!(out, "é世:🚀".as_bytes());
    }
}
