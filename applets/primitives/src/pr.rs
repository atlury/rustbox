// SPDX-License-Identifier: GPL-3.0-or-later
//! Paginate a page at a time. Form feeds pause individual inputs when merging.
use super::{parse_options, ports, stream, write_fd};
use alloc::{format, string::String, vec, vec::Vec};
use rustbox_sys::primitives::{Access, Sys};
type Result<T> = core::result::Result<T, String>;
enum Record {
    Line(Vec<u8>),
    Break,
    End,
}
struct Input {
    reader: stream::Reader,
    buf: [u8; 4096],
    pos: usize,
    end: usize,
    pending: bool,
    skip_lf: bool,
    eof: bool,
    full: bool,
    unterminated: bool,
}
impl Input {
    fn new(reader: stream::Reader) -> Self {
        Self {
            reader,
            buf: [0; 4096],
            pos: 0,
            end: 0,
            pending: false,
            skip_lf: false,
            eof: false,
            full: false,
            unterminated: false,
        }
    }
    fn next(&mut self) -> Result<Record> {
        if core::mem::take(&mut self.pending) {
            return Ok(Record::Break);
        }
        let mut line = Vec::new();
        loop {
            if self.pos == self.end {
                if self.eof {
                    return Ok(Record::End);
                }
                self.end = self.reader.read(&mut self.buf)?;
                self.pos = 0;
                if self.end == 0 {
                    self.eof = true;
                    self.unterminated = !line.is_empty();
                    return Ok(if line.is_empty() {
                        Record::End
                    } else {
                        Record::Line(line)
                    });
                }
            }
            if core::mem::take(&mut self.skip_lf) && self.buf[self.pos] == b'\n' {
                self.pos += 1;
                continue;
            }
            let rest = &self.buf[self.pos..self.end];
            let n = rest
                .iter()
                .position(|&c| c == 10 || c == 12)
                .unwrap_or(rest.len());
            line.extend_from_slice(&rest[..n]);
            self.pos += n;
            if self.pos == self.end {
                continue;
            }
            let delim = self.buf[self.pos];
            self.pos += 1;
            if delim == 12 {
                self.skip_lf = true;
                if line.is_empty() {
                    return Ok(Record::Break);
                }
                self.pending = true;
            }
            return Ok(Record::Line(line));
        }
    }
}
fn int(v: &[u8]) -> Result<usize> {
    core::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "invalid numeric argument".into())
}
fn dimension(v: &[u8]) -> Result<usize> {
    let n = int(v)?;
    if (1..=1_048_576).contains(&n) {
        Ok(n)
    } else {
        Err("page dimension out of range".into())
    }
}
fn char_width(v: &[u8], width: usize) -> Result<(u8, usize)> {
    let (c, v) = match v.split_first() {
        Some((&c, s)) if !c.is_ascii_digit() => (c, s),
        _ => (9, v),
    };
    Ok((c, if v.is_empty() { width } else { dimension(v)? }))
}
fn spaces(out: &mut Vec<u8>, count: usize) {
    out.resize(out.len() + count, b' ');
}
struct Layout<'a> {
    cols: usize,
    rows: usize,
    length: usize,
    width: usize,
    col_width: usize,
    margin: usize,
    merge: bool,
    across: bool,
    double: bool,
    headers: bool,
    formfeed: bool,
    keep_feed: bool,
    join: bool,
    truncate: bool,
    escape: u8,
    expand: Option<(u8, usize)>,
    compress: Option<(u8, usize)>,
    sep: &'a [u8],
    number: Option<(u8, usize)>,
    first: usize,
    last: usize,
    start: Option<i64>,
}
impl Layout<'_> {
    fn cell(&self, line: &[u8], out: &mut Vec<u8>, num: Option<i64>) -> usize {
        let mut pos = 0;
        if let (Some((sep, digits)), Some(num)) = (self.number, num) {
            let number = format!("{num}");
            let n = number.len().min(digits);
            spaces(out, digits - n);
            out.extend(&number.as_bytes()[number.len() - n..]);
            pos = digits;
            if sep == 9 && self.cols > 1 {
                let n = 8 - pos % 8;
                spaces(out, n);
                pos += n;
            } else {
                out.push(sep);
                pos += if sep == 9 { 8 - pos % 8 } else { 1 };
            }
        }
        let limit = if self.truncate {
            self.col_width + if self.merge { pos } else { 0 }
        } else {
            usize::MAX
        };
        let mut input_pos = 0;
        for &c in line {
            if let Some((tab, stop)) = self.expand
                && (c == tab || c == 9)
            {
                let stop = if c == tab { stop } else { 8 };
                let n = stop - input_pos % stop;
                if n > limit.saturating_sub(pos) {
                    break;
                }
                spaces(out, n);
                pos += n;
                input_pos += n;
                continue;
            }
            if self.escape != 0 && c != 9 && !(32..127).contains(&c) {
                let mut code = [0; 4];
                let n = if self.escape == b'c' && c < 128 {
                    code[0] = b'^';
                    code[1] = c ^ 64;
                    2
                } else {
                    code = [
                        b'\\',
                        b'0' + (c >> 6),
                        b'0' + ((c >> 3) & 7),
                        b'0' + (c & 7),
                    ];
                    4
                };
                if n > limit.saturating_sub(pos) {
                    break;
                }
                out.extend(&code[..n]);
                pos += n;
                input_pos += n;
                continue;
            }
            let next = match c {
                9 => pos + 8 - input_pos % 8,
                8 => pos.saturating_sub(1),
                32..=126 => pos + 1,
                _ => pos,
            };
            if next > limit {
                break;
            }
            input_pos = if next >= pos {
                input_pos + next - pos
            } else {
                input_pos.saturating_sub(1)
            };
            pos = next;
            out.push(c);
        }
        pos
    }
    fn row(&self, cells: &[Option<(&[u8], i64)>], extra_newline: bool) -> Result<()> {
        let mut out = Vec::new();
        spaces(&mut out, self.margin);
        let end = if self.merge {
            cells.len()
        } else {
            cells.iter().rposition(Option::is_some).map_or(0, |v| v + 1)
        };
        let mut prev = 0;
        let mut flush_through = 0;
        for (i, cell) in cells[..end].iter().enumerate() {
            if i > 0 {
                if !self.join {
                    spaces(
                        &mut out,
                        (self.col_width
                            + if self.merge && i == 1 {
                                self.number
                                    .map_or(0, |(c, n)| n + if c == 9 { 8 - n % 8 } else { 1 })
                            } else {
                                0
                            })
                        .saturating_sub(prev),
                    );
                }
                out.extend(self.sep);
                flush_through = out.len();
            }
            prev = match cell {
                Some((data, n)) => self.cell(data, &mut out, (!self.merge || i == 0).then_some(*n)),
                None => 0,
            };
        }
        if let Some((tab, stop)) = self.compress {
            let mut compact = Vec::new();
            let mut col = 0;
            let mut i = 0;
            while i < out.len() {
                if out[i] == b' ' {
                    let begin = i;
                    while i < out.len() && out[i] == b' ' {
                        i += 1;
                    }
                    let end = if i == out.len() {
                        i.min(flush_through.max(begin))
                    } else {
                        i
                    };
                    let goal = col + end - begin;
                    while col < goal {
                        let n = stop - col % stop;
                        if goal - col > 1 && n <= goal - col {
                            compact.push(tab);
                            col += n;
                        } else {
                            compact.push(b' ');
                            col += 1;
                        }
                    }
                } else {
                    let c = out[i];
                    compact.push(c);
                    i += 1;
                    col = match c {
                        9 => col + 8 - col % 8,
                        8 => col.saturating_sub(1),
                        32..=126 => col + 1,
                        _ => col,
                    };
                }
            }
            out = compact;
        }
        out.push(10);
        if self.double && extra_newline {
            out.push(10);
        }
        write_fd(1, &out)
    }
    fn header(&self, date: &[u8], title: &[u8], page: usize) -> Result<()> {
        let label = format!("Page {page}");
        let pad = self
            .width
            .saturating_sub(date.len() + title.len() + label.len());
        let mut out = Vec::new();
        spaces(&mut out, self.margin);
        out.extend(b"\n\n");
        spaces(&mut out, self.margin);
        out.extend(date);
        spaces(&mut out, (pad / 2).max(1));
        out.extend(title);
        spaces(&mut out, (pad - pad / 2).max(1));
        out.extend(label.bytes());
        out.extend(b"\n\n\n");
        write_fd(1, &out)
    }
    fn pages(&self, inputs: &mut [Input], date: &[u8], title: &[u8]) -> Result<()> {
        if inputs.is_empty() {
            return Ok(());
        }
        let mut page = 1;
        let mut number = 1i64;
        while page <= self.last {
            if page == self.first
                && let Some(n) = self.start
            {
                number = n;
            }
            let mut columns = Vec::new();
            let mut feed = false;
            for input in &mut *inputs {
                let mut data = Vec::new();
                let cap = if self.merge {
                    self.rows
                } else {
                    self.rows * self.cols
                };
                let mut coincident = core::mem::take(&mut input.full);
                while data.len() < cap {
                    let next = input.next()?;
                    if core::mem::take(&mut coincident) && matches!(next, Record::Break) {
                        continue;
                    }
                    match next {
                        Record::Line(s) => data.push(s),
                        Record::End => break,
                        Record::Break => {
                            feed = true;
                            break;
                        }
                    }
                }
                if data.len() == cap {
                    if input.pending {
                        input.next()?;
                        feed = true;
                    } else {
                        input.full = true;
                    }
                }
                columns.push(data);
            }
            let n = columns.iter().map(Vec::len).max().unwrap_or(0);
            if n == 0 && !feed {
                break;
            }
            let rows = if self.merge { n } else { n.div_ceil(self.cols) };
            if page >= self.first {
                if self.headers {
                    self.header(date, title, page)?;
                }
                for r in 0..rows {
                    let mut cells = Vec::new();
                    for c in 0..self.cols {
                        let (f, k) = if self.merge {
                            (c, r)
                        } else if self.across {
                            (0, r * self.cols + c)
                        } else {
                            let base = n / self.cols;
                            let rem = n % self.cols;
                            if r >= base + usize::from(c < rem) {
                                cells.push(None);
                                continue;
                            }
                            (0, c * base + rem.min(c) + r)
                        };
                        cells.push(
                            columns[f]
                                .get(k)
                                .map(|v| (v.as_slice(), number.saturating_add(k as i64))),
                        );
                    }
                    self.row(
                        &cells,
                        self.headers || self.cols != 1 || r + 1 < rows || !inputs[0].unterminated,
                    )?;
                }
                if self.headers {
                    if self.formfeed {
                        write_fd(1, &[12])?;
                    } else {
                        let count = self
                            .length
                            .saturating_sub(5 + rows * (1 + usize::from(self.double)));
                        write_fd(1, &vec![10; count])?;
                    }
                } else if feed && self.keep_feed {
                    write_fd(1, &[12])?;
                }
            }
            number = number.saturating_add(n as i64);
            page += 1;
        }
        Ok(())
    }
}
pub fn run(args: &[&[u8]]) -> Result<()> {
    let mut normalized = Vec::new();
    let mut options = true;
    let mut literal = false;
    for &arg in args {
        let legacy = options && !literal && arg.len() > 1 && arg[1].is_ascii_digit();
        let val = if legacy && arg[0] == b'+' {
            [b"--pages=".as_slice(), &arg[1..]].concat()
        } else if legacy && arg[0] == b'-' && arg[1..].iter().all(u8::is_ascii_digit) {
            [b"--columns=".as_slice(), &arg[1..]].concat()
        } else {
            arg.to_vec()
        };
        if options && !literal && arg == b"--" {
            options = false;
        }
        literal = options
            && !literal
            && ([
                b"-D".as_slice(),
                b"-h",
                b"-l",
                b"-N",
                b"-o",
                b"-w",
                b"-W",
                b"--header",
                b"--date-format",
                b"--pages",
                b"--columns",
                b"--length",
                b"--first-line-number",
                b"--indent",
                b"--width",
                b"--page-width",
            ]
            .contains(&arg));
        normalized.push(val);
    }
    let args: Vec<_> = normalized.iter().map(Vec::as_slice).collect();
    let opt = parse_options(
        &args,
        &[
            (1, b"pages"),
            (2, b"columns"),
            (b'a', b"across"),
            (b'b', b""),
            (b'c', b"show-control-chars"),
            (b'd', b"double-space"),
            (b'D', b"date-format"),
            (b'e', b"expand-tabs"),
            (b'i', b"output-tabs"),
            (b'F', b"form-feed"),
            (b'f', b""),
            (b'h', b"header"),
            (b'J', b"join-lines"),
            (b'l', b"length"),
            (b'm', b"merge"),
            (b'n', b"number-lines"),
            (b'N', b"first-line-number"),
            (b'o', b"indent"),
            (b'r', b"no-file-warnings"),
            (b's', b"separator"),
            (b'S', b"sep-string"),
            (b't', b"omit-header"),
            (b'T', b"omit-pagination"),
            (b'v', b"show-nonprinting"),
            (b'w', b"width"),
            (b'W', b"page-width"),
        ],
        false,
        b"\x01\x02DhlNowW",
        b"einsS",
        b"einsS",
    )?;
    if opt.info(
        b"pr [OPTION]... [FILE]...\nPaginate files, arrange columns or merge files side by side.\n",
    )? {
        return Ok(());
    }
    let val = |k| {
        opt.values
            .iter()
            .rev()
            .find(|(key, _)| *key == k)
            .map(|(_, v)| *v)
    };
    let flag = |k| opt.flags.contains(&k);
    let files = if opt.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        opt.operands.clone()
    };
    let merge = flag(b'm');
    if merge && (flag(2) || flag(b'a')) {
        return Err("cannot combine merge with columns or across".into());
    }
    let cols = if merge {
        files.len()
    } else {
        val(2).map(dimension).transpose()?.unwrap_or(1)
    };
    let length = val(b'l').map(dimension).transpose()?.unwrap_or(66);
    let width = val(b'W')
        .or(val(b'w'))
        .map(dimension)
        .transpose()?
        .unwrap_or(72);
    let join = flag(b'J') || flag(b's') && !flag(b'w') && !flag(b'W') && !flag(b'S');
    let sep = val(b'S').or(val(b's')).filter(|s| !s.is_empty()).unwrap_or(
        if flag(b'S') || flag(b's') && !join {
            b""
        } else if join {
            b"\t"
        } else {
            b" "
        },
    );
    let num = flag(b'n')
        .then(|| char_width(val(b'n').unwrap_or(b""), 5))
        .transpose()?;
    let num_width = num.map_or(0, |(c, n)| n + if c == 9 { 8 - n % 8 } else { 1 });
    let col_width =
        width.saturating_sub((cols - 1) * sep.len() + if merge { num_width } else { 0 }) / cols;
    if col_width == 0 {
        return Err("page width too narrow".into());
    }
    let headers = length > 10 && !flag(b't') && !flag(b'T');
    let double = flag(b'd');
    let mut range = val(1).unwrap_or(b"1").splitn(2, |&b| b == b':');
    let first = int(range.next().unwrap())?;
    let last = range.next().map(int).transpose()?.unwrap_or(usize::MAX);
    if first == 0 || first > last {
        return Err("invalid page range".into());
    }
    let sys = Sys::confine(Access::NamedInputs)?;
    let zone = ports::local_zone(&sys);
    let now = Sys::wall_time().map_err(|_| "cannot read clock")?;
    let layout = Layout {
        cols,
        rows: ((length - if headers { 10 } else { 0 }) / (1 + usize::from(double))).max(1),
        length,
        width,
        col_width,
        merge,
        across: flag(b'a'),
        headers,
        margin: val(b'o').map(int).transpose()?.unwrap_or(0),
        double,
        formfeed: flag(b'F') || flag(b'f'),
        keep_feed: length <= 10
            || opt.flags.iter().rev().find(|&&k| k == b't' || k == b'T') != Some(&b'T'),
        join,
        truncate: !join && (cols > 1 || flag(b'W')),
        escape: if flag(b'c') {
            b'c'
        } else if flag(b'v') {
            b'v'
        } else {
            0
        },
        expand: (flag(b'e') || cols > 1 && sep != b"\t")
            .then(|| char_width(val(b'e').unwrap_or(b""), 8))
            .transpose()?,
        compress: (flag(b'i') || cols > 1)
            .then(|| char_width(val(b'i').unwrap_or(b""), 8))
            .transpose()?,
        number: num,
        sep,
        first,
        last,
        start: val(b'N')
            .map(|s| {
                core::str::from_utf8(s)
                    .ok()
                    .and_then(|s| s.parse::<i32>().ok())
                    .map(i64::from)
                    .ok_or("invalid first line number")
            })
            .transpose()?,
    };
    if layout.margin > 1_048_576 {
        return Err("margin out of range".into());
    }
    let fmt = val(b'D').unwrap_or(b"%Y-%m-%d %H:%M");
    let opened = stream::confine(&files)?;
    let mut inputs = Vec::new();
    let mut failed = false;
    for (&name, pin) in files.iter().zip(opened) {
        match pin.open() {
            Ok(r) => {
                if merge {
                    inputs.push(Input::new(r));
                } else {
                    let (sec, ns) = if headers && name != b"-" {
                        r.modified()?
                    } else {
                        now
                    };
                    let date = ports::date::format_date_with_tz_rule(sec, ns, fmt, &zone);
                    layout.pages(
                        &mut [Input::new(r)],
                        &date,
                        val(b'h').unwrap_or(if name == b"-" { b"" } else { name }),
                    )?;
                }
            }
            Err(e) => {
                failed = true;
                if !flag(b'r') {
                    write_fd(2, &[b"pr: ", name, b": ", e.as_bytes(), b"\n"].concat())?;
                }
            }
        }
    }
    if merge && !inputs.is_empty() {
        let mut layout = layout;
        layout.cols = inputs.len();
        let date = ports::date::format_date_with_tz_rule(now.0, now.1, fmt, &zone);
        layout.pages(&mut inputs, &date, val(b'h').unwrap_or(b""))?;
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}
