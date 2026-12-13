// SPDX-License-Identifier: GPL-3.0-or-later
use super::{filter_input, options, records::Records, stream, write_fd};
use alloc::{string::String, vec::Vec};
use core::{cmp::Ordering, ops::Range};

#[derive(Clone, Copy)]
enum Separator {
    Blanks,
    Whole,
    Byte(u8),
}
struct Row {
    data: Vec<u8>,
    fields: Vec<Range<usize>>,
}
impl Row {
    fn new(data: Vec<u8>, sep: Separator) -> Self {
        let mut fields = Vec::new();
        let mut start = 0;
        match sep {
            Separator::Whole => fields.push(0..data.len()),
            Separator::Byte(sep) if !data.is_empty() => {
                for (i, b) in data.iter().enumerate() {
                    if *b == sep {
                        fields.push(start..i);
                        start = i + 1;
                    }
                }
                fields.push(start..data.len());
            }
            Separator::Blanks => {
                for (i, b) in data.iter().enumerate() {
                    if matches!(b, b' ' | b'\t' | b'\n') {
                        if i > start {
                            fields.push(start..i);
                        }
                        start = i + 1;
                    }
                }
                if start < data.len() {
                    fields.push(start..data.len());
                }
            }
            _ => {}
        }
        Self { data, fields }
    }
    fn get(&self, index: usize) -> &[u8] {
        self.fields
            .get(index)
            .map_or(b"", |r| &self.data[r.clone()])
    }
}
#[derive(Clone, Copy)]
enum Column {
    Key,
    Field(usize, usize),
}
fn index(raw: &[u8]) -> Result<usize, String> {
    if !raw.iter().all(u8::is_ascii_digit) {
        return Err("join: invalid field number".into());
    }
    core::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .and_then(|v| v.checked_sub(1))
        .ok_or_else(|| "join: field numbers start at one".into())
}
struct Layout<'a> {
    keys: [usize; 2],
    sep: Separator,
    delim: u8,
    auto: Option<[usize; 2]>,
    columns: Vec<Column>,
    empty: &'a [u8],
    ignore_case: bool,
}
impl Layout<'_> {
    fn compare(&self, a: &[u8], b: &[u8]) -> Ordering {
        if self.ignore_case {
            a.iter()
                .map(u8::to_ascii_uppercase)
                .cmp(b.iter().map(u8::to_ascii_uppercase))
        } else {
            a.cmp(b)
        }
    }
    fn output(&self, rows: [Option<&Row>; 2]) -> Result<(), String> {
        let sep = match self.sep {
            Separator::Byte(b) => b,
            _ => b' ',
        };
        let key = if let Some(r) = rows[0] {
            r.get(self.keys[0])
        } else {
            rows[1].map_or(b"".as_slice(), |r| r.get(self.keys[1]))
        };
        let mut out = Vec::new();
        let mut first = true;
        let mut push = |v: &[u8]| {
            if !first {
                out.push(sep);
            }
            out.extend_from_slice(if v.is_empty() { self.empty } else { v });
            first = false;
        };
        if self.columns.is_empty() {
            push(key);
            for (i, row) in rows.into_iter().enumerate() {
                let n = self
                    .auto
                    .map_or_else(|| row.map_or(0, |r| r.fields.len()), |ns| ns[i]);
                for j in 0..n {
                    if j != self.keys[i] {
                        push(row.map_or(b"", |r| r.get(j)));
                    }
                }
            }
        } else {
            for &col in &self.columns {
                push(match col {
                    Column::Key => key,
                    Column::Field(i, j) => rows[i].map_or(b"", |r| r.get(j)),
                });
            }
        }
        out.push(self.delim);
        write_fd(1, &out)
    }
}
struct Source {
    input: Records,
    side: usize,
    current: Option<Row>,
    warned: bool,
}
impl Source {
    fn advance(
        &mut self,
        l: &Layout<'_>,
        check: bool,
        strict: bool,
    ) -> Result<Option<Row>, String> {
        let mut bytes = Vec::new();
        let next = if self.input.next(l.delim, &mut bytes)? {
            Some(Row::new(bytes, l.sep))
        } else {
            None
        };
        if check
            && !self.warned
            && let (Some(old), Some(new)) = (&self.current, &next)
            && l.compare(old.get(l.keys[self.side]), new.get(l.keys[self.side]))
                == Ordering::Greater
        {
            if strict {
                return Err("join: input is not sorted".into());
            }
            write_fd(2, b"join: input is not sorted\n")?;
            self.warned = true;
        }
        Ok(core::mem::replace(&mut self.current, next))
    }
}
pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    const HEADER: u8 = 128;
    const STRICT: u8 = 129;
    const UNCHECK: u8 = 130;
    let opt = options(
        args,
        &[
            (b'1', b""),
            (b'2', b""),
            (b'j', b""),
            (b'a', b""),
            (b'v', b""),
            (b'e', b""),
            (b'i', b"ignore-case"),
            (b'o', b""),
            (b't', b""),
            (b'z', b"zero-terminated"),
            (HEADER, b"header"),
            (STRICT, b"check-order"),
            (UNCHECK, b"nocheck-order"),
        ],
        false,
        b"12javeot",
    )?;
    if opt.info(b"join [-iz] [-1 FIELD] [-2 FIELD] [-j FIELD] [-a N|-v N] [-t SEP] [-e STR] [-o FORMAT] FILE1 FILE2\n")?{return Ok(());}
    if opt.operands.len() != 2 || opt.operands.iter().all(|&p| p == b"-") {
        return Err("join: expected two inputs with at most one stdin".into());
    }
    let mut layout = Layout {
        keys: [0; 2],
        sep: Separator::Blanks,
        delim: if opt.flags.contains(&b'z') { 0 } else { b'\n' },
        auto: None,
        columns: Vec::new(),
        empty: b"",
        ignore_case: opt.flags.contains(&b'i'),
    };
    let mut unpaired = [false; 2];
    let paired = !opt.flags.contains(&b'v');
    for &(k, v) in &opt.values {
        match k {
            b'1' | b'2' => layout.keys[(k - b'1') as usize] = index(v)?,
            b'j' => layout.keys = [index(v)?; 2],
            b'a' | b'v' => {
                let side = index(v)?;
                *unpaired.get_mut(side).ok_or("join: expected file 1 or 2")? = true;
            }
            b'e' => layout.empty = v,
            b't' => {
                layout.sep = match v {
                    [] => Separator::Whole,
                    [b] => Separator::Byte(*b),
                    b"\\0" => Separator::Byte(0),
                    _ => return Err("join: expected a one-byte delimiter".into()),
                }
            }
            b'o' if v == b"auto" => layout.auto = Some([0; 2]),
            b'o' => {
                for col in v.split(|b| matches!(b, b',' | b' ' | b'\t')) {
                    layout.columns.push(match col {
                        b"0" => Column::Key,
                        [f @ (b'1' | b'2'), b'.', rest @ ..] => {
                            Column::Field((f - b'1') as usize, index(rest)?)
                        }
                        _ => return Err("join: invalid output field".into()),
                    });
                }
            }
            _ => {}
        }
    }
    let pins = stream::confine(&opt.operands)?;
    let mut a = Source {
        input: Records::new(filter_input(&pins[0])?),
        side: 0,
        current: None,
        warned: false,
    };
    let mut b = Source {
        input: Records::new(filter_input(&pins[1])?),
        side: 1,
        current: None,
        warned: false,
    };
    a.advance(&layout, false, false)?;
    b.advance(&layout, false, false)?;
    if layout.auto.is_some() {
        layout.auto =
            Some([a.current.as_ref(), b.current.as_ref()].map(|r| r.map_or(0, |r| r.fields.len())));
    }
    if opt.flags.contains(&HEADER) && (a.current.is_some() || b.current.is_some()) {
        layout.output([a.current.as_ref(), b.current.as_ref()])?;
        a.advance(&layout, false, false)?;
        b.advance(&layout, false, false)?;
    }
    let mode = opt
        .flags
        .iter()
        .rev()
        .find(|&&k| k == STRICT || k == UNCHECK)
        .copied();
    let strict = mode == Some(STRICT);
    let mut check = strict;
    while a.current.is_some() || b.current.is_some() {
        let ord = match (&a.current, &b.current) {
            (Some(x), Some(y)) => layout.compare(x.get(layout.keys[0]), y.get(layout.keys[1])),
            (Some(_), None) => Ordering::Less,
            _ => Ordering::Greater,
        };
        if ord != Ordering::Equal {
            check |= mode != Some(UNCHECK) && a.current.is_some() && b.current.is_some();
            let side = usize::from(ord == Ordering::Greater);
            if unpaired[side] {
                layout.output([
                    a.current.as_ref().filter(|_| side == 0),
                    b.current.as_ref().filter(|_| side == 1),
                ])?;
            }
            if side == 0 {
                a.advance(&layout, check, strict)?;
            } else {
                b.advance(&layout, check, strict)?;
            }
        } else {
            let key = a.current.as_ref().unwrap().get(layout.keys[0]).to_vec();
            let mut right_group = Vec::new();
            while b
                .current
                .as_ref()
                .is_some_and(|r| layout.compare(r.get(layout.keys[1]), &key) == Ordering::Equal)
            {
                let old = b.advance(&layout, check, strict)?.unwrap();
                if paired {
                    right_group.push(old);
                }
            }
            while a
                .current
                .as_ref()
                .is_some_and(|r| layout.compare(r.get(layout.keys[0]), &key) == Ordering::Equal)
            {
                for right in &right_group {
                    layout.output([a.current.as_ref(), Some(right)])?;
                }
                a.advance(&layout, check, strict)?;
            }
        }
    }
    if a.warned || b.warned {
        stream::exit(1);
    }
    Ok(())
}
