// SPDX-License-Identifier: GPL-3.0-or-later
use super::{filter_input, options, records::Records, stream, write_fd};
use alloc::{string::String, vec::Vec};

#[path = "../../../engines/uutils-0.13.0/fmt/src/linebreak.rs"]
mod linebreak;
#[path = "../../../engines/uutils-0.13.0/fmt/src/parasplit.rs"]
mod parasplit;
type FileOrStdReader = Records;
type IoResult<T> = Result<T, String>;

struct Output(Vec<u8>);
impl Output {
    fn write_all(&mut self, data: &[u8]) -> IoResult<()> {
        if self.0.len().saturating_add(data.len()) > 8192 {
            self.flush()?;
        }
        if data.len() > 8192 {
            return write_fd(1, data);
        }
        self.0.extend_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> IoResult<()> {
        write_fd(1, &self.0)?;
        self.0.clear();
        Ok(())
    }
}

struct FmtOptions {
    crown: bool,
    tagged: bool,
    mail: bool,
    split_only: bool,
    prefix: Option<Vec<u8>>,
    xprefix: bool,
    anti_prefix: Option<Vec<u8>>,
    xanti_prefix: bool,
    uniform: bool,
    quick: bool,
    width: usize,
    goal: usize,
    tabwidth: usize,
}
fn number(s: &[u8]) -> IoResult<usize> {
    core::str::from_utf8(s)
        .ok()
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| "fmt: invalid width".into())
}
pub fn run(args: &[&[u8]]) -> IoResult<()> {
    let (legacy, rest) = match args.split_first() {
        Some((arg, rest))
            if arg.len() > 1 && arg[0] == b'-' && arg[1..].iter().all(u8::is_ascii_digit) =>
        {
            (Some(number(&arg[1..])?), rest)
        }
        _ => (None, args),
    };
    let mut opts = options(
        rest,
        &[
            (b'c', b"crown-margin"),
            (b't', b"tagged-paragraph"),
            (b's', b"split-only"),
            (b'u', b"uniform-spacing"),
            (b'w', b"width"),
            (b'g', b"goal"),
            (b'p', b"prefix"),
        ],
        false,
        b"wgp",
    )?;
    if opts.info(
        b"fmt [-ctsu] [-w WIDTH] [-g GOAL] [-p PREFIX] [FILE...]\nReflow input paragraphs.\n",
    )? {
        return Ok(());
    }
    let val = |k| {
        opts.values
            .iter()
            .rev()
            .find(|(key, _)| *key == k)
            .map(|(_, s)| *s)
    };
    let width = val(b'w').map(number).transpose()?.or(legacy);
    let goal = val(b'g').map(number).transpose()?;
    if width.is_some_and(|w| w > 2500) || goal.is_some_and(|g| g > width.unwrap_or(75)) {
        return Err("fmt: width or goal out of range".into());
    }
    let width = width.unwrap_or_else(|| goal.map_or(75, |g| g + 10));
    let fmt = FmtOptions {
        width,
        goal: goal.unwrap_or(width * 187 / 200),
        tabwidth: 8,
        split_only: opts.flags.contains(&b's'),
        uniform: opts.flags.contains(&b'u'),
        crown: opts.flags.contains(&b'c') && !opts.flags.contains(&b's'),
        tagged: opts.flags.contains(&b't') && !opts.flags.iter().any(|&b| b == b'c' || b == b's'),
        prefix: val(b'p').map(<[u8]>::to_vec),
        mail: false,
        xprefix: false,
        anti_prefix: None,
        xanti_prefix: false,
        quick: false,
    };
    if opts.operands.is_empty() {
        opts.operands.push(b"-");
    }
    let files = stream::confine(&opts.operands)?;
    let mut out = Output(Vec::new());
    let mut failed = false;
    for (name, file) in opts.operands.into_iter().zip(files) {
        let read = |e: &str| -> IoResult<()> {
            write_fd(2, b"fmt: ")?;
            write_fd(2, name)?;
            write_fd(2, b": ")?;
            write_fd(2, e.as_bytes())?;
            write_fd(2, b"\n")
        };
        let mut input = match filter_input(&file) {
            Ok(f) => Records::new(f),
            Err(e) => {
                read(&e)?;
                failed = true;
                continue;
            }
        };
        for paragraph in parasplit::ParagraphStream::new(&fmt, &mut input) {
            match paragraph {
                Ok(p) => linebreak::break_lines(&p, &fmt, &mut out)?,
                Err(parasplit::ParagraphStreamError::NoFormatLine(line)) => {
                    out.write_all(&line.line)?;
                    if line.newline {
                        out.write_all(b"\n")?;
                    }
                }
                Err(parasplit::ParagraphStreamError::IoError(e)) => {
                    read(&e)?;
                    failed = true;
                    break;
                }
            }
        }
        out.flush()?;
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}
