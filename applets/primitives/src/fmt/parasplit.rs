// SPDX-License-Identifier: MIT
// Copyright (c) uutils developers
// Permission is hereby granted, free of charge, to any person obtaining a copy of
// this software and associated documentation files (the "Software"), to deal in
// the Software without restriction, including without limitation the rights to
// use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
// the Software, and to permit persons to whom the Software is furnished to do so,
// subject to the above copyright notice and this permission notice being included.
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

use super::{FileOrStdReader, FmtOptions};
use alloc::{string::String, vec::Vec};
use core::iter::Peekable;
use core::slice::Iter;

#[inline]
fn advance_indent(width: usize, byte: u8, tabwidth: usize) -> usize {
    if byte == b'\t' {
        (width / tabwidth + 1) * tabwidth
    } else {
        width + 1
    }
}

fn indent_width(bytes: &[u8], tabwidth: usize) -> usize {
    let mut width = 0;
    for &b in bytes {
        width = advance_indent(width, b, tabwidth);
    }
    width
}

#[inline]
fn is_fmt_whitespace_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

#[derive(Debug)]
pub enum Line {
    FormatLine(FileLine),
    NoFormatLine(NoFormatLine),
}

#[derive(Debug)]
pub struct NoFormatLine {
    pub line: Vec<u8>,
    pub newline: bool,
}

#[derive(Debug)]
pub struct FileLine {
    line: Vec<u8>,
    indent_end: usize,
    prefix_indent_end: usize,
    indent_len: usize,
    prefix_len: usize,
}

pub struct FileLines<'a> {
    opts: &'a FmtOptions,
    reader: &'a mut FileOrStdReader,
}

impl FileLines<'_> {
    fn new<'b>(opts: &'b FmtOptions, reader: &'b mut FileOrStdReader) -> FileLines<'b> {
        FileLines { opts, reader }
    }

    fn match_prefix(&self, line: &[u8]) -> (bool, usize) {
        let Some(prefix) = &self.opts.prefix else {
            return (true, 0);
        };
        if line.starts_with(prefix) {
            return (true, 0);
        }
        for (i, &b) in line.iter().enumerate() {
            if line[i..].starts_with(prefix) {
                return (true, i);
            } else if !is_fmt_whitespace_byte(b) {
                break;
            }
        }
        (false, 0)
    }

    fn compute_indent(&self, bytes: &[u8], prefix_end: usize) -> (usize, usize, usize) {
        let mut prefix_len = 0;
        let mut indent_len = 0;
        for (idx, &byte) in bytes.iter().enumerate() {
            if idx == prefix_end {
                prefix_len = indent_len;
            }
            if idx >= prefix_end && !is_fmt_whitespace_byte(byte) {
                return (idx, prefix_len, indent_len);
            }
            indent_len = advance_indent(indent_len, byte, self.opts.tabwidth);
        }
        if bytes.len() == prefix_end {
            prefix_len = indent_len;
        }
        (bytes.len(), prefix_len, indent_len)
    }
}

impl Iterator for FileLines<'_> {
    type Item = Result<Line, String>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut n = Vec::new();
        match self.reader.next(b'\n', &mut n) {
            Ok(false) => return None,
            Ok(_) => {}
            Err(e) => return Some(Err(e)),
        }
        let has_newline = self.reader.terminated();

        if n.iter().all(|&b| is_fmt_whitespace_byte(b)) {
            return Some(Ok(Line::NoFormatLine(NoFormatLine {
                line: Vec::new(),
                newline: true,
            })));
        }

        let (pmatch, poffset) = self.match_prefix(&n);
        if !pmatch {
            return Some(Ok(Line::NoFormatLine(NoFormatLine {
                line: n,
                newline: has_newline,
            })));
        }

        let prefix_end = poffset + self.opts.prefix.as_ref().map_or(0, Vec::len);
        if n[prefix_end..].iter().all(|&b| is_fmt_whitespace_byte(b)) {
            return Some(Ok(Line::NoFormatLine(NoFormatLine {
                line: n,
                newline: true,
            })));
        }

        let (indent_end, prefix_len, indent_len) = self.compute_indent(&n, prefix_end);
        Some(Ok(Line::FormatLine(FileLine {
            line: n,
            indent_end,
            prefix_indent_end: poffset,
            indent_len,
            prefix_len,
        })))
    }
}

#[derive(Debug)]
pub struct Paragraph {
    lines: Vec<Vec<u8>>,
    pub init_str: Vec<u8>,
    pub init_len: usize,
    init_end: usize,
    pub indent_str: Vec<u8>,
    pub indent_len: usize,
    indent_end: usize,
}

pub struct ParagraphStream<'a> {
    lines: Peekable<FileLines<'a>>,
    opts: &'a FmtOptions,
}

impl ParagraphStream<'_> {
    pub fn new<'b>(opts: &'b FmtOptions, reader: &'b mut FileOrStdReader) -> ParagraphStream<'b> {
        ParagraphStream {
            lines: FileLines::new(opts, reader).peekable(),
            opts,
        }
    }
}

pub enum ParagraphStreamError {
    NoFormatLine(NoFormatLine),
    IoError(String),
}

impl Iterator for ParagraphStream<'_> {
    type Item = Result<Paragraph, ParagraphStreamError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.lines.peek()? {
            Err(_) => {
                let Some(Err(e)) = self.lines.next() else {
                    unreachable!();
                };
                return Some(Err(ParagraphStreamError::IoError(e)));
            }
            Ok(Line::FormatLine(_)) => {}
            Ok(Line::NoFormatLine(_)) => {
                let Some(Ok(Line::NoFormatLine(nfl))) = self.lines.next() else {
                    unreachable!();
                };
                return Some(Err(ParagraphStreamError::NoFormatLine(nfl)));
            }
        }

        let mut init_str = Vec::new();
        let mut init_end = 0;
        let mut init_len = 0;
        let mut indent_str = Vec::new();
        let mut indent_end = 0;
        let mut indent_len = 0;
        let mut prefix_len = 0;
        let mut prefix_indent_end = 0;
        let mut p_lines = Vec::new();
        let mut second_done = false;

        while let Some(Ok(Line::FormatLine(fl))) = self.lines.peek() {
            if p_lines.is_empty() {
                if self.opts.crown || self.opts.tagged {
                    init_str.extend_from_slice(&fl.line[..fl.indent_end]);
                    init_len = fl.indent_len;
                    init_end = fl.indent_end;
                } else {
                    second_done = true;
                }

                indent_str.extend_from_slice(&fl.line[..fl.indent_end]);
                indent_len = fl.indent_len;
                indent_end = fl.indent_end;
                prefix_len = fl.prefix_len;
                prefix_indent_end = fl.prefix_indent_end;

                if self.opts.tagged {
                    let prefix_end = indent_str
                        .iter()
                        .rposition(|&b| !is_fmt_whitespace_byte(b))
                        .map_or(0, |i| i + 1);
                    indent_str.truncate(prefix_end);
                    indent_len = indent_width(&indent_str, self.opts.tabwidth);
                    if fl.indent_len == 0 {
                        indent_str.extend_from_slice(b"   ");
                        indent_len = 3;
                    }
                }
            } else if !second_done {
                if prefix_len != fl.prefix_len || prefix_indent_end != fl.prefix_indent_end {
                    break;
                }
                if self.opts.tagged && init_len == fl.indent_len && init_end == fl.indent_end {
                    break;
                }
                indent_str.clear();
                indent_str.extend_from_slice(&fl.line[..fl.indent_end]);
                indent_len = fl.indent_len;
                indent_end = fl.indent_end;
                second_done = true;
            } else if indent_end != fl.indent_end
                || prefix_indent_end != fl.prefix_indent_end
                || indent_len != fl.indent_len
                || prefix_len != fl.prefix_len
            {
                break;
            }

            let Some(Ok(Line::FormatLine(fl))) = self.lines.next() else {
                unreachable!();
            };
            p_lines.push(fl.line);
            if self.opts.split_only {
                break;
            }
        }

        Some(Ok(Paragraph {
            lines: p_lines,
            init_str,
            init_len,
            init_end,
            indent_str,
            indent_len,
            indent_end,
        }))
    }
}

pub struct ParaWords<'a> {
    opts: &'a FmtOptions,
    para: &'a Paragraph,
    words: Vec<WordInfo<'a>>,
}

impl<'a> ParaWords<'a> {
    pub fn new(opts: &'a FmtOptions, para: &'a Paragraph) -> Self {
        let mut pw = ParaWords {
            opts,
            para,
            words: Vec::new(),
        };
        pw.create_words();
        pw
    }

    fn create_words(&mut self) {
        self.words.extend(if self.opts.crown || self.opts.tagged {
            WordSplit::new(self.opts, &self.para.lines[0][self.para.init_end..])
        } else {
            WordSplit::new(self.opts, &self.para.lines[0][self.para.indent_end..])
        });
        if self.para.lines.len() > 1 {
            let indent_end = self.para.indent_end;
            let opts = self.opts;
            self.words.extend(
                self.para
                    .lines
                    .iter()
                    .skip(1)
                    .flat_map(|x| WordSplit::new(opts, &x[indent_end..])),
            );
        }
    }

    pub fn words(&'a self) -> Iter<'a, WordInfo<'a>> {
        self.words.iter()
    }
}

struct WordSplit<'a> {
    opts: &'a FmtOptions,
    bytes: &'a [u8],
    length: usize,
    position: usize,
    prev_punct: bool,
}

impl WordSplit<'_> {
    fn analyze_tabs(&self, bytes: &[u8]) -> (Option<usize>, usize, Option<usize>) {
        let mut beforetab = None;
        let mut aftertab = 0;
        let mut word_start = None;
        for (idx, &b) in bytes.iter().enumerate() {
            if !is_fmt_whitespace_byte(b) {
                word_start = Some(idx);
                break;
            } else if b == b'\t' {
                if beforetab.is_none() {
                    beforetab = Some(aftertab);
                    aftertab = 0;
                } else {
                    aftertab = (aftertab / self.opts.tabwidth + 1) * self.opts.tabwidth;
                }
            } else {
                aftertab += 1;
            }
        }
        (beforetab, aftertab, word_start)
    }

    fn new<'b>(opts: &'b FmtOptions, bytes: &'b [u8]) -> WordSplit<'b> {
        let start = bytes
            .iter()
            .position(|&b| !is_fmt_whitespace_byte(b))
            .unwrap_or(bytes.len());
        let trimmed = &bytes[start..];
        WordSplit {
            opts,
            bytes: trimmed,
            length: trimmed.len(),
            position: 0,
            prev_punct: false,
        }
    }

    fn scan_word_end(&self, word_start: usize) -> (usize, usize, bool) {
        let mut idx = word_start;
        while idx < self.length && !is_fmt_whitespace_byte(self.bytes[idx]) {
            idx += 1;
        }
        let ends_punct = idx > word_start && matches!(self.bytes[idx - 1], b'!' | b'.' | b'?');
        (idx, idx - word_start, ends_punct)
    }
}

pub struct WordInfo<'a> {
    pub word: &'a [u8],
    pub word_start: usize,
    pub word_nchars: usize,
    pub before_tab: Option<usize>,
    pub after_tab: usize,
    pub sentence_start: bool,
    pub ends_punct: bool,
    pub new_line: bool,
}

impl<'a> Iterator for WordSplit<'a> {
    type Item = WordInfo<'a>;

    fn next(&mut self) -> Option<WordInfo<'a>> {
        if self.position >= self.length {
            return None;
        }
        let old_position = self.position;
        let new_line = old_position == 0;

        let (before_tab, after_tab, word_start) =
            if let (b, a, Some(s)) = self.analyze_tabs(&self.bytes[old_position..]) {
                (b, a, s + old_position)
            } else {
                self.position = self.length;
                return None;
            };

        let (next_position, word_nchars, ends_punct) = self.scan_word_end(word_start);
        self.position = next_position;

        let word_start_relative = word_start - old_position;
        let is_start_of_sentence =
            self.prev_punct && (before_tab.is_some() || word_start_relative > 1);
        self.prev_punct = ends_punct;

        let (word, word_start_relative, before_tab, after_tab) = if self.opts.uniform {
            (&self.bytes[word_start..self.position], 0, None, 0)
        } else {
            (
                &self.bytes[old_position..self.position],
                word_start_relative,
                before_tab,
                after_tab,
            )
        };

        Some(WordInfo {
            word,
            word_start: word_start_relative,
            word_nchars,
            before_tab,
            after_tab,
            sentence_start: is_start_of_sentence,
            ends_punct,
            new_line,
        })
    }
}
