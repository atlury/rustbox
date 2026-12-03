// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::Sys;

use crate::common::{
    InputReader, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const WIDTH_DEFAULT: i32 = 75;
const LEEWAY: i32 = 7;
const DEF_INDENT: i32 = 3;
const TABWIDTH: i32 = 8;
const MAXWORDS: usize = 1000;
const MAXCHARS: usize = 5000;
const MAXCOST: i64 = i64::MAX / 4;

fn equiv(n: i64) -> i64 {
    n.saturating_mul(n)
}
fn short_cost(n: i32) -> i64 {
    equiv(i64::from(n) * 10)
}
fn ragged_cost(n: i32) -> i64 {
    short_cost(n) / 2
}
const LINE_COST: i64 = 70 * 70;
fn widow_cost(n: i32) -> i64 {
    (200 * 200) / (i64::from(n) + 2)
}
fn orphan_cost(n: i32) -> i64 {
    (150 * 150) / (i64::from(n) + 2)
}
const SENTENCE_BONUS: i64 = 50 * 50;
const NOBREAK_COST: i64 = 600 * 600;
const PAREN_BONUS: i64 = 40 * 40;
const PUNCT_BONUS: i64 = 40 * 40;
const LINE_CREDIT: i64 = 3 * 3;

const SPECS: [OptSpec<'static>; 17] = [
    OptSpec { long: "", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 },
    OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::None, val: b'2' as i32 },
    OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    OptSpec { long: "", short: Some(b'4'), arg_kind: OptArgKind::None, val: b'4' as i32 },
    OptSpec { long: "", short: Some(b'5'), arg_kind: OptArgKind::None, val: b'5' as i32 },
    OptSpec { long: "", short: Some(b'6'), arg_kind: OptArgKind::None, val: b'6' as i32 },
    OptSpec { long: "", short: Some(b'7'), arg_kind: OptArgKind::None, val: b'7' as i32 },
    OptSpec { long: "", short: Some(b'8'), arg_kind: OptArgKind::None, val: b'8' as i32 },
    OptSpec { long: "", short: Some(b'9'), arg_kind: OptArgKind::None, val: b'9' as i32 },
    OptSpec { long: "crown-margin", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "prefix", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
    OptSpec { long: "split-only", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "tagged-paragraph", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "uniform-spacing", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "goal", short: Some(b'g'), arg_kind: OptArgKind::Required, val: b'g' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [-WIDTH] [OPTION]... [FILE]...\n",
            "Reformat each paragraph in the FILE(s), writing to standard output.\n",
            "The option -WIDTH is an abbreviated form of --width=DIGITS.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -c, --crown-margin\n",
            "         preserve indentation of first two lines\n",
            "  -p, --prefix=STRING\n",
            "         reformat only lines beginning with STRING,\n",
            "         reattaching the prefix to reformatted lines\n",
            "  -s, --split-only\n",
            "         split long lines, but do not refill\n",
            "  -t, --tagged-paragraph\n",
            "         indentation of first line different from second\n",
            "  -u, --uniform-spacing\n",
            "         one space between words, two after sentences\n",
            "  -w, --width=WIDTH\n",
            "         maximum line width (default of 75 columns)\n",
            "  -g, --goal=WIDTH\n",
            "         goal width (default of 93% of width)\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "fmt");
    out
}

#[derive(Clone, Default)]
struct Word {
    start: usize,
    length: i32,
    space: i32,
    paren: bool,
    period: bool,
    punct: bool,
    final_sent: bool,
    line_length: i32,
    best_cost: i64,
    next_break: usize,
}

fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn is_punct_c_locale(b: u8, locale: LocaleKind) -> bool {
    let _ = locale;
    b.is_ascii_punctuation()
}

struct FmtState<'a> {
    program_name: &'a [u8],
    crown: bool,
    tagged: bool,
    split: bool,
    uniform: bool,
    prefix: &'a [u8],
    prefix_full_length: i32,
    prefix_lead_space: i32,
    prefix_length: i32,
    max_width: i32,
    goal_width: i32,
    locale: LocaleKind,

    // Per-file state
    in_column: i32,
    out_column: i32,
    parabuf: Vec<u8>,
    words: Vec<Word>,
    tabs: bool,
    prefix_indent: i32,
    first_indent: i32,
    other_indent: i32,
    next_char: Option<u8>,
    next_prefix_indent: i32,
    last_line_length: i32,
    out: Vec<u8>,
    write_err: Option<i32>,
}

struct Reader {
    input: InputReader,
    buf: [u8; 4096],
    pos: usize,
    len: usize,
    eof: bool,
    err: Option<i32>,
}

impl Reader {
    fn open(path: &[u8], sys: &mut dyn Sys) -> Result<Self, i32> {
        Ok(Self {
            input: InputReader::open(path, sys)?,
            buf: [0u8; 4096],
            pos: 0,
            len: 0,
            eof: false,
            err: None,
        })
    }

    fn getc(&mut self, sys: &mut dyn Sys) -> Option<u8> {
        if self.pos < self.len {
            let b = self.buf[self.pos];
            self.pos += 1;
            return Some(b);
        }
        if self.eof || self.err.is_some() {
            return None;
        }
        match self.input.read_chunk(&mut self.buf, sys) {
            Ok(0) => {
                self.eof = true;
                None
            }
            Ok(n) => {
                self.len = n;
                self.pos = 1;
                Some(self.buf[0])
            }
            Err(errno) => {
                self.err = Some(errno);
                self.eof = true;
                None
            }
        }
    }

    fn close(self, sys: &mut dyn Sys) {
        self.input.close(sys);
    }
}

impl<'a> FmtState<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        program_name: &'a [u8],
        crown: bool,
        tagged: bool,
        split: bool,
        uniform: bool,
        raw_prefix: &'a [u8],
        max_width: i32,
        goal_width: i32,
        locale: LocaleKind,
    ) -> Self {
        let mut lead = 0usize;
        while lead < raw_prefix.len() && raw_prefix[lead] == b' ' {
            lead += 1;
        }
        let after_lead = &raw_prefix[lead..];
        let full_len = after_lead.len() as i32;
        let mut end = after_lead.len();
        while end > 0 && after_lead[end - 1] == b' ' {
            end -= 1;
        }
        let prefix = &after_lead[..end];
        Self {
            program_name,
            crown,
            tagged,
            split,
            uniform,
            prefix,
            prefix_full_length: full_len,
            prefix_lead_space: lead as i32,
            prefix_length: end as i32,
            max_width,
            goal_width,
            locale,
            in_column: 0,
            out_column: 0,
            parabuf: Vec::with_capacity(MAXCHARS),
            words: Vec::with_capacity(MAXWORDS),
            tabs: false,
            prefix_indent: 0,
            first_indent: 0,
            other_indent: 0,
            next_char: None,
            next_prefix_indent: 0,
            last_line_length: 0,
            out: Vec::new(),
            write_err: None,
        }
    }

    fn flush_out_if_needed(&mut self, sys: &mut dyn Sys) {
        if self.write_err.is_none() && self.out.len() >= 4096 {
            if let Err(code) = write_stdout_checked(sys, self.program_name, &self.out, 1) {
                self.write_err = Some(code);
            }
            self.out.clear();
        }
    }

    fn flush_out_all(&mut self, sys: &mut dyn Sys) {
        if self.write_err.is_none() && !self.out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, self.program_name, &self.out, 1) {
                self.write_err = Some(code);
            }
            self.out.clear();
        }
    }

    fn fmt_stream(&mut self, r: &mut Reader, sys: &mut dyn Sys) {
        self.tabs = false;
        self.other_indent = 0;
        self.next_char = self.get_prefix(r, sys);
        while self.get_paragraph(r, sys) {
            if self.write_err.is_some() {
                return;
            }
            self.fmt_paragraph();
            self.put_paragraph(self.words.len(), sys);
            if self.write_err.is_some() {
                return;
            }
            self.flush_out_if_needed(sys);
        }
    }

    fn get_space(&mut self, r: &mut Reader, mut c: Option<u8>, sys: &mut dyn Sys) -> Option<u8> {
        loop {
            match c {
                Some(b' ') => self.in_column += 1,
                Some(b'\t') => {
                    self.tabs = true;
                    self.in_column = (self.in_column / TABWIDTH + 1) * TABWIDTH;
                }
                _ => return c,
            }
            c = r.getc(sys);
        }
    }

    fn get_prefix(&mut self, r: &mut Reader, sys: &mut dyn Sys) -> Option<u8> {
        self.in_column = 0;
        let first = r.getc(sys);
        let mut c = self.get_space(r, first, sys);
        if self.prefix_length == 0 {
            self.next_prefix_indent = if self.prefix_lead_space < self.in_column {
                self.prefix_lead_space
            } else {
                self.in_column
            };
        } else {
            self.next_prefix_indent = self.in_column;
            for &pc in self.prefix {
                if c != Some(pc) {
                    return c;
                }
                self.in_column += 1;
                c = r.getc(sys);
            }
            c = self.get_space(r, c, sys);
        }
        c
    }

    fn put_space(&mut self, space: i32) {
        let space_target = self.out_column + space;
        if self.tabs {
            let tab_target = space_target / TABWIDTH * TABWIDTH;
            if self.out_column + 1 < tab_target {
                while self.out_column < tab_target {
                    self.out.push(b'\t');
                    self.out_column = (self.out_column / TABWIDTH + 1) * TABWIDTH;
                }
            }
        }
        while self.out_column < space_target {
            self.out.push(b' ');
            self.out_column += 1;
        }
    }

    fn copy_rest(&mut self, r: &mut Reader, mut c: Option<u8>, sys: &mut dyn Sys) -> Option<u8> {
        self.out_column = 0;
        if self.in_column > self.next_prefix_indent || (c != Some(b'\n') && c.is_some()) {
            self.put_space(self.next_prefix_indent);
            for &b in self.prefix {
                if self.out_column == self.in_column {
                    break;
                }
                self.out.push(b);
                self.out_column += 1;
            }
            if c.is_some() && c != Some(b'\n') {
                self.put_space(self.in_column - self.out_column);
            }
            if c.is_none() && self.in_column >= self.next_prefix_indent + self.prefix_length {
                self.out.push(b'\n');
            }
        }
        while let Some(b) = c {
            if b == b'\n' {
                break;
            }
            self.out.push(b);
            self.flush_out_if_needed(sys);
            if self.write_err.is_some() {
                return None;
            }
            c = r.getc(sys);
        }
        c
    }

    fn same_para(&self, c: Option<u8>) -> bool {
        self.next_prefix_indent == self.prefix_indent
            && self.in_column >= self.next_prefix_indent + self.prefix_full_length
            && c != Some(b'\n')
            && c.is_some()
    }

    fn set_other_indent(&mut self, same_paragraph: bool) {
        if self.split {
            self.other_indent = self.first_indent;
        } else if self.crown {
            self.other_indent = if same_paragraph {
                self.in_column
            } else {
                self.first_indent
            };
        } else if self.tagged {
            if same_paragraph && self.in_column != self.first_indent {
                self.other_indent = self.in_column;
            } else if self.other_indent == self.first_indent {
                self.other_indent = if self.first_indent == 0 { DEF_INDENT } else { 0 };
            }
        } else {
            self.other_indent = self.first_indent;
        }
    }

    fn check_punctuation(&self, w: &mut Word) {
        let start = w.start;
        let len = w.length as usize;
        let finish_idx = start + len - 1;
        let first = self.parabuf[start];
        let fin = self.parabuf[finish_idx];
        w.paren = matches!(first, b'(' | b'[' | b'`' | b'"');
        w.punct = is_punct_c_locale(fin, self.locale);
        let mut p = finish_idx;
        while p > start && matches!(self.parabuf[p], b')' | b']' | b'\'' | b'"') {
            p -= 1;
        }
        w.period = matches!(self.parabuf[p], b'.' | b'?' | b'!');
    }

    fn base_cost(&self, idx: usize) -> i64 {
        let mut cost = LINE_COST;
        if idx > 0 {
            if self.words[idx - 1].period {
                if self.words[idx - 1].final_sent {
                    cost -= SENTENCE_BONUS;
                } else {
                    cost += NOBREAK_COST;
                }
            } else if self.words[idx - 1].punct {
                cost -= PUNCT_BONUS;
            } else if idx > 1 && self.words[idx - 2].final_sent {
                cost += widow_cost(self.words[idx - 1].length);
            }
        }
        if self.words[idx].paren {
            cost -= PAREN_BONUS;
        } else if self.words[idx].final_sent {
            cost += orphan_cost(self.words[idx].length);
        }
        cost
    }

    fn line_cost(&self, next_idx: usize, len: i32) -> i64 {
        if next_idx == self.words.len() {
            return 0;
        }
        let n = self.goal_width - len;
        let mut cost = short_cost(n);
        if self.words[next_idx].next_break != self.words.len() {
            let diff = len - self.words[next_idx].line_length;
            cost += ragged_cost(diff);
        }
        cost
    }

    fn fmt_paragraph(&mut self) {
        let n = self.words.len();
        let mut i = n;
        while i > 0 {
            i -= 1;
            let mut best = MAXCOST;
            let mut len = if i == 0 {
                self.first_indent
            } else {
                self.other_indent
            };
            let mut w = i;
            len += self.words[w].length;
            loop {
                w += 1;
                let next_best = if w == n { 0 } else { self.words[w].best_cost };
                let mut wcost = self.line_cost(w, len) + next_best;
                if i == 0 && self.last_line_length > 0 {
                    wcost += ragged_cost(len - self.last_line_length);
                }
                if wcost < best {
                    best = wcost;
                    self.words[i].next_break = w;
                    self.words[i].line_length = len;
                }
                if w == n {
                    break;
                }
                len += self.words[w - 1].space + self.words[w].length;
                if len > self.max_width {
                    break;
                }
            }
            self.words[i].best_cost = best + self.base_cost(i);
        }
    }

    fn put_line(&mut self, w_start: usize, indent: i32) {
        self.out_column = 0;
        self.put_space(self.prefix_indent);
        self.out.extend_from_slice(self.prefix);
        self.out_column += self.prefix_length;
        self.put_space(indent - self.out_column);

        let endline = self.words[w_start].next_break - 1;
        let mut idx = w_start;
        while idx != endline {
            let ws = self.words[idx].start;
            let wl = self.words[idx].length as usize;
            self.out.extend_from_slice(&self.parabuf[ws..ws + wl]);
            self.out_column += self.words[idx].length;
            self.put_space(self.words[idx].space);
            idx += 1;
        }
        let ws = self.words[idx].start;
        let wl = self.words[idx].length as usize;
        self.out.extend_from_slice(&self.parabuf[ws..ws + wl]);
        self.out_column += self.words[idx].length;
        self.last_line_length = self.out_column;
        self.out.push(b'\n');
    }

    fn put_paragraph(&mut self, finish: usize, sys: &mut dyn Sys) {
        if self.words.is_empty() || finish == 0 {
            return;
        }
        self.put_line(0, self.first_indent);
        self.flush_out_if_needed(sys);
        if self.write_err.is_some() {
            return;
        }
        let mut w = self.words[0].next_break;
        while w < finish {
            self.put_line(w, self.other_indent);
            self.flush_out_if_needed(sys);
            if self.write_err.is_some() {
                return;
            }
            w = self.words[w].next_break;
        }
    }

    fn flush_paragraph(&mut self, cur_word_start: usize, sys: &mut dyn Sys) -> usize {
        if self.words.is_empty() {
            self.out.extend_from_slice(&self.parabuf);
            self.parabuf.clear();
            self.flush_out_if_needed(sys);
            return 0;
        }
        self.fmt_paragraph();
        let n = self.words.len();
        let mut split_point = n;
        let mut best_break = MAXCOST;
        let mut w = self.words[0].next_break;
        while w != n {
            let nb = self.words[w].next_break;
            let nb_cost = if nb == n { 0 } else { self.words[nb].best_cost };
            let diff = self.words[w].best_cost - nb_cost;
            if diff < best_break {
                split_point = w;
                best_break = diff;
            }
            if best_break <= MAXCOST - LINE_CREDIT {
                best_break += LINE_CREDIT;
            }
            w = nb;
        }
        self.put_paragraph(split_point, sys);

        let shift = if split_point < n {
            self.words[split_point].start
        } else {
            cur_word_start
        };
        let rem = self.parabuf.len() - shift;
        self.parabuf.copy_within(shift.., 0);
        self.parabuf.truncate(rem);

        if split_point < n {
            let rem_words: Vec<Word> = self.words[split_point..]
                .iter()
                .map(|wd| {
                    let mut c = wd.clone();
                    c.start -= shift;
                    c
                })
                .collect();
            self.words = rem_words;
        } else {
            self.words.clear();
        }
        cur_word_start - shift
    }

    fn get_line(&mut self, r: &mut Reader, mut c: Option<u8>, sys: &mut dyn Sys) -> Option<u8> {
        loop {
            let mut word_start = self.parabuf.len();
            while let Some(b) = c {
                if self.parabuf.len() == MAXCHARS {
                    self.set_other_indent(true);
                    word_start = self.flush_paragraph(word_start, sys);
                    if self.write_err.is_some() {
                        return None;
                    }
                }
                self.parabuf.push(b);
                c = r.getc(sys);
                if c.is_none_or(is_c_space) {
                    break;
                }
            }
            let word_len = (self.parabuf.len() - word_start) as i32;
            self.in_column += word_len;

            let mut w = Word {
                start: word_start,
                length: word_len,
                ..Default::default()
            };
            self.check_punctuation(&mut w);

            let start_col = self.in_column;
            c = self.get_space(r, c, sys);
            w.space = self.in_column - start_col;
            w.final_sent = c.is_none() || (w.period && (c == Some(b'\n') || w.space > 1));
            if c == Some(b'\n') || c.is_none() || self.uniform {
                w.space = if w.final_sent { 2 } else { 1 };
            }
            self.words.push(w);
            if self.words.len() >= MAXWORDS - 2 {
                self.set_other_indent(true);
                let tail_start = self.parabuf.len();
                let _ = self.flush_paragraph(tail_start, sys);
                if self.write_err.is_some() {
                    return None;
                }
            }
            if c == Some(b'\n') || c.is_none() {
                break;
            }
        }
        self.get_prefix(r, sys)
    }

    fn get_paragraph(&mut self, r: &mut Reader, sys: &mut dyn Sys) -> bool {
        self.last_line_length = 0;
        let mut c = self.next_char;
        while c == Some(b'\n')
            || c.is_none()
            || self.next_prefix_indent < self.prefix_lead_space
            || self.in_column < self.next_prefix_indent + self.prefix_full_length
        {
            c = self.copy_rest(r, c, sys);
            if self.write_err.is_some() {
                self.next_char = None;
                return false;
            }
            if c.is_none() {
                self.next_char = None;
                return false;
            }
            self.out.push(b'\n');
            self.flush_out_if_needed(sys);
            if self.write_err.is_some() {
                self.next_char = None;
                return false;
            }
            c = self.get_prefix(r, sys);
        }

        self.prefix_indent = self.next_prefix_indent;
        self.first_indent = self.in_column;
        self.parabuf.clear();
        self.words.clear();

        c = self.get_line(r, c, sys);
        if self.write_err.is_some() {
            self.next_char = None;
            return false;
        }
        self.set_other_indent(self.same_para(c));

        if self.split {
            // one line per paragraph
        } else if self.crown {
            if self.same_para(c) {
                loop {
                    c = self.get_line(r, c, sys);
                    if self.write_err.is_some() {
                        self.next_char = None;
                        return false;
                    }
                    if !self.same_para(c) || self.in_column != self.other_indent {
                        break;
                    }
                }
            }
        } else if self.tagged {
            if self.same_para(c) && self.in_column != self.first_indent {
                loop {
                    c = self.get_line(r, c, sys);
                    if self.write_err.is_some() {
                        self.next_char = None;
                        return false;
                    }
                    if !self.same_para(c) || self.in_column != self.other_indent {
                        break;
                    }
                }
            }
        } else {
            while self.same_para(c) && self.in_column == self.other_indent {
                c = self.get_line(r, c, sys);
                if self.write_err.is_some() {
                    self.next_char = None;
                    return false;
                }
            }
        }

        if let Some(last) = self.words.last_mut() {
            last.period = true;
            last.final_sent = true;
        }
        self.next_char = c;
        true
    }
}

fn parse_width_arg(
    program_name: &[u8],
    raw: &[u8],
    upper: i32,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<i32, ()> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        let mut msg = Vec::from(&b"invalid width: "[..]);
        msg.extend_from_slice(&rustbox_core::quote::quote_locale(raw, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return Err(());
    }
    let mut val: u64 = 0;
    for &b in raw {
        val = val.saturating_mul(10).saturating_add(u64::from(b - b'0'));
    }
    if val > upper as u64 {
        let mut msg = Vec::from(&b"invalid width: "[..]);
        msg.extend_from_slice(&rustbox_core::quote::quote_locale(raw, locale));
        emit_stderr(sys, &format_error(program_name, Some(34), &msg));
        return Err(());
    }
    Ok(val as i32)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let mut max_width_opt: Option<&[u8]> = None;
    let mut opt_args: &[&[u8]] = args;

    if let Some(&first) = args.first() {
        if first.len() >= 2 && first[0] == b'-' && first[1].is_ascii_digit() {
            max_width_opt = Some(&first[1..]);
            opt_args = &args[1..];
        }
    }

    let parsed = match parse_getopt_long(
        program_name,
        opt_args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut crown = false;
    let mut tagged = false;
    let mut split = false;
    let mut uniform = false;
    let mut raw_prefix: &[u8] = b"";
    let mut goal_width_opt: Option<&[u8]> = None;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("fmt", &["Ross Paterson"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'0'..=b'9' => {
                    let mut msg = format_error(
                        program_name,
                        None,
                        format!(
                            "invalid option -- {}; -WIDTH is recognized only when it is the first\noption; use -w N instead",
                            *val as u8 as char
                        )
                        .as_bytes(),
                    );
                    append_try_help(&mut msg, program_name);
                    emit_stderr(sys, &msg);
                    return 1;
                }
                b'c' => crown = true,
                b's' => split = true,
                b't' => tagged = true,
                b'u' => uniform = true,
                b'w' => max_width_opt = *arg,
                b'g' => goal_width_opt = *arg,
                b'p' => raw_prefix = arg.unwrap_or(b""),
                _ => {}
            },
        }
    }

    let mut max_width = WIDTH_DEFAULT;
    if let Some(mw_raw) = max_width_opt {
        let Ok(mw) = parse_width_arg(program_name, mw_raw, (MAXCHARS / 2) as i32, locale, sys) else {
            return 1;
        };
        max_width = mw;
    }

    let goal_width = if let Some(gw_raw) = goal_width_opt {
        let Ok(gw) = parse_width_arg(program_name, gw_raw, max_width, locale, sys) else {
            return 1;
        };
        if max_width_opt.is_none() {
            max_width = gw + 10;
        }
        gw
    } else {
        max_width * (2 * (100 - LEEWAY) + 1) / 200
    };

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let mut state = FmtState::new(
        program_name,
        crown,
        tagged,
        split,
        uniform,
        raw_prefix,
        max_width,
        goal_width,
        locale,
    );
    let mut ok = true;

    for &file in &files {
        match Reader::open(file, sys) {
            Ok(mut reader) => {
                state.out.clear();
                state.fmt_stream(&mut reader, sys);
                let read_err = reader.err;
                reader.close(sys);
                if let Some(code) = state.write_err {
                    return code;
                }
                if let Some(errno) = read_err {
                    let mut msg = Vec::from(&b"error reading "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(file, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                }
                state.flush_out_all(sys);
                if let Some(code) = state.write_err {
                    return code;
                }
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(file, locale));
                msg.extend_from_slice(b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
    }

    if ok { 0 } else { 1 }
}
