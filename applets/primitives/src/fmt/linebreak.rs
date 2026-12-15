// SPDX-License-Identifier: MIT
// Copyright (c) uutils developers
// Permission is hereby granted, free of charge, to any person obtaining a copy of
// this software and associated documentation files (the "Software"), to deal in
// the Software without restriction, including without limitation the rights to
// use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
// the Software, and to permit persons to whom the Software is furnished to do so,
// subject to the above copyright notice and this permission notice being included.
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

use super::parasplit::{ParaWords, Paragraph, WordInfo};
use super::{FmtOptions, IoResult, Output};
use alloc::{vec, vec::Vec};
use core::mem;

fn cube(x: f32) -> f32 {
    x * x * x
}

struct BreakArgs<'a> {
    opts: &'a FmtOptions,
    init_len: usize,
    indent: &'a [u8],
    indent_len: usize,
    uniform: bool,
    ostream: &'a mut Output,
}

impl BreakArgs<'_> {
    fn compute_slen(&self, newline: bool, start: bool, punct: bool) -> usize {
        if self.uniform || newline {
            if start || (newline && punct) { 2 } else { 1 }
        } else {
            0
        }
    }

    fn compute_width(&self, winfo: &WordInfo, posn: usize, fresh: bool) -> usize {
        if fresh {
            0
        } else {
            let post = winfo.after_tab;
            match winfo.before_tab {
                None => post,
                Some(pre) => {
                    post + ((pre + posn) / self.opts.tabwidth + 1) * self.opts.tabwidth - posn
                }
            }
        }
    }
}

pub fn break_lines(
    para: &Paragraph,
    opts: &FmtOptions,
    ostream: &mut Output,
) -> IoResult<()> {
    let p_indent = &para.indent_str;
    let p_indent_len = para.indent_len;

    let p_words = ParaWords::new(opts, para);
    let mut p_words_words = p_words.words();

    let Some(winfo) = p_words_words.next() else {
        return ostream.write_all(b"\n");
    };

    let p_init_len = winfo.word_nchars
        + if opts.crown || opts.tagged {
            ostream.write_all(&para.init_str)?;
            para.init_len
        } else {
            ostream.write_all(p_indent)?;
            p_indent_len
        };

    ostream.write_all(winfo.word)?;

    let mut break_args = BreakArgs {
        opts,
        init_len: p_init_len,
        indent: p_indent,
        indent_len: p_indent_len,
        uniform: opts.uniform,
        ostream,
    };

    break_knuth_plass(p_words_words, &mut break_args, winfo.ends_punct)
}

fn break_knuth_plass<'a, T: Clone + Iterator<Item = &'a WordInfo<'a>>>(
    mut iter: T,
    args: &mut BreakArgs<'a>,
    first_punct: bool,
) -> IoResult<()> {
    let breakpoints = find_kp_breakpoints(iter.clone(), args, first_punct);

    let result: IoResult<(bool, bool)> = breakpoints.iter().rev().try_fold(
        (first_punct, false),
        |(mut prev_punct, mut fresh), &(next_break, break_before)| {
            if fresh {
                write_newline(args.indent, args.ostream)?;
            }
            for winfo in &mut iter {
                let (slen, word) = slice_if_fresh(args, fresh, winfo, prev_punct);
                fresh = false;
                prev_punct = winfo.ends_punct;

                if core::ptr::eq(winfo, next_break) {
                    if break_before {
                        write_newline(args.indent, args.ostream)?;
                        write_with_spaces(&winfo.word[winfo.word_start..], 0, args.ostream)?;
                    } else {
                        write_with_spaces(word, slen, args.ostream)?;
                        fresh = true;
                    }
                    break;
                }
                write_with_spaces(word, slen, args.ostream)?;
            }
            Ok((prev_punct, fresh))
        },
    );
    let (mut prev_punct, mut fresh) = result?;

    for winfo in iter {
        if fresh {
            write_newline(args.indent, args.ostream)?;
        }
        let (slen, word) = slice_if_fresh(args, fresh, winfo, prev_punct);
        prev_punct = winfo.ends_punct;
        fresh = false;
        write_with_spaces(word, slen, args.ostream)?;
    }
    args.ostream.write_all(b"\n")
}

struct LineBreak<'a> {
    prev: usize,
    linebreak: Option<&'a WordInfo<'a>>,
    break_before: bool,
    demerits: i64,
    prev_rat: f32,
    length: usize,
    fresh: bool,
}

fn find_kp_breakpoints<'a, T: Clone + Iterator<Item = &'a WordInfo<'a>>>(
    iter: T,
    args: &BreakArgs<'a>,
    first_punct: bool,
) -> Vec<(&'a WordInfo<'a>, bool)> {
    let mut iter = iter.peekable();
    let mut linebreaks = vec![LineBreak {
        prev: 0,
        linebreak: None,
        break_before: false,
        demerits: 0,
        prev_rat: f32::NAN,
        length: args.init_len,
        fresh: false,
    }];
    let mut active_breaks = vec![0];
    let mut next_active_breaks = vec![];

    let stretch = args.opts.width - args.opts.goal;
    let minlength = if args.opts.goal <= 10 {
        1
    } else {
        args.opts.goal.max(stretch + 1) - stretch
    };
    let mut new_linebreaks = vec![];
    let mut is_sentence_start = iter
        .peek()
        .is_some_and(|w| w.sentence_start || (w.new_line && first_punct));
    while let Some(w) = iter.next() {
        let next_word_sentence_final = is_next_word_sentence_final(iter.clone());
        let (is_last_word, is_sentence_end) = match iter.peek() {
            None => (true, true),
            Some(&&WordInfo {
                sentence_start: st,
                new_line: nl,
                ..
            }) => (false, st || (nl && w.ends_punct)),
        };

        let slen = args.compute_slen(w.new_line, is_sentence_start, false);

        let mut best_active_demerits = i64::MAX;
        let mut ld_idx = 0;
        new_linebreaks.clear();
        let mut best_break_before: Option<LineBreak<'_>> = None;
        let mut best_break_after: Option<LineBreak<'_>> = None;
        next_active_breaks.clear();
        for &i in &active_breaks {
            let active = &mut linebreaks[i];
            if active.demerits < best_active_demerits {
                best_active_demerits = active.demerits;
                ld_idx = i;
            }

            if !active.fresh && active.length >= minlength {
                let (mut new_demerits, new_ratio) = compute_demerits(
                    args.opts.goal as isize - active.length as isize,
                    stretch,
                    w.word_nchars,
                    active.prev_rat,
                );
                if is_sentence_end {
                    new_demerits = new_demerits.saturating_add(ORPHAN_BREAK_PENALTY);
                }
                let total_demerits = active.demerits.saturating_add(new_demerits);
                if best_break_before
                    .as_ref()
                    .is_none_or(|best| total_demerits < best.demerits)
                {
                    best_break_before = Some(LineBreak {
                        prev: i,
                        linebreak: Some(w),
                        break_before: true,
                        demerits: total_demerits,
                        prev_rat: new_ratio,
                        length: args.indent_len + w.word_nchars,
                        fresh: false,
                    });
                }
            }

            let tlen = w.word_nchars
                + args.compute_width(w, active.length, active.fresh)
                + slen
                + active.length;

            if tlen <= args.opts.width {
                next_active_breaks.push(i);
                active.fresh = false;
                active.length = tlen;

                if tlen >= minlength {
                    let (mut new_demerits, new_ratio) = if is_last_word {
                        (0, 0.0)
                    } else {
                        compute_demerits(
                            args.opts.goal as isize - tlen as isize,
                            stretch,
                            w.word_nchars,
                            active.prev_rat,
                        )
                    };

                    if !is_last_word && next_word_sentence_final {
                        new_demerits = new_demerits.saturating_add(ORPHAN_BREAK_PENALTY);
                    }

                    let total_demerits = active.demerits.saturating_add(new_demerits);
                    if best_break_after
                        .as_ref()
                        .is_none_or(|best| total_demerits < best.demerits)
                    {
                        best_break_after = Some(LineBreak {
                            prev: i,
                            linebreak: Some(w),
                            break_before: false,
                            demerits: total_demerits,
                            prev_rat: new_ratio,
                            length: args.indent_len,
                            fresh: true,
                        });
                    }
                }
            }
        }

        if let Some(lb) = best_break_before {
            new_linebreaks.push(lb);
        }
        if let Some(lb) = best_break_after {
            new_linebreaks.push(lb);
        }

        for lb in new_linebreaks.drain(..) {
            next_active_breaks.push(linebreaks.len());
            linebreaks.push(lb);
        }

        if next_active_breaks.is_empty() {
            let new_break = restart_active_breaks(args, &linebreaks[ld_idx], ld_idx, w);
            next_active_breaks.push(linebreaks.len());
            linebreaks.push(new_break);
        }
        mem::swap(&mut active_breaks, &mut next_active_breaks);
        is_sentence_start = is_sentence_end;
    }

    build_best_path(&linebreaks, &active_breaks)
}

fn build_best_path<'a>(paths: &[LineBreak<'a>], active: &[usize]) -> Vec<(&'a WordInfo<'a>, bool)> {
    active
        .iter()
        .min_by_key(|&&a| paths[a].demerits)
        .map(|&(mut best_idx)| {
            let mut breakwords = vec![];
            loop {
                let next_best = &paths[best_idx];
                match next_best.linebreak {
                    None => return breakwords,
                    Some(prev) => {
                        breakwords.push((prev, next_best.break_before));
                        best_idx = next_best.prev;
                    }
                }
            }
        })
        .unwrap_or_default()
}

const BAD_MULT: f32 = 200.0;
const DR_MULT: f32 = 600.0;
const DL_MULT: f32 = 10.0;
const ORPHAN_BREAK_PENALTY: i64 = 250_000_000;

fn is_word_sentence_final(current: &WordInfo, next: Option<&WordInfo>) -> bool {
    match next {
        None => true,
        Some(next_word) => next_word.sentence_start || (next_word.new_line && current.ends_punct),
    }
}

fn is_next_word_sentence_final<'a, T: Iterator<Item = &'a WordInfo<'a>>>(mut iter: T) -> bool {
    let Some(next_word) = iter.next() else {
        return false;
    };
    is_word_sentence_final(next_word, iter.next())
}

fn compute_demerits(delta_len: isize, stretch: usize, wlen: usize, prev_rat: f32) -> (i64, f32) {
    let ratio = if delta_len == 0 {
        0.0f32
    } else {
        delta_len as f32 / stretch.max(1) as f32
    };
    let bad_linelen = (BAD_MULT * cube(ratio).abs()) as i64;
    let bad_wordlen = if wlen >= stretch || stretch <= 1 {
        0
    } else {
        (DL_MULT * cube((stretch - wlen) as f32 / (stretch - 1) as f32).abs()) as i64
    };
    let bad_delta_r = if prev_rat.is_nan() {
        0
    } else {
        (DR_MULT * cube((ratio - prev_rat) / 2.0).abs()) as i64
    };
    let demerits_base = 1_i64
        .saturating_add(bad_linelen)
        .saturating_add(bad_wordlen)
        .saturating_add(bad_delta_r);
    (demerits_base.saturating_mul(demerits_base), ratio)
}

fn restart_active_breaks<'a>(
    args: &BreakArgs<'a>,
    active: &LineBreak<'a>,
    act_idx: usize,
    w: &'a WordInfo<'a>,
) -> LineBreak<'a> {
    let (break_before, line_length) = if active.fresh {
        (false, args.indent_len)
    } else {
        (true, args.indent_len + w.word_nchars)
    };
    LineBreak {
        prev: act_idx,
        linebreak: Some(w),
        break_before,
        demerits: 0,
        prev_rat: if break_before { 1.0 } else { -1.0 },
        length: line_length,
        fresh: !break_before,
    }
}

fn slice_if_fresh<'a>(
    args: &BreakArgs,
    fresh: bool,
    winfo: &WordInfo<'a>,
    prev_punct: bool,
) -> (usize, &'a [u8]) {
    if fresh {
        (0, &winfo.word[winfo.word_start..])
    } else {
        (
            args.compute_slen(winfo.new_line, winfo.sentence_start, prev_punct),
            winfo.word,
        )
    }
}

fn write_newline(indent: &[u8], ostream: &mut Output) -> IoResult<()> {
    ostream.write_all(b"\n")?;
    ostream.write_all(indent)
}

fn write_with_spaces(word: &[u8], slen: usize, ostream: &mut Output) -> IoResult<()> {
    if slen == 2 {
        ostream.write_all(b"  ")?;
    } else if slen == 1 {
        ostream.write_all(b" ")?;
    }
    ostream.write_all(word)
}

#[cfg(test)]
mod r4_tests {
    use super::compute_demerits;

    #[test]
    fn compute_demerits_zero_and_unit_stretch_never_produce_nan() {
        for stretch in [0usize, 1] {
            let (d1, r1) = compute_demerits(-5, stretch, 0, 0.0);
            assert!(!r1.is_nan() && r1.is_finite());
            let (d2, r2) = compute_demerits(3, stretch, 0, r1);
            assert!(!r2.is_nan() && r2.is_finite());
            assert!(d1 >= 1 && d2 >= 1);
        }
    }
}
