// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use crate::locale::LocaleKind;

/// Advance column position to the next 8-column tab stop (`Proof: RustboxCore.WcStat.wcTabAdvance`).
#[inline]
pub const fn wc_tab_advance(col: usize) -> usize {
    col + (8 - (col % 8))
}

/// Mask POSIX permission/mode bits (`Proof: RustboxCore.WcStat.statPermBits`).
#[inline]
pub const fn stat_perm_bits(mode: u32) -> u32 {
    mode & 0o7777
}

/// Compute default `mkdir` permissions from `umask` (`Proof: RustboxCore.WcStat.mkdirDefaultMode`).
#[inline]
pub const fn mkdir_default_mode(umask: u32) -> u32 {
    0o777 & !umask
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WcCounts {
    pub lines: u64,
    pub words: u64,
    pub chars: u64,
    pub bytes: u64,
    pub max_line_length: u64,
}

#[inline]
fn is_iso88591_space(b: u8, posixly_correct: bool) -> bool {
    matches!(b, 0x09..=0x0d | 0x20) || (!posixly_correct && b == 0xa0)
}

#[inline]
fn is_iso88591_print(b: u8, iso_latin1: bool) -> bool {
    (0x20..=0x7e).contains(&b) || (iso_latin1 && b >= 0xa0)
}

#[inline]
fn is_unicode_space(ch: u32, posixly_correct: bool) -> bool {
    matches!(
        ch,
        0x09..=0x0d
            | 0x20
            | 0x1680
            | 0x2000..=0x2006
            | 0x2008..=0x200a
            | 0x2028
            | 0x2029
            | 0x205f
            | 0x3000
    ) || (!posixly_correct && matches!(ch, 0x00a0 | 0x2007 | 0x202f | 0x2060))
}

#[inline]
pub fn unicode_char_width(ch: u32) -> usize {
    if ch < 0x20 || (0x7f..=0x9f).contains(&ch) || ch == 0x00ad {
        return 0;
    }
    if (0x20..=0x7e).contains(&ch) {
        return 1;
    }
    // Combining marks / zero-width codepoints
    if matches!(
        ch,
        0x0300..=0x036f
            | 0x0483..=0x0489
            | 0x0591..=0x05bd
            | 0x05bf
            | 0x05c1..=0x05c2
            | 0x05c4..=0x05c5
            | 0x05c7
            | 0x0610..=0x061a
            | 0x064b..=0x065f
            | 0x0670
            | 0x06d6..=0x06dc
            | 0x06df..=0x06e4
            | 0x06e7..=0x06e8
            | 0x06ea..=0x06ed
            | 0x0711
            | 0x0730..=0x074a
            | 0x07a6..=0x07b0
            | 0x0900..=0x0902
            | 0x093c
            | 0x0941..=0x0948
            | 0x094d
            | 0x0951..=0x0957
            | 0x0e31
            | 0x0e34..=0x0e3a
            | 0x0e47..=0x0e4e
            | 0x1160..=0x11ff
            | 0x1ab0..=0x1aff
            | 0x1dc0..=0x1dff
            | 0x200b..=0x200f
            | 0x202a..=0x202e
            | 0x2060..=0x2064
            | 0x2066..=0x206f
            | 0x20d0..=0x20ff
            | 0xfe00..=0xfe0f
            | 0xfe20..=0xfe2f
            | 0xfeff
            | 0xe0100..=0xe01ef
    ) {
        return 0;
    }
    // East Asian Wide / Fullwidth ranges
    if matches!(
        ch,
        0x1100..=0x115f
            | 0x231a..=0x231b
            | 0x2329..=0x232a
            | 0x23e9..=0x23ec
            | 0x23f0
            | 0x23f3
            | 0x25fd..=0x25fe
            | 0x2614..=0x2615
            | 0x2648..=0x2653
            | 0x267f
            | 0x2693
            | 0x26a1
            | 0x26aa..=0x26ab
            | 0x26bd..=0x26be
            | 0x26c4..=0x26c5
            | 0x26ce
            | 0x26d4
            | 0x26ea
            | 0x26f2..=0x26f3
            | 0x26f5
            | 0x26fa
            | 0x26fd
            | 0x2705
            | 0x270a..=0x270b
            | 0x2728
            | 0x274c
            | 0x274e
            | 0x2753..=0x2755
            | 0x2757
            | 0x2795..=0x2797
            | 0x27b0
            | 0x27bf
            | 0x2b1b..=0x2b1c
            | 0x2b50
            | 0x2b55
            | 0x2e80..=0x303e
            | 0x3040..=0x3247
            | 0x3250..=0x4dbf
            | 0x4e00..=0xa4cf
            | 0xa960..=0xa97f
            | 0xac00..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe10..=0xfe19
            | 0xfe30..=0xfe6f
            | 0xff01..=0xff60
            | 0xffe0..=0xffe6
            | 0x16fe0..=0x18d7f
            | 0x1aff0..=0x1b2ff
            | 0x1cf00..=0x1cfff
            | 0x1f004
            | 0x1f0cf
            | 0x1f18e
            | 0x1f191..=0x1f19a
            | 0x1f200..=0x1f2ff
            | 0x1f300..=0x1f64f
            | 0x1f680..=0x1f6ff
            | 0x1f900..=0x1f9ff
            | 0x1fa70..=0x1faff
            | 0x20000..=0x2fffd
            | 0x30000..=0x3fffd
    ) {
        return 2;
    }
    1
}

#[inline]
fn decode_utf8_at(data: &[u8], i: usize) -> Option<(u32, usize)> {
    crate::mcel::decode_utf8_char(data.get(i..)?).map(|(ch, len)| (ch as u32, len))
}

#[inline]
fn incomplete_utf8_tail(tail: &[u8]) -> bool {
    match tail {
        [0xc2..=0xdf] => true,
        [b0 @ 0xe0..=0xef] => true.then_some(b0).is_some(),
        [0xe0, 0xa0..=0xbf] | [0xed, 0x80..=0x9f] => true,
        [0xe1..=0xec | 0xee..=0xef, 0x80..=0xbf] => true,
        [0xf0..=0xf4] => true,
        [0xf0, b1 @ 0x90..=0xbf] | [0xf4, b1 @ 0x80..=0x8f] => (0x80..=0xbf).contains(b1),
        [0xf1..=0xf3, 0x80..=0xbf] => true,
        [0xf0, 0x90..=0xbf, 0x80..=0xbf]
        | [0xf1..=0xf3, 0x80..=0xbf, 0x80..=0xbf]
        | [0xf4, 0x80..=0x8f, 0x80..=0xbf] => true,
        _ => false,
    }
}

#[derive(Clone, Copy, Default)]
pub struct WcStream {
    counts: WcCounts,
    linepos: usize,
    in_word: bool,
    carry: [u8; 3],
    carry_len: u8,
}

impl WcStream {
    pub const fn new() -> Self {
        Self {
            counts: WcCounts {
                lines: 0,
                words: 0,
                chars: 0,
                bytes: 0,
                max_line_length: 0,
            },
            linepos: 0,
            in_word: false,
            carry: [0; 3],
            carry_len: 0,
        }
    }

    fn process_bytes(
        &mut self,
        data: &[u8],
        locale: LocaleKind,
        posixly_correct: bool,
        need_linelength: bool,
        is_eof: bool,
    ) {
        match locale {
            LocaleKind::Posix | LocaleKind::Iso88591 => {
                let iso_latin1 = locale == LocaleKind::Iso88591;
                for &b in data {
                    match b {
                        b'\n' => {
                            self.counts.lines += 1;
                            self.counts.max_line_length =
                                self.counts.max_line_length.max(self.linepos as u64);
                            self.linepos = 0;
                            self.in_word = false;
                        }
                        b'\r' | b'\x0c' => {
                            self.counts.max_line_length =
                                self.counts.max_line_length.max(self.linepos as u64);
                            self.linepos = 0;
                            self.in_word = false;
                        }
                        b'\t' => {
                            self.linepos = wc_tab_advance(self.linepos);
                            self.in_word = false;
                        }
                        b' ' => {
                            self.linepos += 1;
                            self.in_word = false;
                        }
                        0x0b => {
                            self.in_word = false;
                        }
                        _ => {
                            if need_linelength && is_iso88591_print(b, iso_latin1) {
                                self.linepos += 1;
                            }
                            let in_word2 = !is_iso88591_space(b, posixly_correct);
                            if !self.in_word && in_word2 {
                                self.counts.words += 1;
                            }
                            self.in_word = in_word2;
                        }
                    }
                }
                self.counts.chars += data.len() as u64;
            }
            LocaleKind::Utf8 => {
                let mut i = 0usize;
                while i < data.len() {
                    if !is_eof && data.len() - i < 4 && decode_utf8_at(data, i).is_none() {
                        let tail = &data[i..];
                        if incomplete_utf8_tail(tail) {
                            self.carry[..tail.len()].copy_from_slice(tail);
                            self.carry_len = tail.len() as u8;
                            break;
                        }
                    }
                    let Some((cp, len)) = decode_utf8_at(data, i) else {
                        if !self.in_word {
                            self.counts.words += 1;
                        }
                        self.in_word = true;
                        i += 1;
                        continue;
                    };
                    match cp {
                        0x0a => {
                            self.counts.lines += 1;
                            self.counts.max_line_length =
                                self.counts.max_line_length.max(self.linepos as u64);
                            self.linepos = 0;
                            self.in_word = false;
                        }
                        0x0d | 0x0c => {
                            self.counts.max_line_length =
                                self.counts.max_line_length.max(self.linepos as u64);
                            self.linepos = 0;
                            self.in_word = false;
                        }
                        0x09 => {
                            self.linepos = wc_tab_advance(self.linepos);
                            self.in_word = false;
                        }
                        0x20 => {
                            self.linepos += 1;
                            self.in_word = false;
                        }
                        0x0b => {
                            self.in_word = false;
                        }
                        _ => {
                            if need_linelength {
                                self.linepos += unicode_char_width(cp);
                            }
                            let in_word2 = !is_unicode_space(cp, posixly_correct);
                            if !self.in_word && in_word2 {
                                self.counts.words += 1;
                            }
                            self.in_word = in_word2;
                        }
                    }
                    i += len;
                    self.counts.chars += 1;
                }
            }
        }
    }

    pub fn feed(
        &mut self,
        mut chunk: &[u8],
        locale: LocaleKind,
        posixly_correct: bool,
        need_linelength: bool,
    ) {
        if chunk.is_empty() {
            return;
        }
        self.counts.bytes += chunk.len() as u64;
        if self.carry_len > 0 {
            let clen = self.carry_len as usize;
            let take = chunk.len().min(4 - clen);
            let mut stitch = [0u8; 6];
            stitch[..clen].copy_from_slice(&self.carry[..clen]);
            stitch[clen..clen + take].copy_from_slice(&chunk[..take]);
            self.carry_len = 0;
            if let Some((_, ulen)) = decode_utf8_at(&stitch[..clen + take], 0) {
                self.process_bytes(
                    &stitch[..ulen],
                    locale,
                    posixly_correct,
                    need_linelength,
                    true,
                );
                chunk = &chunk[ulen - clen..];
            } else if chunk.len() < 4 - clen && incomplete_utf8_tail(&stitch[..clen + take]) {
                self.carry[..clen + take].copy_from_slice(&stitch[..clen + take]);
                self.carry_len = (clen + take) as u8;
                return;
            } else {
                // First carried byte is invalid UTF-8; flush the carry bytes against chunk.
                self.process_bytes(&stitch[..1], locale, posixly_correct, need_linelength, true);
                if clen > 1 {
                    let rem_carry = stitch[1..clen].len();
                    self.carry[..rem_carry].copy_from_slice(&stitch[1..clen]);
                    self.carry_len = rem_carry as u8;
                    let saved = self.counts.bytes;
                    self.feed(chunk, locale, posixly_correct, need_linelength);
                    self.counts.bytes = saved;
                    return;
                }
            }
        }
        self.process_bytes(chunk, locale, posixly_correct, need_linelength, false);
    }

    pub fn finish(
        mut self,
        locale: LocaleKind,
        posixly_correct: bool,
        need_linelength: bool,
    ) -> WcCounts {
        if self.carry_len > 0 {
            let clen = self.carry_len as usize;
            let tail = self.carry;
            self.carry_len = 0;
            self.process_bytes(&tail[..clen], locale, posixly_correct, need_linelength, true);
        }
        self.counts.max_line_length = self.counts.max_line_length.max(self.linepos as u64);
        self.counts
    }
}

/// Count lines, words, characters, bytes, and max line display width matching GNU `wc`.
pub fn count_wc_slice(
    data: &[u8],
    locale: LocaleKind,
    posixly_correct: bool,
    need_linelength: bool,
) -> WcCounts {
    let mut s = WcStream::new();
    s.counts.bytes = data.len() as u64;
    s.process_bytes(data, locale, posixly_correct, need_linelength, true);
    s.finish(locale, posixly_correct, need_linelength)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_gnu_wc_five_locales() {
        let bad = b"bad-utf8-\xff word\n";
        assert_eq!(
            count_wc_slice(bad, LocaleKind::Utf8, false, true),
            WcCounts {
                lines: 1,
                words: 2,
                chars: 15,
                bytes: 16,
                max_line_length: 14,
            }
        );

        let all_bytes: alloc::vec::Vec<u8> = (0u8..=255u8).cycle().take(256 * 5).collect();
        assert_eq!(
            count_wc_slice(&all_bytes, LocaleKind::Posix, false, true),
            WcCounts { lines: 5, words: 16, chars: 1280, bytes: 1280, max_line_length: 96 }
        );
        assert_eq!(
            count_wc_slice(&all_bytes, LocaleKind::Utf8, false, true),
            WcCounts { lines: 5, words: 11, chars: 640, bytes: 1280, max_line_length: 96 }
        );
        assert_eq!(
            count_wc_slice(&all_bytes, LocaleKind::Iso88591, false, true),
            WcCounts { lines: 5, words: 16, chars: 1280, bytes: 1280, max_line_length: 192 }
        );

        let nbsp = "a\u{00a0}b\u{2007}c\t\u{3000}d\n".as_bytes();
        assert_eq!(
            count_wc_slice(nbsp, LocaleKind::Utf8, false, true),
            WcCounts { lines: 1, words: 4, chars: 9, bytes: 14, max_line_length: 11 }
        );
    }

    #[test]
    fn combining_marks_and_noncharacter_widths() {
        for cp in [0x0900u32, 0x093c, 0x0941, 0x094d, 0x0951, 0x07a6, 0x1160, 0x11ff] {
            assert_eq!(unicode_char_width(cp), 0, "U+{cp:04X} must be zero-width");
        }
        assert_eq!(unicode_char_width(0x2fffe), 1);
        assert_eq!(unicode_char_width(0x3ffff), 1);
        assert_eq!(unicode_char_width(0x20000), 2);
    }

    #[test]
    fn wc_stream_matches_slice_across_arbitrary_utf8_chunk_splits() {
        let mut sample = alloc::vec::Vec::from("héllo\t世界\u{1f680} a\u{0301}\n".as_bytes());
        sample.extend_from_slice(b"bad-\xf0\x90\x28-tail-\xe2\x82");
        let expected = count_wc_slice(&sample, LocaleKind::Utf8, false, true);
        for step in [1usize, 2, 3, 5, 7] {
            let mut st = WcStream::new();
            for ch in sample.chunks(step) {
                st.feed(ch, LocaleKind::Utf8, false, true);
            }
            assert_eq!(st.finish(LocaleKind::Utf8, false, true), expected, "step={step}");
        }
    }
}
