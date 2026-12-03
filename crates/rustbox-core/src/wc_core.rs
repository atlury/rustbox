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
            | 0x0e31
            | 0x0e34..=0x0e3a
            | 0x0e47..=0x0e4e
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
            | 0x20000..=0x3ffff
    ) {
        return 2;
    }
    1
}

#[inline]
fn decode_utf8_at(data: &[u8], i: usize) -> Option<(u32, usize)> {
    let b0 = *data.get(i)?;
    if b0 < 0x80 {
        return Some((u32::from(b0), 1));
    }
    if (0xc2..=0xdf).contains(&b0) {
        let b1 = *data.get(i + 1)?;
        if (b1 & 0xc0) != 0x80 {
            return None;
        }
        let cp = ((u32::from(b0 & 0x1f)) << 6) | u32::from(b1 & 0x3f);
        return Some((cp, 2));
    }
    if (0xe0..=0xef).contains(&b0) {
        let b1 = *data.get(i + 1)?;
        let b2 = *data.get(i + 2)?;
        if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 {
            return None;
        }
        if (b0 == 0xe0 && b1 < 0xa0) || (b0 == 0xed && b1 >= 0xa0) {
            return None;
        }
        let cp = ((u32::from(b0 & 0x0f)) << 12)
            | ((u32::from(b1 & 0x3f)) << 6)
            | u32::from(b2 & 0x3f);
        return Some((cp, 3));
    }
    if (0xf0..=0xf4).contains(&b0) {
        let b1 = *data.get(i + 1)?;
        let b2 = *data.get(i + 2)?;
        let b3 = *data.get(i + 3)?;
        if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 || (b3 & 0xc0) != 0x80 {
            return None;
        }
        if (b0 == 0xf0 && b1 < 0x90) || (b0 == 0xf4 && b1 > 0x8f) {
            return None;
        }
        let cp = ((u32::from(b0 & 0x07)) << 18)
            | ((u32::from(b1 & 0x3f)) << 12)
            | ((u32::from(b2 & 0x3f)) << 6)
            | u32::from(b3 & 0x3f);
        return Some((cp, 4));
    }
    None
}

#[inline]
fn eucjp_jis0208_valid(row: u8, col: u8) -> bool {
    if !(1..=94).contains(&row) || !(1..=94).contains(&col) {
        return false;
    }
    match row {
        1 => true,
        2 => matches!(col, 1..=14 | 26..=33 | 42..=48 | 60..=74 | 82..=89 | 94),
        3 => matches!(col, 16..=25 | 33..=58 | 65..=90),
        4 => col <= 83,
        5 => col <= 86,
        6 => matches!(col, 1..=24 | 33..=56),
        7 => matches!(col, 1..=33 | 49..=81),
        8 => col <= 32,
        16..=46 | 48..=83 => true,
        47 => col <= 51,
        84 => col <= 6,
        _ => false,
    }
}

/// Decode one character in glibc `ja_JP.EUC-JP`, returning `(codepoint_or_marker, byte_len, display_width)`.
#[inline]
fn decode_eucjp_at(data: &[u8], i: usize) -> Option<(u32, usize, usize)> {
    let b0 = *data.get(i)?;
    if b0 < 0x80 {
        return Some((u32::from(b0), 1, usize::from((0x20..=0x7e).contains(&b0))));
    }
    if (0x80..=0x8d).contains(&b0) || (0x90..=0x9f).contains(&b0) {
        return Some((u32::from(b0), 1, 0));
    }
    if b0 == 0x8e {
        let b1 = *data.get(i + 1)?;
        if (0xa1..=0xdf).contains(&b1) {
            return Some((0xff61 + u32::from(b1 - 0xa1), 2, 1));
        }
        return None;
    }
    if b0 == 0x8f {
        let b1 = *data.get(i + 1)?;
        let b2 = *data.get(i + 2)?;
        if (0xa1..=0xfe).contains(&b1) && (0xa1..=0xfe).contains(&b2) {
            let row = b1 - 0xa0;
            if matches!(row, 2 | 6..=7 | 9..=11 | 16..=77) {
                return Some((0x20000 | (u32::from(b1) << 8) | u32::from(b2), 3, 2));
            }
        }
        return None;
    }
    if (0xa1..=0xfe).contains(&b0) {
        let b1 = *data.get(i + 1)?;
        if (0xa1..=0xfe).contains(&b1) {
            let row = b0 - 0xa0;
            let col = b1 - 0xa0;
            if eucjp_jis0208_valid(row, col) {
                if row == 1 && col == 1 {
                    return Some((0x3000, 2, 2));
                }
                return Some((0x10000 | (u32::from(b0) << 8) | u32::from(b1), 2, 2));
            }
        }
        return None;
    }
    None
}

/// Count lines, words, characters, bytes, and max line display width matching GNU `wc`.
pub fn count_wc_slice(
    data: &[u8],
    locale: LocaleKind,
    posixly_correct: bool,
    need_linelength: bool,
) -> WcCounts {
    let mut lines = 0u64;
    let mut words = 0u64;
    let mut chars = 0u64;
    let bytes = data.len() as u64;
    let mut max_line_length = 0u64;
    let mut linepos = 0usize;
    let mut in_word = false;

    match locale {
        LocaleKind::Posix | LocaleKind::Iso88591 => {
            let iso_latin1 = locale == LocaleKind::Iso88591;
            for &b in data {
                match b {
                    b'\n' => {
                        lines += 1;
                        if (linepos as u64) > max_line_length {
                            max_line_length = linepos as u64;
                        }
                        linepos = 0;
                        in_word = false;
                    }
                    b'\r' | b'\x0c' => {
                        if (linepos as u64) > max_line_length {
                            max_line_length = linepos as u64;
                        }
                        linepos = 0;
                        in_word = false;
                    }
                    b'\t' => {
                        linepos = wc_tab_advance(linepos);
                        in_word = false;
                    }
                    b' ' => {
                        linepos += 1;
                        in_word = false;
                    }
                    0x0b => {
                        in_word = false;
                    }
                    _ => {
                        if need_linelength && is_iso88591_print(b, iso_latin1) {
                            linepos += 1;
                        }
                        let in_word2 = !is_iso88591_space(b, posixly_correct);
                        if !in_word && in_word2 {
                            words += 1;
                        }
                        in_word = in_word2;
                    }
                }
            }
            chars = bytes;
        }
        LocaleKind::Utf8 | LocaleKind::EucJp | LocaleKind::Gb18030 => {
            let mut i = 0usize;
            while i < data.len() {
                let decoded = if locale == LocaleKind::Utf8 {
                    decode_utf8_at(data, i).map(|(cp, len)| {
                        let w = if need_linelength { unicode_char_width(cp) } else { 0 };
                        (cp, len, w)
                    })
                } else if locale == LocaleKind::EucJp {
                    decode_eucjp_at(data, i)
                } else {
                    let b0 = data[i];
                    if b0 < 0x80 {
                        Some((u32::from(b0), 1, 1))
                    } else if i + 4 <= data.len()
                        && (0x81..=0xfe).contains(&b0)
                        && (0x30..=0x39).contains(&data[i + 1])
                        && (0x81..=0xfe).contains(&data[i + 2])
                        && (0x30..=0x39).contains(&data[i + 3])
                    {
                        Some((0x1_0000, 4, 2))
                    } else if i + 2 <= data.len()
                        && (0x81..=0xfe).contains(&b0)
                        && ((0x40..=0x7e).contains(&data[i + 1])
                            || (0x80..=0xfe).contains(&data[i + 1]))
                    {
                        let cp = if b0 == 0xa1 && data[i + 1] == 0xa1 {
                            0x3000
                        } else {
                            0x4e00
                        };
                        Some((cp, 2, 2))
                    } else {
                        None
                    }
                };
                let Some((cp, len, width)) = decoded else {
                    if !in_word {
                        words += 1;
                    }
                    in_word = true;
                    i += 1;
                    continue;
                };
                match cp {
                    0x0a => {
                        lines += 1;
                        if (linepos as u64) > max_line_length {
                            max_line_length = linepos as u64;
                        }
                        linepos = 0;
                        in_word = false;
                    }
                    0x0d | 0x0c => {
                        if (linepos as u64) > max_line_length {
                            max_line_length = linepos as u64;
                        }
                        linepos = 0;
                        in_word = false;
                    }
                    0x09 => {
                        linepos = wc_tab_advance(linepos);
                        in_word = false;
                    }
                    0x20 => {
                        linepos += 1;
                        in_word = false;
                    }
                    0x0b => {
                        in_word = false;
                    }
                    _ => {
                        if need_linelength {
                            linepos += width;
                        }
                        let in_word2 = !is_unicode_space(cp, posixly_correct);
                        if !in_word && in_word2 {
                            words += 1;
                        }
                        in_word = in_word2;
                    }
                }
                i += len;
                chars += 1;
            }
        }
    }

    if (linepos as u64) > max_line_length {
        max_line_length = linepos as u64;
    }

    WcCounts {
        lines,
        words,
        chars,
        bytes,
        max_line_length,
    }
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
        assert_eq!(
            count_wc_slice(&all_bytes, LocaleKind::EucJp, false, true),
            WcCounts { lines: 5, words: 11, chars: 980, bytes: 1280, max_line_length: 176 }
        );

        let nbsp = "a\u{00a0}b\u{2007}c\t\u{3000}d\n".as_bytes();
        assert_eq!(
            count_wc_slice(nbsp, LocaleKind::Utf8, false, true),
            WcCounts { lines: 1, words: 4, chars: 9, bytes: 14, max_line_length: 11 }
        );
    }
}
