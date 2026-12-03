// SPDX-License-Identifier: GPL-3.0-or-later

use crate::locale::LocaleKind;

/// Decode one valid UTF-8 scalar from `bytes`, returning `(scalar, byte_len)`.
pub fn decode_utf8_char(bytes: &[u8]) -> Option<(char, usize)> {
    let b0 = *bytes.first()?;
    if b0 < 0x80 {
        return Some((b0 as char, 1));
    }
    let (len, mut cp, min_cp) = if (b0 & 0xe0) == 0xc0 {
        (2, (b0 & 0x1f) as u32, 0x80u32)
    } else if (b0 & 0xf0) == 0xe0 {
        (3, (b0 & 0x0f) as u32, 0x800u32)
    } else if (b0 & 0xf8) == 0xf0 {
        (4, (b0 & 0x07) as u32, 0x10000u32)
    } else {
        return None;
    };
    if bytes.len() < len {
        return None;
    }
    let mut i = 1;
    while i < len {
        let bx = bytes[i];
        if (bx & 0xc0) != 0x80 {
            return None;
        }
        cp = (cp << 6) | ((bx & 0x3f) as u32);
        i += 1;
    }
    if cp < min_cp {
        return None;
    }
    char::from_u32(cp).map(|ch| (ch, len))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mcel {
    pub ch: Option<char>,
    pub len: usize,
    pub width: usize,
    pub is_sep: bool,
}

fn unicode_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if cp < 0x20 || (0x7f..=0x9f).contains(&cp) {
        return 1;
    }
    if matches!(
        cp,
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
            | 0x0900..=0x0902
            | 0x093c
            | 0x0941..=0x0948
            | 0x094d
            | 0x0951..=0x0957
            | 0x1ab0..=0x1aff
            | 0x1dc0..=0x1dff
            | 0x200b..=0x200f
            | 0x202a..=0x202e
            | 0x2060..=0x2064
            | 0x20d0..=0x20ff
            | 0xfe00..=0xfe0f
            | 0xfe20..=0xfe2f
            | 0xfeff
    ) {
        return 0;
    }
    if matches!(
        cp,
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
            | 0x1f300..=0x1f64f
            | 0x1f680..=0x1f6ff
            | 0x1f900..=0x1f9ff
            | 0x20000..=0x3fffd
    ) {
        return 2;
    }
    1
}

fn is_unicode_sep(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '\u{1680}' | '\u{2000}'..='\u{2006}' | '\u{2008}'..='\u{200a}'
            | '\u{205f}' | '\u{3000}'
    )
}

/// Scan one multibyte character from non-empty `bytes` in `locale`.
pub fn scan_mcel(bytes: &[u8], locale: LocaleKind) -> Mcel {
    let b0 = bytes[0];
    if b0 < 0x80 {
        let ch = b0 as char;
        return Mcel {
            ch: Some(ch),
            len: 1,
            width: if b0 == 0 { 0 } else { 1 },
            is_sep: b0 == b' ' || b0 == b'\t',
        };
    }
    match locale {
        LocaleKind::Posix | LocaleKind::Iso88591 => Mcel {
            ch: None,
            len: 1,
            width: 1,
            is_sep: false,
        },
        LocaleKind::Utf8 => match decode_utf8_char(bytes) {
            Some((ch, len)) => Mcel {
                ch: Some(ch),
                len,
                width: unicode_display_width(ch),
                is_sep: is_unicode_sep(ch),
            },
            None => Mcel {
                ch: None,
                len: 1,
                width: 1,
                is_sep: false,
            },
        },
        LocaleKind::EucJp => {
            if bytes.len() >= 2 && (0xa1..=0xfe).contains(&b0) && (0xa1..=0xfe).contains(&bytes[1])
            {
                Mcel {
                    ch: None,
                    len: 2,
                    width: 2,
                    is_sep: b0 == 0xa1 && bytes[1] == 0xa1,
                }
            } else if bytes.len() >= 2 && b0 == 0x8e && (0xa1..=0xdf).contains(&bytes[1]) {
                Mcel {
                    ch: None,
                    len: 2,
                    width: 1,
                    is_sep: false,
                }
            } else if bytes.len() >= 3
                && b0 == 0x8f
                && (0xa1..=0xfe).contains(&bytes[1])
                && (0xa1..=0xfe).contains(&bytes[2])
            {
                Mcel {
                    ch: None,
                    len: 3,
                    width: 2,
                    is_sep: false,
                }
            } else {
                Mcel {
                    ch: None,
                    len: 1,
                    width: 1,
                    is_sep: false,
                }
            }
        }
        LocaleKind::Gb18030 => {
            if bytes.len() >= 4
                && (0x81..=0xfe).contains(&b0)
                && (0x30..=0x39).contains(&bytes[1])
                && (0x81..=0xfe).contains(&bytes[2])
                && (0x30..=0x39).contains(&bytes[3])
            {
                Mcel {
                    ch: None,
                    len: 4,
                    width: 2,
                    is_sep: false,
                }
            } else if bytes.len() >= 2
                && (0x81..=0xfe).contains(&b0)
                && ((0x40..=0x7e).contains(&bytes[1]) || (0x80..=0xfe).contains(&bytes[1]))
            {
                Mcel {
                    ch: None,
                    len: 2,
                    width: 2,
                    is_sep: b0 == 0xa1 && bytes[1] == 0xa1,
                }
            } else {
                Mcel {
                    ch: None,
                    len: 1,
                    width: 1,
                    is_sep: false,
                }
            }
        }
    }
}
