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
    if cp < 0x20 || (0x7f..=0x9f).contains(&cp) || cp == 0x00ad {
        return 1;
    }
    crate::wc_core::unicode_char_width(cp)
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
