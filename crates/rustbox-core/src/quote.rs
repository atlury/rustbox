// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

use crate::locale::LocaleKind;
use crate::mcel::decode_utf8_char;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotingStyle {
    Literal,
    C,
    CMaybe,
    Escape,
    Locale,
    Clocale,
    Shell,
    ShellAlways,
    ShellEscape,
    ShellEscapeAlways,
}

/// Parse GNU `QUOTING_STYLE` environment variable values.
pub fn parse_quoting_style(val: &[u8]) -> Option<QuotingStyle> {
    match val {
        b"literal" => Some(QuotingStyle::Literal),
        b"shell" => Some(QuotingStyle::Shell),
        b"shell-always" => Some(QuotingStyle::ShellAlways),
        b"shell-escape" => Some(QuotingStyle::ShellEscape),
        b"shell-escape-always" => Some(QuotingStyle::ShellEscapeAlways),
        b"c" => Some(QuotingStyle::C),
        b"c-maybe" => Some(QuotingStyle::CMaybe),
        b"escape" => Some(QuotingStyle::Escape),
        b"locale" => Some(QuotingStyle::Locale),
        b"clocale" => Some(QuotingStyle::Clocale),
        _ => None,
    }
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn is_printable_iso88591(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || (0xa0..=0xff).contains(&b)
}

fn is_printable_unicode(ch: char) -> bool {
    let cp = ch as u32;
    if cp < 0x20 || (0x7f..=0x9f).contains(&cp) {
        return false;
    }
    // Common non-printable / control format codepoints
    !matches!(cp, 0x00ad | 0x2028 | 0x2029)
}

fn is_printable_eucjp_pair(b0: u8, b1: u8) -> bool {
    (0xa1..=0xfe).contains(&b0) && (0xa1..=0xfe).contains(&b1)
}

fn classify_multibyte(bytes: &[u8], locale: LocaleKind) -> (usize, bool) {
    match locale {
        LocaleKind::Posix => (1, is_printable_ascii(bytes[0])),
        LocaleKind::Iso88591 => (1, is_printable_iso88591(bytes[0])),
        LocaleKind::Utf8 => {
            if let Some((ch, len)) = decode_utf8_char(bytes) {
                (len, is_printable_unicode(ch))
            } else {
                (1, false)
            }
        }
        LocaleKind::EucJp => {
            if bytes[0] < 0x80 {
                (1, is_printable_ascii(bytes[0]))
            } else if bytes.len() >= 2 && is_printable_eucjp_pair(bytes[0], bytes[1]) {
                (2, true)
            } else if bytes.len() >= 2 && bytes[0] == 0x8e && (0xa1..=0xdf).contains(&bytes[1]) {
                (2, true)
            } else {
                (1, false)
            }
        }
        LocaleKind::Gb18030 => {
            if bytes[0] < 0x80 {
                (1, is_printable_ascii(bytes[0]))
            } else if bytes.len() >= 4
                && (0x81..=0xfe).contains(&bytes[0])
                && (0x30..=0x39).contains(&bytes[1])
                && (0x81..=0xfe).contains(&bytes[2])
                && (0x30..=0x39).contains(&bytes[3])
            {
                (4, true)
            } else if bytes.len() >= 2
                && (0x81..=0xfe).contains(&bytes[0])
                && ((0x40..=0x7e).contains(&bytes[1]) || (0x80..=0xfe).contains(&bytes[1]))
            {
                (2, true)
            } else {
                (1, false)
            }
        }
    }
}

fn is_simple_unquoted_byte(b: u8) -> bool {
    matches!(
        b,
        b'%' | b'+' | b',' | b'-' | b'.' | b'/'
            | b'0'..=b'9' | b':'
            | b'A'..=b'Z' | b']' | b'_' | b'a'..=b'z'
    )
}

pub fn quote_with_style(arg: &[u8], style: QuotingStyle, locale: LocaleKind) -> Vec<u8> {
    quote_with_options(arg, style, locale, b"").0
}

/// Quote `arg` like gnulib `quotearg_buffer_restyled`, returning `(quoted_bytes, has_outer_quotes)`.
pub fn quote_with_options(
    arg: &[u8],
    style: QuotingStyle,
    locale: LocaleKind,
    extra_quoted: &[u8],
) -> (Vec<u8>, bool) {
    if style == QuotingStyle::Literal {
        return (arg.to_vec(), false);
    }

    let mut effective_style = style;
    let mut elide_outer_quotes = matches!(
        style,
        QuotingStyle::Shell | QuotingStyle::ShellEscape | QuotingStyle::CMaybe
    );
    let mut active_extra = extra_quoted;

    loop {
        let mut out = Vec::with_capacity(arg.len() + 8);
        let mut backslash_escapes = false;
        let mut is_shell_always = false;
        let quote_right: &[u8];

        match effective_style {
            QuotingStyle::C | QuotingStyle::CMaybe => {
                if !elide_outer_quotes {
                    out.push(b'"');
                }
                backslash_escapes = true;
                quote_right = b"\"";
            }
            QuotingStyle::Escape => {
                backslash_escapes = true;
                quote_right = b"";
            }
            QuotingStyle::Locale | QuotingStyle::Clocale => {
                let (lq, rq): (&[u8], &[u8]) = if locale == LocaleKind::Utf8 {
                    ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
                } else if effective_style == QuotingStyle::Clocale {
                    (b"\"", b"\"")
                } else {
                    (b"'", b"'")
                };
                if !elide_outer_quotes {
                    out.extend_from_slice(lq);
                }
                backslash_escapes = true;
                quote_right = rq;
            }
            QuotingStyle::Shell | QuotingStyle::ShellAlways => {
                is_shell_always = true;
                if !elide_outer_quotes {
                    out.push(b'\'');
                }
                quote_right = b"'";
            }
            QuotingStyle::ShellEscape | QuotingStyle::ShellEscapeAlways => {
                is_shell_always = true;
                backslash_escapes = true;
                if !elide_outer_quotes {
                    out.push(b'\'');
                }
                quote_right = b"'";
            }
            QuotingStyle::Literal => return (arg.to_vec(), false),
        }

        let mut pending_shell_escape_end = false;
        let mut encountered_single_quote = false;
        let mut all_c_and_shell_quote_compat = true;
        let mut force_outer = false;

        let mut i = 0;
        while i < arg.len() {
            let mut is_right_quote = false;
            if backslash_escapes
                && !is_shell_always
                && !quote_right.is_empty()
                && i + quote_right.len() <= arg.len()
                && &arg[i..i + quote_right.len()] == quote_right
            {
                if elide_outer_quotes {
                    force_outer = true;
                    break;
                }
                is_right_quote = true;
            }

            let mut c = arg[i];
            let mut c_and_shell_quote_compat = false;
            let mut do_escape = false;
            let mut handled_multi = false;

            match c {
                0 => {
                    if backslash_escapes {
                        if elide_outer_quotes {
                            force_outer = true;
                            break;
                        }
                        if is_shell_always && !pending_shell_escape_end {
                            out.extend_from_slice(b"'$'");
                            pending_shell_escape_end = true;
                        }
                        out.push(b'\\');
                        if i + 1 < arg.len() && arg[i + 1].is_ascii_digit() {
                            out.extend_from_slice(b"00");
                        }
                        c = b'0';
                        handled_multi = true;
                    }
                }
                b'?' => {
                    if is_shell_always && elide_outer_quotes {
                        force_outer = true;
                        break;
                    }
                }
                0x07 => {
                    if backslash_escapes {
                        if is_shell_always && elide_outer_quotes {
                            force_outer = true;
                            break;
                        }
                        c = b'a';
                        do_escape = true;
                    }
                }
                0x08 => {
                    if backslash_escapes {
                        if is_shell_always && elide_outer_quotes {
                            force_outer = true;
                            break;
                        }
                        c = b'b';
                        do_escape = true;
                    }
                }
                0x0c => {
                    if backslash_escapes {
                        if is_shell_always && elide_outer_quotes {
                            force_outer = true;
                            break;
                        }
                        c = b'f';
                        do_escape = true;
                    }
                }
                b'\n' | b'\r' | b'\t' => {
                    if is_shell_always && elide_outer_quotes {
                        force_outer = true;
                        break;
                    }
                    if backslash_escapes {
                        c = match c {
                            b'\n' => b'n',
                            b'\r' => b'r',
                            _ => b't',
                        };
                        do_escape = true;
                    }
                }
                0x0b => {
                    if backslash_escapes {
                        if is_shell_always && elide_outer_quotes {
                            force_outer = true;
                            break;
                        }
                        c = b'v';
                        do_escape = true;
                    }
                }
                b'\\' => {
                    if is_shell_always {
                        if elide_outer_quotes {
                            force_outer = true;
                            break;
                        }
                    } else if backslash_escapes && elide_outer_quotes && !quote_right.is_empty() {
                        force_outer = true;
                        break;
                    } else if backslash_escapes {
                        do_escape = true;
                    }
                }
                b'{' | b'}' => {
                    if arg.len() == 1 && is_shell_always && elide_outer_quotes {
                        force_outer = true;
                        break;
                    }
                }
                b'#' | b'~' => {
                    if i == 0 && is_shell_always && elide_outer_quotes {
                        force_outer = true;
                        break;
                    }
                }
                b' ' => {
                    c_and_shell_quote_compat = true;
                    if is_shell_always && elide_outer_quotes {
                        force_outer = true;
                        break;
                    }
                }
                b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>'
                | b'[' | b'^' | b'`' | b'|' => {
                    if is_shell_always && elide_outer_quotes {
                        force_outer = true;
                        break;
                    }
                }
                b'\'' => {
                    encountered_single_quote = true;
                    c_and_shell_quote_compat = true;
                    if is_shell_always {
                        if elide_outer_quotes {
                            force_outer = true;
                            break;
                        }
                        if pending_shell_escape_end {
                            pending_shell_escape_end = false;
                        }
                        out.extend_from_slice(b"'\\''");
                        if !c_and_shell_quote_compat {
                            all_c_and_shell_quote_compat = false;
                        }
                        i += 1;
                        continue;
                    }
                }
                b if is_simple_unquoted_byte(b) => {
                    c_and_shell_quote_compat = true;
                }
                _ => {
                    let (m, printable) = classify_multibyte(&arg[i..], locale);
                    c_and_shell_quote_compat = printable;
                    if m > 1 || (backslash_escapes && !printable) {
                        let ilim = i + m;
                        loop {
                            let cur = arg[i];
                            if backslash_escapes && !printable {
                                if elide_outer_quotes {
                                    force_outer = true;
                                    break;
                                }
                                if is_shell_always && !pending_shell_escape_end {
                                    out.extend_from_slice(b"'$'");
                                    pending_shell_escape_end = true;
                                }
                                out.push(b'\\');
                                out.push(b'0' + (cur >> 6));
                                out.push(b'0' + ((cur >> 3) & 7));
                                c = b'0' + (cur & 7);
                            } else {
                                if pending_shell_escape_end {
                                    out.extend_from_slice(b"''");
                                    pending_shell_escape_end = false;
                                }
                                if is_right_quote {
                                    out.push(b'\\');
                                    is_right_quote = false;
                                }
                                c = cur;
                            }
                            if i + 1 >= ilim {
                                break;
                            }
                            if pending_shell_escape_end && !(backslash_escapes && !printable) {
                                out.extend_from_slice(b"''");
                                pending_shell_escape_end = false;
                            }
                            out.push(c);
                            i += 1;
                        }
                        if force_outer {
                            break;
                        }
                        handled_multi = true;
                    }
                }
            }

            if !do_escape
                && !is_right_quote
                && ((backslash_escapes && !is_shell_always) || elide_outer_quotes)
                && active_extra.contains(&c)
            {
                do_escape = true;
            }

            if !handled_multi && (do_escape || is_right_quote) {
                if elide_outer_quotes {
                    force_outer = true;
                    break;
                }
                if is_shell_always && !pending_shell_escape_end {
                    out.extend_from_slice(b"'$'");
                    pending_shell_escape_end = true;
                }
                out.push(b'\\');
                out.push(c);
            } else {
                if pending_shell_escape_end && !(handled_multi && backslash_escapes && !c_and_shell_quote_compat) {
                    out.extend_from_slice(b"''");
                    pending_shell_escape_end = false;
                }
                out.push(c);
            }

            if !c_and_shell_quote_compat {
                all_c_and_shell_quote_compat = false;
            }
            i += 1;
        }

        if !force_outer && arg.is_empty() && is_shell_always && elide_outer_quotes {
            force_outer = true;
        }

        if force_outer {
            elide_outer_quotes = false;
            active_extra = b"";
            continue;
        }

        if is_shell_always
            && !elide_outer_quotes
            && encountered_single_quote
            && all_c_and_shell_quote_compat
        {
            effective_style = QuotingStyle::C;
            active_extra = b"";
            continue;
        }

        let has_outer_quotes = !quote_right.is_empty() && !elide_outer_quotes;
        if pending_shell_escape_end {
            out.extend_from_slice(b"'");
        } else if has_outer_quotes {
            out.extend_from_slice(quote_right);
        }
        return (out, has_outer_quotes || pending_shell_escape_end);
    }
}

/// GNU `quote()`: `locale_quoting_style`.
pub fn quote_locale(arg: &[u8], locale: LocaleKind) -> Vec<u8> {
    quote_with_style(arg, QuotingStyle::Locale, locale)
}

/// GNU `quoteaf()` / `quotearg_n_style(..., shell_escape_always_quoting_style, ...)`.
pub fn quote_shell_escape_always(arg: &[u8], locale: LocaleKind) -> Vec<u8> {
    quote_with_style(arg, QuotingStyle::ShellEscapeAlways, locale)
}

/// GNU `quoteN()` with `shell_escape_quoting_style`.
pub fn quote_shell_escape(arg: &[u8], locale: LocaleKind) -> Vec<u8> {
    quote_with_style(arg, QuotingStyle::ShellEscape, locale)
}

/// GNU `quotef()` / `shell_escape` that switches to `shell_escape_always` when `:` is present.
pub fn quote_shell_escape_colon(arg: &[u8], locale: LocaleKind) -> Vec<u8> {
    if arg.contains(&b':') {
        quote_shell_escape_always(arg, locale)
    } else {
        quote_shell_escape(arg, locale)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_canonical_gnulib_probes() {
        assert_eq!(
            quote_shell_escape(b"abc", LocaleKind::Posix),
            b"abc"
        );
        assert_eq!(
            quote_shell_escape(b"a b", LocaleKind::Posix),
            b"'a b'"
        );
        assert_eq!(
            quote_shell_escape(b"a'b", LocaleKind::Posix),
            b"\"a'b\""
        );
        assert_eq!(
            quote_shell_escape(b"a=b", LocaleKind::Posix),
            b"'a=b'"
        );
        assert_eq!(
            quote_shell_escape(b"a\nb", LocaleKind::Posix),
            b"'a'$'\\n''b'"
        );
        assert_eq!(
            quote_shell_escape(b"\xff", LocaleKind::Posix),
            b"''$'\\377'"
        );
        assert_eq!(
            quote_shell_escape(b"\xff\xfe", LocaleKind::Posix),
            b"''$'\\377\\376'"
        );
        assert_eq!(
            quote_shell_escape(b"a\xffb", LocaleKind::Posix),
            b"'a'$'\\377''b'"
        );
        assert_eq!(
            quote_shell_escape(b"\xff", LocaleKind::Iso88591),
            b"\xff"
        );
        assert_eq!(
            quote_shell_escape_always(b"\xff", LocaleKind::Iso88591),
            b"'\xff'"
        );
        assert_eq!(
            quote_shell_escape_always(b"a\xffb", LocaleKind::Iso88591),
            b"'a\xffb'"
        );
        assert_eq!(
            quote_locale(b"a'b", LocaleKind::Posix),
            b"'a\\'b'"
        );
        assert_eq!(
            quote_locale(b"a'b", LocaleKind::Utf8),
            "\u{2018}a'b\u{2019}".as_bytes()
        );
        assert_eq!(
            quote_locale(b"\xff", LocaleKind::Utf8),
            "\u{2018}\\377\u{2019}".as_bytes()
        );
        assert_eq!(
            quote_locale(b"\xff", LocaleKind::Iso88591),
            b"'\xff'"
        );
        assert_eq!(
            quote_shell_escape(b"\x01'\x01", LocaleKind::Posix),
            b"''$'\\001'\\'''$'\\001'"
        );
        // F887: NUL bytes must not break out of shell-escape quotes.
        assert_eq!(
            quote_shell_escape_always(b"a\0;id", LocaleKind::Posix),
            b"'a'$'\\0'';id'"
        );
        assert_eq!(
            quote_shell_escape(b"a\0;id", LocaleKind::Posix),
            b"'a'$'\\0'';id'"
        );
        assert_eq!(
            quote_shell_escape_always(b"a\01", LocaleKind::Posix),
            b"'a'$'\\000''1'"
        );
        assert_eq!(
            quote_shell_escape_always(b"a\0", LocaleKind::Posix),
            b"'a'$'\\0'"
        );
    }
}
