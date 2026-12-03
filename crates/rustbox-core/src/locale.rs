// SPDX-License-Identifier: GPL-3.0-or-later

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocaleKind {
    Posix,
    Utf8,
    Iso88591,
    EucJp,
    Gb18030,
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        let mut matched = true;
        let mut j = 0;
        while j < needle.len() {
            if haystack[i + j].to_ascii_lowercase() != needle[j].to_ascii_lowercase() {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

fn non_empty<'a>(val: Option<&'a [u8]>) -> Option<&'a [u8]> {
    match val {
        Some(b) if !b.is_empty() => Some(b),
        _ => None,
    }
}

/// Detect effective character classification locale using POSIX `LC_ALL > LC_CTYPE > LANG`.
pub fn detect_locale(
    lc_all: Option<&[u8]>,
    lc_ctype: Option<&[u8]>,
    lang: Option<&[u8]>,
) -> LocaleKind {
    let effective = non_empty(lc_all)
        .or_else(|| non_empty(lc_ctype))
        .or_else(|| non_empty(lang));
    let Some(loc) = effective else {
        return LocaleKind::Posix;
    };
    if loc == b"C" || loc == b"POSIX" {
        return LocaleKind::Posix;
    }
    if contains_ascii_ignore_case(loc, b"utf-8") || contains_ascii_ignore_case(loc, b"utf8") {
        return LocaleKind::Utf8;
    }
    if contains_ascii_ignore_case(loc, b"eucjp") || contains_ascii_ignore_case(loc, b"euc-jp") {
        return LocaleKind::EucJp;
    }
    if contains_ascii_ignore_case(loc, b"gb18030") {
        return LocaleKind::Gb18030;
    }
    if contains_ascii_ignore_case(loc, b"8859-1")
        || contains_ascii_ignore_case(loc, b"88591")
        || loc == b"fr_FR"
        || loc == b"sv_SE"
    {
        return LocaleKind::Iso88591;
    }
    LocaleKind::Posix
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_detection_matches_test_matrix() {
        assert_eq!(detect_locale(Some(b"C"), None, None), LocaleKind::Posix);
        assert_eq!(
            detect_locale(Some(b"en_US.UTF-8"), None, None),
            LocaleKind::Utf8
        );
        assert_eq!(
            detect_locale(Some(b"tr_TR.UTF-8"), None, None),
            LocaleKind::Utf8
        );
        assert_eq!(
            detect_locale(Some(b"fr_FR"), None, None),
            LocaleKind::Iso88591
        );
        assert_eq!(
            detect_locale(Some(b"ja_JP.EUC-JP"), None, None),
            LocaleKind::EucJp
        );
        assert_eq!(
            detect_locale(Some(b""), Some(b"en_US.utf8"), Some(b"C")),
            LocaleKind::Utf8
        );
    }
}
