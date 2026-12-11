// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from the Rustbox backup fnmatch_glob byte matcher.
use rustbox_sedes::parse::{class_set, set_has};

enum BracketAtom {
    Byte(u8),
    ClassMatched(bool),
}

/// Parse `[:class:]`, `[.col.]`, or `[=equiv=]` starting at `pattern[i] == b'['`.
fn parse_special_bracket(pattern: &[u8], i: usize, ch: u8) -> Option<(BracketAtom, usize)> {
    let n = pattern.len();
    if i + 2 >= n || pattern[i] != b'[' {
        return None;
    }
    let delim = pattern[i + 1];
    if !matches!(delim, b':' | b'.' | b'=') {
        return None;
    }
    let mut j = i + 2;
    let mut name_buf = [0u8; 32];
    let mut name_len = 0usize;
    let mut first_atom = true;
    while j < n {
        if !first_atom && pattern[j] == delim && j + 1 < n && pattern[j + 1] == b']' {
            let name = &name_buf[..name_len];
            let next_i = j + 2;
            return match delim {
                b':' => Some((
                    BracketAtom::ClassMatched(class_set(name).is_some_and(|set| set_has(&set, ch))),
                    next_i,
                )),
                // In POSIX C/UTF-8 single-byte locale, [.c.] and [=c=] represent byte c.
                b'.' | b'=' if name_len == 1 => Some((BracketAtom::Byte(name[0]), next_i)),
                _ => Some((BracketAtom::ClassMatched(false), next_i)),
            };
        }
        first_atom = false;
        let b = if pattern[j] == b'\\' && j + 1 < n {
            let escaped = pattern[j + 1];
            j += 2;
            escaped
        } else {
            let lit = pattern[j];
            j += 1;
            lit
        };
        if name_len < name_buf.len() {
            name_buf[name_len] = b;
            name_len += 1;
        }
    }
    None
}

/// Read one non-closing bracket atom (collating symbol `[.x.]`, char/equiv class, or literal/escaped byte).
fn read_bracket_atom(
    pattern: &[u8],
    i: usize,
    allow_close_bracket: bool,
    ch: u8,
) -> Option<(BracketAtom, bool, usize)> {
    let n = pattern.len();
    if i >= n {
        return None;
    }
    if pattern[i] == b']' && !allow_close_bracket {
        return None;
    }
    if pattern[i] == b'[' {
        if let Some((atom, next_i)) = parse_special_bracket(pattern, i, ch) {
            return Some((atom, false, next_i));
        }
    }
    if pattern[i] == b'\\' {
        if i + 1 < n {
            return Some((BracketAtom::Byte(pattern[i + 1]), true, i + 2));
        }
        return None;
    }
    Some((BracketAtom::Byte(pattern[i]), false, i + 1))
}

/// Match bracket expression starting right after `[`.
/// Returns `Some((matched, end_idx_after_closing_bracket))` or `None` if unclosed.
fn match_bracket(pattern: &[u8], start: usize, ch: u8) -> Option<(bool, usize)> {
    let n = pattern.len();
    if start >= n {
        return None;
    }
    let mut i = start;
    let mut negated = false;
    if pattern[i] == b'!' || pattern[i] == b'^' {
        negated = true;
        i += 1;
    }
    let content_start = i;
    let mut matched = false;
    while i < n {
        if pattern[i] == b']' && i > content_start {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        let allow_close = i == content_start;
        let (atom, _escaped, next_i) = read_bracket_atom(pattern, i, allow_close, ch)?;
        match atom {
            BracketAtom::ClassMatched(hit) => {
                if hit {
                    matched = true;
                }
                i = next_i;
            }
            BracketAtom::Byte(first) => {
                if next_i < n
                    && pattern[next_i] == b'-'
                    && next_i + 1 < n
                    && pattern[next_i + 1] != b']'
                {
                    if let Some((BracketAtom::Byte(last), _, end_i)) =
                        read_bracket_atom(pattern, next_i + 1, false, ch)
                    {
                        if first <= ch && ch <= last {
                            matched = true;
                        }
                        i = end_i;
                        continue;
                    }
                }
                if ch == first {
                    matched = true;
                }
                i = next_i;
            }
        }
    }
    None
}

/// GNU grep uses fnmatch with zero flags in the C locale.
pub fn matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star = None;
    while t < text.len() {
        let byte = text[t];
        let next = match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                star = Some((p, t));
                continue;
            }
            Some(b'?') => Some(p + 1),
            Some(b'[') => match match_bracket(pattern, p + 1, byte) {
                Some((hit, end)) => hit.then_some(end),
                None => (byte == b'[').then_some(p + 1),
            },
            Some(b'\\') => (pattern.get(p + 1) == Some(&byte)).then_some(p + 2),
            other => (other == Some(&byte)).then_some(p + 1),
        };
        if let Some(end) = next {
            p = end;
            t += 1;
        } else if let Some((restart, previous)) = star {
            t = previous + 1;
            p = restart;
            star = Some((p, t));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn filename_bytes_and_brackets() {
        for (pattern, text) in [
            (&b"*[[:digit:]]?"[..], &b"a2\xff"[..]),
            (b"[[.a.]]", b"a"),
            (b"[[=a=]]", b"a"),
            (b"[]z]", b"]"),
            (br"\*", b"*"),
            (b"[", b"["),
            (b"a*b*c", b"aabbc"),
        ] {
            assert!(matches(pattern, text), "{pattern:?}");
        }
        for (pattern, text) in [
            (&b"[!a]"[..], &b"a"[..]),
            (b"[[:alpha:]]", b"\xff"),
            (b"a*b*c", b"ab"),
            (b"\\", b"\\"),
            (b"?", b""),
        ] {
            assert!(!matches(pattern, text), "{pattern:?}");
        }
    }
}
