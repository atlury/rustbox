// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

/// Resolve a C-locale class once, before enumerating its members.
pub fn posix_class(name: &[u8]) -> Option<fn(u8) -> bool> {
    Some(match name {
        b"alpha" => |c| c.is_ascii_alphabetic(),
        b"upper" => |c| c.is_ascii_uppercase(),
        b"lower" => |c| c.is_ascii_lowercase(),
        b"digit" => |c| c.is_ascii_digit(),
        b"alnum" => |c| c.is_ascii_alphanumeric(),
        b"punct" => |c| c.is_ascii_punctuation(),
        b"space" => |c| c == b' ' || (9..=13).contains(&c),
        b"blank" => |c| c == b' ' || c == b'\t',
        b"cntrl" => |c| c < 32 || c == 127,
        b"print" => |c| (32..127).contains(&c),
        b"graph" => |c| (33..127).contains(&c),
        b"xdigit" => |c| c.is_ascii_hexdigit(),
        _ => return None,
    })
}

enum BracketAtom {
    Byte(u8),
    ClassMatched(bool),
}

/// Parse `[:class:]`, `[.col.]`, or `[=equiv=]` starting at `pattern[i] == b'['`.
fn parse_special_bracket(
    pattern: &[u8],
    i: usize,
    ch: u8,
) -> Option<(BracketAtom, usize)> {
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
                b':' => Some((BracketAtom::ClassMatched(posix_class(name).is_some_and(|test| test(ch))), next_i)),
                // In POSIX C/UTF-8 single-byte locale, [.c.] and [=c=] represent byte c.
                b'.' | b'=' if name_len == 1 => {
                    Some((BracketAtom::Byte(name[0]), next_i))
                }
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
pub fn match_bracket(pattern: &[u8], start: usize, ch: u8) -> Option<(bool, usize)> {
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

/// POSIX `fnmatch(pattern, text, 0)` without flags for `dircolors` `TERM`/`COLORTERM` matching.
pub fn fnmatch_noflags(pattern: &[u8], text: &[u8]) -> bool {
    fnmatch_opts(pattern, text, true)
}

/// POSIX `fnmatch(pattern, text, flags)` supporting slash matching control (`FNM_PATHNAME` when `!match_slash`).
pub fn fnmatch_opts(pattern: &[u8], text: &[u8], match_slash: bool) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        let ch = text[ti];
        if pi < pattern.len() {
            match pattern[pi] {
                b'*' => {
                    while pi < pattern.len() && pattern[pi] == b'*' {
                        pi += 1;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                b'?' => {
                    if match_slash || ch != b'/' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                b'[' => {
                    if (match_slash || ch != b'/')
                        && let Some((ok, next_pi)) = match_bracket(pattern, pi + 1, ch)
                    {
                        if ok {
                            pi = next_pi;
                            ti += 1;
                            continue;
                        }
                        if let Some(sp) = star_pi {
                            if !match_slash && text[star_ti] == b'/' {
                                return false;
                            }
                            star_ti += 1;
                            ti = star_ti;
                            pi = sp;
                            continue;
                        }
                        return false;
                    }
                    if ch == b'[' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                b'\\' => {
                    let lit = if pi + 1 < pattern.len() {
                        pattern[pi + 1]
                    } else {
                        b'\\'
                    };
                    if ch == lit {
                        pi += if pi + 1 < pattern.len() { 2 } else { 1 };
                        ti += 1;
                        continue;
                    }
                }
                lit => {
                    if ch == lit {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }

        if let Some(sp) = star_pi {
            if !match_slash && text[star_ti] == b'/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

/// GNU grep C-locale `fnmatch(pattern, text, 0)`: trailing unescaped `\` fails.
pub fn fnmatch_grep(pattern: &[u8], text: &[u8]) -> bool {
    if !pattern.is_empty() {
        let trailing_bs = pattern.iter().rev().take_while(|&&b| b == b'\\').count();
        if trailing_bs & 1 == 1 {
            return false;
        }
    }
    fnmatch_noflags(pattern, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_dircolors_term_patterns() {
        assert!(fnmatch_noflags(b"xterm*", b"xterm-256color"));
        assert!(fnmatch_noflags(b"?*", b"truecolor"));
        assert!(!fnmatch_noflags(b"?*", b""));
        assert!(fnmatch_noflags(b"con[0-9]*x[0-9]*", b"con80x25"));
        assert!(!fnmatch_noflags(b"con[0-9]*x[0-9]*", b"cons25"));
        assert!(fnmatch_noflags(b"[!a]b", b"xb"));
        assert!(!fnmatch_noflags(b"[!a]b", b"ab"));
        assert!(fnmatch_opts(b"testdir*f*1", b"testdir/dir1/file1", true));
        assert!(!fnmatch_opts(b"testdir*f*1", b"testdir/dir1/file1", false));
        assert!(!fnmatch_opts(b"a?b", b"a/b", false));
        assert!(!fnmatch_opts(b"a[!x]b", b"a/b", false));
        assert!(fnmatch_opts(b"a/*/b", b"a/dir/b", false));
    }
}
