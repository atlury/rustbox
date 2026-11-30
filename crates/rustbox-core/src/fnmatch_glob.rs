// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

pub fn match_posix_class(class_name: &[u8], b: u8) -> bool {
    match class_name {
        b"alnum" => b.is_ascii_alphanumeric(),
        b"alpha" => b.is_ascii_alphabetic(),
        b"blank" => b == b' ' || b == b'\t',
        b"cntrl" => b.is_ascii_control(),
        b"digit" => b.is_ascii_digit(),
        b"graph" => b.is_ascii_graphic(),
        b"lower" => b.is_ascii_lowercase(),
        b"print" => b.is_ascii_graphic() || b == b' ',
        b"punct" => b.is_ascii_punctuation(),
        b"space" => matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c),
        b"upper" => b.is_ascii_uppercase(),
        b"xdigit" => b.is_ascii_hexdigit(),
        _ => false,
    }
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
        if pattern[i] == b'[' && i + 1 < n && pattern[i + 1] == b':' {
            if let Some(rel_end) = pattern[i + 2..].windows(2).position(|w| w == b":]") {
                let class_name = &pattern[i + 2..i + 2 + rel_end];
                if match_posix_class(class_name, ch) {
                    matched = true;
                }
                i += 2 + rel_end + 2;
                continue;
            }
        }
        let first = pattern[i];
        if i + 2 < n && pattern[i + 1] == b'-' && pattern[i + 2] != b']' {
            let last = pattern[i + 2];
            if first <= ch && ch <= last {
                matched = true;
            }
            i += 3;
        } else {
            if ch == first {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// POSIX `fnmatch(pattern, text, 0)` without flags for `dircolors` `TERM`/`COLORTERM` matching.
pub fn fnmatch_noflags(pattern: &[u8], text: &[u8]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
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
                    pi += 1;
                    ti += 1;
                    continue;
                }
                b'[' => {
                    if let Some((ok, next_pi)) = match_bracket(pattern, pi + 1, text[ti]) {
                        if ok {
                            pi = next_pi;
                            ti += 1;
                            continue;
                        }
                        if let Some(sp) = star_pi {
                            star_ti += 1;
                            ti = star_ti;
                            pi = sp;
                            continue;
                        }
                        return false;
                    }
                    if text[ti] == b'[' {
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
                    if text[ti] == lit {
                        pi += if pi + 1 < pattern.len() { 2 } else { 1 };
                        ti += 1;
                        continue;
                    }
                }
                lit => {
                    if text[ti] == lit {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }

        if let Some(sp) = star_pi {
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
    }
}
