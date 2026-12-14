#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::string::String;

/// Length of a C quoted literal or comment, including delimiters.
pub fn quoted(s: &str) -> Result<Option<usize>, String> {
    let b = s.as_bytes();
    if s.starts_with("/*") {
        return Ok(Some(s[2..].find("*/").ok_or("unterminated C comment")? + 4));
    }
    if s.starts_with("//") {
        return Ok(Some(s.find('\n').unwrap_or(s.len())));
    }
    let Some(&quote @ (b'\'' | b'"')) = b.first() else {
        return Ok(None);
    };
    let mut i = 1;
    while i < b.len() {
        let c = b[i];
        i += 1;
        if c == b'\\' {
            i += 1
        } else if c == quote {
            return Ok(Some(i));
        }
    }
    Err("unterminated quoted string".into())
}
/// Consume a brace-delimited C action without interpreting braces in literals or comments.
pub fn block(s: &str) -> Result<usize, String> {
    let b = s.as_bytes();
    if b.first() != Some(&b'{') {
        return Err("expected C action".into());
    }
    let mut depth = 1usize;
    let mut i = 1usize;
    while i < b.len() {
        // UTF-8 continuation bytes are 0x80..=0xBF, so ASCII delimiters never alias inside codepoints.
        match b[i] {
            b'/' if matches!(b.get(i + 1), Some(b'*' | b'/')) => {
                if let Some(n) = quoted(&s[i..])? {
                    i += n;
                    continue;
                }
                i += 1;
            }
            b'\'' | b'"' => {
                if let Some(n) = quoted(&s[i..])? {
                    i += n;
                    continue;
                }
                i += 1;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => i += 1,
        }
    }
    Err("unterminated C action".into())
}
/// Skip whitespace and grammar comments between tokens.
pub fn trim(mut s: &str) -> Result<&str, String> {
    loop {
        s = s.trim_start();
        if !s.starts_with("/*") && !s.starts_with("//") {
            return Ok(s);
        }
        s = &s[quoted(s)?.unwrap()..]
    }
}
