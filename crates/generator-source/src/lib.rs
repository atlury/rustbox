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
    if !s.starts_with('{') {
        return Err("expected C action".into());
    }
    let mut depth = 1;
    let mut i = 1;
    while i < s.len() {
        if let Some(n) = quoted(&s[i..])? {
            i += n;
            continue;
        }
        let c = s[i..].chars().next().unwrap();
        i += c.len_utf8();
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => {}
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
