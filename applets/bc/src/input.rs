// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    MAX_INPUT,
    parser::{BcInterner, BcStmt, parse},
};
use alloc::format;
use alloc::{boxed::Box, string::String, vec::Vec};
use rustbox_sys::stream::Reader;

pub(super) struct Lines {
    reader: Reader,
    buf: Box<[u8; 8192]>,
    start: usize,
    end: usize,
}
impl Lines {
    pub fn new(reader: Reader) -> Self {
        Self {
            reader,
            buf: Box::new([0; 8192]),
            start: 0,
            end: 0,
        }
    }
    pub fn line(&mut self, dest: &mut Vec<u8>) -> Result<bool, String> {
        let old = dest.len();
        loop {
            if self.start == self.end {
                self.end = self.reader.read(&mut *self.buf)?;
                self.start = 0;
                if self.end == 0 {
                    return Ok(dest.len() != old);
                }
            }
            let bytes = &self.buf[self.start..self.end];
            let newline = bytes.iter().position(|&b| b == b'\n');
            let n = newline.map_or(bytes.len(), |i| i + 1);
            if n > MAX_INPUT - dest.len() {
                return Err("bc: input unit exceeds 16 MiB".into());
            }
            dest.extend_from_slice(&bytes[..n]);
            self.start += n;
            if newline.is_some() {
                return Ok(true);
            }
        }
    }

    // Stop at a complete program line so read() sees the next line of the same stdin.
    pub fn unit(
        &mut self,
        dest: &mut Vec<u8>,
        interner: &mut BcInterner,
    ) -> Result<Option<Vec<BcStmt>>, String> {
        dest.clear();
        let (mut braces, mut comment, mut string) = (0usize, false, false);
        loop {
            let mut i = dest.len();
            if !self.line(dest)? {
                return if dest.is_empty() {
                    Ok(None)
                } else {
                    Err("bc: incomplete program at end of input".into())
                };
            }
            let mut line_hash = false;
            while i < dest.len() {
                let b = dest[i];
                let next = dest.get(i + 1);
                if comment {
                    if b == b'*' && next == Some(&b'/') {
                        comment = false;
                        i += 1;
                    }
                } else if string {
                    if b == b'"' {
                        string = false;
                    }
                } else {
                    match b {
                        b'/' if next == Some(&b'*') => {
                            comment = true;
                            i += 1;
                        }
                        b'#' => {
                            line_hash = true;
                            break;
                        }
                        b'"' => string = true,
                        b'{' => braces += 1,
                        b'}' => braces = braces.saturating_sub(1),
                        _ => {}
                    }
                }
                i += 1;
            }
            let continued = !line_hash && dest.ends_with(b"\\\n");
            if !comment && !string && braces == 0 && !continued {
                match parse(dest, interner) {
                    Ok(stmts) => return Ok(Some(stmts)),
                    Err((_, true)) => continue,
                    Err((line, false)) => {
                        return Err(format!("bc: syntax error on input line {line}"));
                    }
                }
            }
        }
    }
}
