// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

const YES_BUFSIZE: usize = 8192;

/// Build repeated output buffer for `yes` (matching GNU `yes.c` `BUFSIZ` packing).
pub fn build_yes_buffer(operands: &[&[u8]]) -> Vec<u8> {
    let mut line = Vec::new();
    if operands.is_empty() {
        line.extend_from_slice(b"y\n");
    } else {
        let mut i = 0;
        while i < operands.len() {
            if i > 0 {
                line.push(b' ');
            }
            line.extend_from_slice(operands[i]);
            i += 1;
        }
        line.push(b'\n');
    }

    let line_len = line.len();
    if line_len > YES_BUFSIZE / 2 {
        return line;
    }

    let repeats = YES_BUFSIZE / line_len;
    let total = repeats * line_len;
    let mut buf = Vec::with_capacity(total);
    let mut r = 0;
    while r < repeats {
        buf.extend_from_slice(&line);
        r += 1;
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_default_y_buffer() {
        let buf = build_yes_buffer(&[]);
        assert_eq!(buf.len(), 8192);
        assert!(buf.starts_with(b"y\ny\ny\n"));
    }

    #[test]
    fn packs_multi_operand_line() {
        let buf = build_yes_buffer(&[b"alpha", b"beta"]);
        assert!(buf.starts_with(b"alpha beta\nalpha beta\n"));
        assert_eq!(buf.len() % b"alpha beta\n".len(), 0);
    }
}
