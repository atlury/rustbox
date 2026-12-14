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

