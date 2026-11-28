// SPDX-License-Identifier: GPL-3.0-or-later
// Byte offsets used by GNU Coreutils oputs_ when highlighting help text.
fn rustbox_option_bounds(text: &[u8], space: impl Fn(u8) -> bool) -> (usize, usize, usize, usize) {
    let first = text
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n'))
        .unwrap_or(text.len());
    let (option, mut double_space) = match text.iter().position(|&b| b == b'-') {
        Some(dash)
            if text[first..dash]
                .iter()
                .filter(|&&b| space(b))
                .take(2)
                .count()
                < 2 =>
        {
            (dash, true)
        }
        _ => (first, false),
    };
    let tail = &text[option..];
    let anchor = tail
        .iter()
        .position(|b| matches!(b, b',' | b'=' | b'[' | b' ' | b'\n'))
        .unwrap_or(tail.len());
    let mut desc = option + anchor;
    while let Some(&byte) = text.get(desc) {
        let next = text.get(desc + 1).copied().unwrap_or(0);
        if byte == b'\n' {
            break;
        }
        if byte == b'-' && next == b'-' {
            double_space = false;
        }
        if space(byte) && (byte == b'\t' || space(next) || (!double_space && next != b'-')) {
            break;
        }
        desc += 1;
    }
    (first, option, anchor, desc)
}
