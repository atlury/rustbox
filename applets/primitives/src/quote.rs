// SPDX-License-Identifier: GPL-3.0-or-later
//! C-locale shell escaping shared by file headers and stat's %N.
use alloc::vec::Vec;

pub(super) fn shell(name: &[u8], quote_colon: bool) -> Vec<u8> {
    let ordinary = |b: u8| b.is_ascii_alphanumeric() || b"%+,-./:]_@".contains(&b);
    let bare = name.iter().enumerate().all(|(i, &b)| {
        (ordinary(b) && !(quote_colon && b == b':'))
            || (b"#~".contains(&b) && i != 0)
            || (b"{}".contains(&b) && name.len() != 1)
    });
    if !name.is_empty() && bare {
        return name.to_vec();
    }
    let mut out = Vec::with_capacity(name.len() + 2);
    if name.contains(&b'\'') && name.iter().all(|&b| ordinary(b) || b" '".contains(&b)) {
        out.push(b'"');
        out.extend(name);
        out.push(b'"');
        return out;
    }
    out.push(b'\'');
    let mut escaped = false;
    for &b in name {
        if b == b'\'' {
            out.extend_from_slice(b"'\\''");
            escaped = false;
        } else if (b' '..=b'~').contains(&b) {
            if escaped {
                out.extend_from_slice(b"''");
                escaped = false;
            }
            out.push(b);
        } else {
            if !escaped {
                out.extend_from_slice(b"'$'");
                escaped = true;
            }
            out.push(b'\\');
            if (7..=13).contains(&b) {
                out.push(b"abtnvfr"[(b - 7) as usize]);
            } else {
                out.extend_from_slice(&[b'0' + (b >> 6), b'0' + ((b >> 3) & 7), b'0' + (b & 7)]);
            }
        }
    }
    out.push(b'\'');
    out
}
