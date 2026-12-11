// SPDX-License-Identifier: GPL-3.0-or-later
use core::cmp::Ordering;

// Lexicographic fields: segment kind, significant digit count, byte spelling.
// A tilde sorts before exhaustion, then letters, then numeric segments.
type Key<'a> = (u8, usize, &'a [u8]);

fn key(run: &[u8]) -> Option<Key<'_>> {
    match run.first()? {
        b'~' => Some((0, 0, &[])),
        b'A'..=b'Z' | b'a'..=b'z' => Some((2, 0, run)),
        b'0'..=b'9' => {
            let first = run.iter().position(|&c| c != b'0').unwrap_or(run.len());
            let digits = &run[first..];
            Some((3, digits.len(), digits))
        }
        _ => None,
    }
}

fn parts(bytes: &[u8]) -> impl Iterator<Item = Key<'_>> {
    bytes
        .chunk_by(|a, b| {
            (a.is_ascii_alphabetic() && b.is_ascii_alphabetic())
                || (a.is_ascii_digit() && b.is_ascii_digit())
        })
        .filter_map(key)
        .chain(core::iter::once((1, 0, &[][..])))
}

pub(super) fn vercmp(a: &str, b: &str) -> Ordering {
    if a.eq_ignore_ascii_case(b) {
        Ordering::Equal
    } else {
        parts(a.as_bytes()).cmp(parts(b.as_bytes()))
    }
}
