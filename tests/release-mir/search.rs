// Link the release rlib. Use direct windows, independent of critical factorization.
#![forbid(unsafe_code)]
use rustbox_sedes::bytes::find;

fn check(hay: &[u8], needle: &[u8]) {
    let expected = if needle.is_empty() {
        Some(0)
    } else {
        hay.windows(needle.len()).position(|s| s == needle)
    };
    assert_eq!(find(hay, needle), expected, "{hay:?} {needle:?}");
}

// Binary notation with a leading sentinel encodes every word exactly once.
fn word(mut bits: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bits > 1 {
        bytes.push(if bits & 1 == 0 { 0 } else { 255 });
        bits >>= 1;
    }
    bytes
}

fn main() {
    let words: Vec<_> = (1..1 << 12).map(word).collect();
    for hay in &words {
        for needle in &words[..511] {
            check(hay, needle);
        }
    }
    for period in 1..=32 {
        let mut hay: Vec<_> = (0..4096).map(|i| (i % period) as u8).collect();
        for len in [5, 8, 31, 64, 129, 511] {
            let mut needle = hay[..len].to_vec();
            needle[len / 2] = 253;
            check(&hay, &needle);
            let start = hay.len() - len;
            hay[start..].copy_from_slice(&needle);
            check(&hay, &needle);
            for (i, byte) in hay[start..].iter_mut().enumerate() {
                *byte = ((start + i) % period) as u8;
            }
        }
    }
    println!("SEARCH_PASS");
}
