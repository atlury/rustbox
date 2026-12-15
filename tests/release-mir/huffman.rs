// Use the area of each symbol in a depth-20 binary tree as the oracle.
// Neither canonical assignment nor prefix lookup uses the codec's counters.
#![forbid(unsafe_code)]
#[path = "../../engines/compcol/src/bits.rs"]
pub mod bits;
#[path = "../../engines/compcol/src/bzip2"]
mod bzip {
    pub mod bits;
    pub mod huffman;
}
#[path = "../../engines/compcol/src/huffman.rs"]
pub mod deflate;
#[path = "../../engines/compcol/src/error.rs"]
pub mod error;
use bzip::huffman::{DecodeTable, build_canonical_codes, build_canonical_lengths};
use error::Error::*;

fn check(lens: &[u8], exhaustive: bool, tally: &mut [usize; 4]) {
    let mut order: Vec<_> = (0..lens.len()).collect();
    order.sort_by_key(|&i| lens[i]);
    let used: u32 = lens.iter().map(|&n| 1 << (20 - n)).sum();
    let bz = DecodeTable::from_lengths(lens);
    let df = (lens.iter().all(|&n| n <= 15))
        .then(|| deflate::CanonicalDecoder::<258>::from_lengths(lens));
    if used > 1 << 20 {
        assert!(matches!(bz, Err(InvalidHuffmanTree)), "{lens:?}");
        assert!(!matches!(df, Some(Ok(_))));
        tally[0] += 1;
        return;
    }
    tally[1] += 1;
    let table = bz.unwrap();
    let dec = df.map(Result::unwrap);
    let codes = build_canonical_codes(lens);
    let mut cursor = 0u32;
    for &i in &order {
        let n = lens[i] as usize;
        let w = cursor << 12;
        assert_eq!(codes[i], w >> (32 - n));
        let expected = (i as u16, n);
        for word in [w, w | (u32::MAX >> n)] {
            assert_eq!(table.decode_window(word, n), Ok(expected));
            assert_eq!(table.decode_window(word, 32), Ok(expected));
            assert_eq!(table.decode_window(word, n - 1), Err(UnexpectedEnd));
            if let Some(d) = &dec {
                for k in [n - 1, n, 32] {
                    let mut r = bits::BitReader::new();
                    r.set_parts(word.reverse_bits() as u64, k as u32);
                    let before = r.parts();
                    let wanted = (k >= n).then_some(i as u16);
                    assert_eq!(d.decode(&mut r), Ok(wanted));
                    let consumed = if wanted.is_some() { n } else { 0 };
                    assert_eq!(
                        r.parts(),
                        (before.0 >> consumed, before.1 - consumed as u32)
                    );
                }
                tally[2] += 1;
            }
        }
        cursor += 1 << (20 - n);
    }
    if used < 1 << 20 {
        assert_eq!(table.decode_window(u32::MAX, 20), Err(InvalidHuffmanTree));
    }
    if exhaustive {
        for slot in 0..1024u32 {
            let word = slot << 22;
            let mut stop = 0;
            let wanted = order.iter().find_map(|&i| {
                stop += 1u32 << (20 - lens[i]);
                ((word >> 12) < stop).then_some((i as u16, lens[i] as usize))
            });
            assert_eq!(
                table.decode_window(word, 32),
                wanted.ok_or(InvalidHuffmanTree)
            );
            tally[3] += 1;
        }
    }
}

fn main() {
    for invalid in [&[][..], &[0], &[1, 21], &[255], &[9; 259]] {
        assert!(matches!(
            DecodeTable::from_lengths(invalid),
            Err(InvalidHuffmanTree)
        ));
    }
    let mut tally = [0; 4];
    for n in 1..=6 {
        for mut x in 0..4usize.pow(n) {
            let lens: Vec<_> = (0..n)
                .map(|_| {
                    let l = x % 4 + 1;
                    x /= 4;
                    l as u8
                })
                .collect();
            check(&lens, n <= 3, &mut tally);
        }
    }
    for width in 1..=20 {
        let mut lengths: Vec<_> = (1..=width).rev().collect();
        lengths.push(width);
        check(&lengths, true, &mut tally);
    }
    for n in [2, 3, 17, 258] {
        let f: Vec<_> = (0..n)
            .map(|i| if i % 3 == 0 { 0 } else { 1u32 << (i % 31) })
            .collect();
        let ls = build_canonical_lengths(&f, 20);
        assert!(ls.iter().all(|&l| (1..=17).contains(&l)));
        assert_eq!(ls.iter().map(|&l| 1u32 << (17 - l)).sum::<u32>(), 1 << 17);
        check(&ls, true, &mut tally);
    }
    println!("HUFFMAN_PASS {tally:?} oversubscribed, valid, DEFLATE windows, bzip2 slots");
}
