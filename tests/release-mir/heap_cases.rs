// Replay the proved model against the actual private codec operations.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../engines/compcol/src/error.rs"]
mod error;
include!("../../engines/compcol/src/bzip2/huffman.rs");

fn main() {
    let mut cases = include_bytes!(env!("HEAP_CASES")).as_slice();
    let mut count = [0; 2];
    for _ in 0..7912 {
        let n = cases[0] as usize;
        let op = cases[1] as usize;
        let mut w = [0; 11];
        let mut h = [0; 11];
        for i in 1..=n {
            w[i] = i64::from(cases[i + 1]);
            h[i] = i as u16;
        }
        let heap = &mut h[..=n];
        if op == 0 {
            insert(heap, &w[..=n], n, n);
        } else {
            assert_eq!(pop(heap, &w[..=n], n), 1);
        }
        count[op] += 1;
        for i in 0..=n {
            assert_eq!(heap[i], u16::from(cases[n + 2 + i]), "{op} {w:?} slot {i}");
        }
        cases = &cases[2 * n + 3..];
    }
    assert_eq!(count, [4824, 3088]);
    let vectors = cases.len();
    for n in (2..=64).chain([258]) {
        let f: Vec<_> = (0..n)
            .map(|i| if n == 258 { 0 } else { 1 << (i % 32) })
            .collect();
        let (expected, rest) = cases.split_at(n);
        assert_eq!(build_canonical_lengths(&f), expected, "{n} symbols");
        cases = rest;
    }
    assert!(cases.is_empty());
    println!("HEAP_PASS {count:?} and {vectors} leaf lengths");
}
