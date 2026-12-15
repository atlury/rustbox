// Replay the proved model against the actual private codec operations.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../engines/compcol/src/bzip2/bits.rs"]
mod bits;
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
    let words = cases.len() / 4;
    for n in (2..=64).chain([258]) {
        let f: Vec<_> = (0..n)
            .map(|i| if n == 258 { 0 } else { 1 << (i % 32) })
            .collect();
        let (expected, rest) = cases.split_at(n * 4);
        let table: Vec<_> = expected
            .chunks_exact(4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
            .collect();
        let lengths = build_canonical_lengths(&f);
        let codes = build_canonical_codes(&lengths);
        assert_eq!(lengths.len(), n);
        assert_eq!(codes.len(), n);
        for i in 0..n {
            assert_eq!(u32::from(lengths[i]), table[i] >> 24);
            assert_eq!(codes[i], table[i] & 0x00ff_ffff);
        }
        let symbols: Vec<_> = (0..n as u16).collect();
        for offset in 0..8 {
            let mut writer = bits::BitWriter::new();
            for _ in 0..offset {
                writer.write_bit(1);
            }
            for group in symbols.chunks(50) {
                writer.write_codes(&table, group);
            }
            writer.align_to_byte();
            let mut buf = Vec::new();
            writer.take_all(&mut buf);
            let mut reader = bits::BitReader::new(&buf);
            assert_eq!(reader.read_bits(offset).unwrap(), (1 << offset) - 1);
            for (&len, &code) in lengths.iter().zip(&codes) {
                assert_eq!(reader.read_bits(len.into()).unwrap(), code);
            }
            assert!(reader.remaining() < 8);
            assert_eq!(reader.read_bits(reader.remaining() as u32).unwrap(), 0);
        }
        cases = rest;
    }
    assert!(cases.is_empty());
    println!("HEAP_PASS {count:?} and {words} canonical words at 8 offsets");
}
