// Independent least-significant-bit-first queue, including widths zero and 64.
#![forbid(unsafe_code)]
#[path = "../../engines/compcol/src/bits.rs"]
pub mod bits;

fn number(q: &[u8]) -> u64 {
    q.iter().rev().fold(0, |v, &b| 2 * v + u64::from(b))
}

fn main() {
    let mut r = bits::BitReader::new();
    let mut count = 0;
    for pattern in [0, u64::MAX, 0x0123456789abcdef, 0x8000000000000001] {
        let bits: [u8; 64] = std::array::from_fn(|i| ((pattern >> i) & 1) as u8);
        for n in 0..=64 {
            let q = &bits[..n];
            r.set_parts(pattern, n as u32);
            assert_eq!(r.parts(), (number(q), n as u32));
            for k in 0..=n {
                let mut copy = r;
                assert_eq!(copy.peek(k as u32), number(&q[..k]));
                copy.drop_bits(k as u32);
                assert_eq!(copy.parts(), (number(&q[k..]), (n - k) as u32));
                count += 1;
            }
            let mut copy = r;
            copy.align_to_byte();
            assert_eq!(copy.parts(), (number(&q[n % 8..]), (n / 8 * 8) as u32));
            let mut copy = r;
            assert_eq!(copy.unfeed_whole_bytes(), (n / 8) as u32);
            assert_eq!(copy.parts(), (number(&q[..n % 8]), (n % 8) as u32));
            if n <= 56 {
                for b in 0..=255u8 {
                    let mut copy = r;
                    copy.feed(b);
                    assert_eq!(copy.bits_available(), (n + 8) as u32);
                    assert_eq!(copy.peek(n as u32), number(q));
                    copy.drop_bits(n as u32);
                    assert_eq!(copy.parts(), (u64::from(b), 8));
                }
            }
            r.reset();
            assert_eq!(r.parts(), (0, 0));
        }
    }
    println!("BITS_PASS {count} split points, 58368 byte appends");
}
