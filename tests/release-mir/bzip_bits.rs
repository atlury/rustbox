// Public operations on the private codec source. Oracle is a sequence of bits.
#![forbid(unsafe_code)]
#[path = "../../engines/compcol/src/bzip2/bits.rs"]
mod bits;
#[path = "../../engines/compcol/src/error.rs"]
pub mod error;
use bits::{BitReader, BitWriter};
use error::Error;

fn value(bits: &[u8]) -> u64 {
    bits.iter().fold(0, |a, &b| 2 * a + u64::from(b))
}

fn reads(data: &[u8]) -> usize {
    let all: Vec<_> = data
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| b >> i & 1))
        .collect();
    let mut checks = 0;
    for bytes in 0..=data.len() {
        let end = 8 * bytes;
        for p in 0..=end + 8 {
            let q = &all[p.min(end)..end];
            let k = q.len().min(32);
            let mut r = BitReader::new(&data[..bytes]);
            r.skip(p);
            assert_eq!(r.total_bits(), end);
            assert_eq!(r.remaining(), q.len());
            assert_eq!(r.bytes_consumed(), p / 8);
            assert_eq!(r.peek32(), ((value(&q[..k]) << (32 - k)) as u32, k));
            assert_eq!(r.position(), p);
            r.align_to_byte();
            assert_eq!(r.position(), p.div_ceil(8) * 8);
            for n in (0..=32).chain([48]) {
                let mut r = BitReader::new_at(&data[..bytes], p);
                let got = if n == 48 {
                    r.read_bits_48()
                } else {
                    r.read_bits(n as u32).map(u64::from)
                };
                assert_eq!(got, q.get(..n).map(value).ok_or(Error::UnexpectedEnd));
                assert_eq!(r.position(), p + n.min(q.len()));
                checks += 1;
            }
        }
    }
    checks
}

fn writes(start: usize) {
    let mut w = BitWriter::new();
    let mut q = Vec::new();
    let mut dst = vec![0xab];
    fn emit(q: &mut Vec<u8>, n: usize, v: u64) {
        q.extend((0..n).rev().map(|i| (v >> i & 1) as u8));
    }
    for i in 0..start {
        w.write_bit(i as u32);
        emit(&mut q, 1, i as u64);
    }
    for n in 1..=32 {
        let x = 0x9a4b782d_u32.rotate_left(n);
        w.write_bits(n, x);
        emit(&mut q, n as usize, x as u64);
    }
    w.write_bits_48(0xffff314159265359);
    emit(&mut q, 48, 0x314159265359);
    let codes: Vec<u32> = (1..=24).map(|n| n << 24 | (0x56ab32 % (1 << n))).collect();
    for i in 0..24u16 {
        let symbols = [i, 23 - i, 0, 23, i];
        w.write_codes(&codes, &symbols);
        for s in symbols {
            emit(&mut q, s as usize + 1, u64::from(codes[s as usize]));
        }
        // A repeated drain, even after an empty group, must not release
        // the byte containing the start of the most recent code.
        let settled = (q.len() - (usize::from(i) + 1)) / 8;
        w.take_settled(&mut dst);
        assert_eq!(dst.len(), 1 + settled);
        w.write_codes(&codes, &[]);
        w.take_settled(&mut dst);
        assert_eq!(dst.len(), 1 + settled);
    }
    w.take_all(&mut dst);
    assert_eq!(dst.len(), 1 + q.len() / 8);
    w.align_to_byte();
    w.take_all(&mut dst);
    q.resize(q.len().next_multiple_of(8), 0);
    assert_eq!(dst[0], 0xab);
    assert!(
        dst[1..]
            .iter()
            .copied()
            .eq(q.chunks_exact(8).map(|b| value(b) as u8))
    );
}

fn main() {
    let mut n: usize = (0..=255u8).map(|b| reads(&[b])).sum();
    for seed in [0, 255, 0xa6, 0x13u8] {
        n += reads(&std::array::from_fn::<_, 16, _>(|i| {
            seed.rotate_left(i as u32)
        }));
    }
    for start in 0..32 {
        writes(start)
    }
    println!("BZIP_BITS_PASS {n} reads and 32 mixed writes");
}
