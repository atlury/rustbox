// Compile the production modules unchanged. Only the probe uses std.
#![forbid(unsafe_code)]
#![allow(dead_code)]
extern crate self as rustbox_primitive_core;
#[path = "../../engines/primitive-core/src/crc.rs"]
mod crc;
#[path = "../../engines/compcol/src/error.rs"]
mod error;
#[path = "../../engines/compcol/src/traits.rs"]
mod traits;

#[path = "../../engines/compcol/src/bzip2"]
mod codec {
    mod bits;
    mod bwt;
    mod crc;
    mod huffman;
    mod mtf;
    #[path = "../mtf/ops.rs"]
    mod mtf_ops;
    mod rle;
    #[path = "../bwt/sais.rs"]
    mod sais;
    pub mod encoder {
        include!("../../engines/compcol/src/bzip2/encoder.rs");

        // A scalar oracle for every intermediate buffer, including the primary index.
        pub fn trace(e: &mut Encoder, input: &[u8]) {
            e.raw_reset();
            e.ensure_header();
            let mut remainder = !0u32;
            for chunk in input.chunks(3) {
                assert_eq!(e.absorb(chunk), (chunk.len(), false));
                e.block_crc.update(chunk);
                for &x in chunk {
                    remainder ^= u32::from(x) << 24;
                    for _ in 0..8 {
                        remainder =
                            (remainder << 1) ^ if remainder >> 31 != 0 { 0x04c11db7 } else { 0 };
                    }
                }
                assert_eq!(e.block_crc.value(), !remainder);
            }
            e.flush_run();
            let mut rle = Vec::new();
            for run in input.chunk_by(|x, y| x == y) {
                for part in run.chunks(255) {
                    rle.extend_from_slice(&part[..part.len().min(4)]);
                    if part.len() >= 4 {
                        rle.push((part.len() - 4) as u8);
                    }
                }
            }
            assert_eq!(&e.block[..e.nblock], rle);
            let n = rle.len();
            let doubled = rle.repeat(2);
            let mut order: Vec<_> = (0..n).collect();
            order.sort_by_key(|&i| &doubled[i..i + n]);
            let origin = order.iter().position(|&i| i == 0).unwrap();
            let last: Vec<_> = order.iter().map(|&i| doubled[i + n - 1]).collect();
            let mut alphabet = rle;
            alphabet.sort_unstable();
            alphabet.dedup();
            let mut ranks = Vec::new();
            for &c in &last {
                let j = alphabet.iter().position(|&x| x == c).unwrap();
                alphabet[..=j].rotate_right(1);
                ranks.push(j as u8);
            }
            let mut symbols = Vec::new();
            for run in ranks.chunk_by(|x, y| x == y) {
                if run[0] == 0 {
                    // Discard the leading one of (length+1), emit LSB first.
                    let m = run.len() + 1;
                    for i in 0..m.ilog2() {
                        symbols.push(((m >> i) & 1) as u16);
                    }
                } else {
                    symbols.extend(run.iter().map(|&r| u16::from(r) + 1));
                }
            }
            symbols.push(alphabet.len() as u16 + 1);
            e.encode_block();
            assert_eq!(e.l_buf, last);
            assert_eq!(e.mtf_buf, ranks);
            assert_eq!(e.sym_buf, symbols);
            assert_eq!(e.combined_crc, !remainder);
            assert_eq!(e.block_crc.value(), 0);
            e.write_footer();
            assert_eq!(&e.out[4..10], &[0x31, 0x41, 0x59, 0x26, 0x53, 0x59]);
            assert_eq!(&e.out[10..14], &(!remainder).to_be_bytes());
            let field = u32::from_be_bytes(e.out[14..18].try_into().unwrap());
            assert_eq!(field >> 7, origin as u32);
        }
    }
}

use codec::encoder::{Encoder, EncoderConfig, trace};
use traits::RawEncoder;

fn stream(e: &mut Encoder, data: &[u8], chunk: usize, size: usize) -> Vec<u8> {
    e.raw_reset();
    let mut out = Vec::new();
    let mut buf = vec![0; size];
    for mut input in data.chunks(chunk) {
        while !input.is_empty() {
            let p = e.raw_encode(input, &mut buf).unwrap();
            assert!(!p.done && (p.written > 0 || p.consumed > 0));
            out.extend_from_slice(&buf[..p.written]);
            input = &input[p.consumed..];
        }
    }
    assert!(!e.raw_finish(&mut []).unwrap().done);
    loop {
        let p = e.raw_finish(&mut buf).unwrap();
        assert_eq!(p.consumed, 0);
        out.extend_from_slice(&buf[..p.written]);
        if p.done {
            break;
        }
        assert!(p.written > 0);
    }
    let p = e.raw_finish(&mut buf).unwrap();
    assert!(p.done && p.written == 0 && p.consumed == 0);
    out
}

fn main() {
    let mut e = Encoder::new();
    let mut traces = 0;
    for n in 1..=9 {
        for v in 0..1usize << n {
            let bytes: Vec<_> = (0..n).map(|i| ((v >> i) & 1) as u8).collect();
            trace(&mut e, &bytes);
            traces += 1;
        }
    }
    let mut streams = 0;
    for file in std::fs::read_dir(std::env::args_os().nth(1).unwrap()).unwrap() {
        let path = file.unwrap().path();
        if !path.extension().is_some_and(|x| x == "bz2") {
            continue;
        }
        let data = std::fs::read(path.with_extension("")).unwrap();
        let reference = std::fs::read(path).unwrap();
        if !data.is_empty() && data.len() < 3000 {
            trace(&mut e, &data);
            traces += 1;
        }
        let mut enc = Encoder::with_config(EncoderConfig {
            level: reference[3] - b'0',
        });
        for (chunk, size) in [(1, 1), (49, 7), (99981, 4096)] {
            let result = stream(&mut enc, &data, chunk, size);
            assert!(result == reference, "stream {} {chunk} {size}", data.len());
            streams += 1;
        }
    }
    assert_eq!((traces, streams), (1047, 117));
    println!("INPUT_PASS {traces} traces {streams} streams");
}
