// Exercise the production slice and vector decoders with the same
// independently expanded blocks used by the installed command checks.
#![forbid(unsafe_code)]
extern crate alloc;
#[allow(dead_code)]
#[path = "../../engines/compcol/src/lz4/block.rs"]
mod block;
#[allow(dead_code)]
#[path = "../../engines/compcol/src/error.rs"]
mod error;

fn main() {
    let blocks = std::fs::read("legacy").unwrap();
    let bytes = std::fs::read("a").unwrap();
    let mut input = &blocks[4..];
    let mut plain = &bytes[..];
    let mut count = 0;
    for n in std::fs::read("sizes").unwrap().chunks_exact(4) {
        let len = u32::from_le_bytes(n.try_into().unwrap()) as usize;
        let size = u32::from_le_bytes(input[..4].try_into().unwrap()) as usize;
        let (src, rest) = input[4..].split_at(size);
        input = rest;
        let (want, next) = plain.split_at(len);
        plain = next;
        let mut v = vec![0xa5; 7];
        block::decode_block_append(src, &mut v, len).unwrap();
        assert_eq!(&v[..7], &[0xa5; 7]);
        assert_eq!(&v[7..], want);
        for pad in 0..=17 {
            let mut out = vec![0xa5; len + pad + 16];
            let end = len + pad + 8;
            let dst = &mut out[8..end];
            assert_eq!(block::decode_block_into(src, dst, len).unwrap(), len);
            assert_eq!(&dst[..len], want);
            assert!(
                out[..8]
                    .iter()
                    .chain(&out[end.min(8 + len + 15)..])
                    .all(|&b| b == 0xa5)
            );
            out.fill(0xa5);
            assert!(matches!(
                block::decode_block_into(src, &mut out[8..end], len - 1),
                Err(error::Error::Corrupt)
            ));
            assert!(
                out[..8]
                    .iter()
                    .chain(&out[end.min(8 + len - 1 + 15)..])
                    .all(|&b| b == 0xa5)
            );
        }
        count += 1;
    }
    assert!(plain.is_empty() && input.is_empty());
    println!("LZ_BOUNDS {count}");
}
