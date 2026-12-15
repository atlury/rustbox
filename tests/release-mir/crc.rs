// Table-free reference over the release libraries, including the two wide loops.
#![forbid(unsafe_code)]
use rustbox_primitive_core::crc::*;

fn check(data: &[u8], seed: u32) {
    let (mut ieee, mut msb, mut c, mut xz) = (seed, seed, seed, u64::from(seed) << 32);
    for &v in data {
        for i in 0..8 {
            let bit = (v >> i) & 1;
            ieee = (ieee >> 1)
                ^ if (ieee as u8 ^ bit) & 1 != 0 {
                    0xedb88320
                } else {
                    0
                };
            c = (c >> 1)
                ^ if (c as u8 ^ bit) & 1 != 0 {
                    0x82f63b78
                } else {
                    0
                };
            xz = (xz >> 1)
                ^ if (xz as u8 ^ bit) & 1 != 0 {
                    0xc96c5795d7870f42
                } else {
                    0
                };
            msb = (msb << 1)
                ^ if (msb >> 31) as u8 != (v >> (7 - i)) & 1 {
                    0x04c11db7
                } else {
                    0
                };
        }
    }
    assert_eq!(crc32_ieee_raw(seed, data), ieee);
    assert_eq!(crc32_msb_raw(seed, data), msb);
    assert_eq!(crc32c_raw(seed, data), c);
    assert_eq!(crc64_xz_raw(u64::from(seed) << 32, data), xz);
}

fn main() {
    let input = b"123456789";
    for at in 0..=input.len() {
        let mut posix = Crc32Cksum::new();
        let mut bz = Crc32Bzip2::new();
        let mut ieee = Crc32Ieee::new();
        let mut xz = Crc64Xz::new();
        for part in [&input[..at], &input[at..]] {
            posix.update(part);
            bz.update(part);
            ieee.update(part);
            xz.update(part);
        }
        assert_eq!(posix.finalize_posix(9), 930766865);
        assert_eq!(bz.finalize(), 0xfc891918);
        assert_eq!(ieee.finalize(), 0xcbf43926);
        assert_eq!(xz.finalize(), 0x995dc9bbdf1939fa);
    }
    assert_eq!(!crc32c_raw(!0, input), 0xe3069283);
    let mut data = [0u8; 32];
    for n in 0..=u16::MAX {
        let seed = u32::from(n) * 65537;
        for (i, v) in data.iter_mut().enumerate() {
            *v = seed.rotate_right(i as u32) as u8 ^ (i as u8).wrapping_mul(77);
        }
        let start = usize::from(n >> 8) % 8;
        check(&data[start..start + usize::from(n % 25)], seed);
    }
    println!("CRC_PASS 65536 inputs x 4 raw functions, 41 check values");
}
