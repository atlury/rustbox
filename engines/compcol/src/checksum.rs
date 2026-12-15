#[cfg(any(
    all(feature = "zlib", not(feature = "embed")),
    feature = "checksum",
    test
))]
#[derive(Debug, Clone, Copy)]
pub struct Adler32 {
    a: u32,
    b: u32,
}

#[cfg(any(
    all(feature = "zlib", not(feature = "embed")),
    feature = "checksum",
    test
))]
impl Adler32 {
    pub const fn new() -> Self {
        Self { a: 1, b: 0 }
    }

    pub fn update(&mut self, data: &[u8]) {
        #[cfg(target_arch = "x86_64")]
        let (a, b) = adler32_swar(self.a, self.b, data);
        #[cfg(not(target_arch = "x86_64"))]
        let (a, b) = adler32_lanes(self.a, self.b, data);
        self.a = a;
        self.b = b;
    }

    pub const fn finalize(&self) -> u32 {
        (self.b << 16) | self.a
    }

    #[cfg_attr(not(feature = "checksum"), allow(dead_code))]
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

#[cfg(any(
    all(feature = "zlib", not(feature = "embed")),
    feature = "checksum",
    test
))]
impl Default for Adler32 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(
    all(feature = "zlib", not(feature = "embed")),
    feature = "checksum",
    test
))]
const ADLER_MOD: u32 = 65521;

#[cfg(all(
    not(target_arch = "x86_64"),
    any(
        all(feature = "zlib", not(feature = "embed")),
        feature = "checksum",
        test
    )
))]
fn adler32_lanes(mut a: u32, mut b: u32, data: &[u8]) -> (u32, u32) {
    const MOD: u32 = ADLER_MOD;
    const BLOCK: usize = 32 * 4096;
    for block in data.chunks(BLOCK) {
        let (chunks, tail) = block.as_chunks::<32>();
        if !chunks.is_empty() {
            let mut s = [0u32; 32];
            let mut t = [0u32; 32];
            for c in chunks {
                for i in 0..32 {
                    s[i] += c[i] as u32;
                    t[i] += s[i];
                }
            }
            let n = (chunks.len() * 32) as u64;
            let mut sum_s = 0u64;
            let mut sum_t = 0u64;
            let mut weighted = 0u64;
            for i in 0..32 {
                sum_s += s[i] as u64;
                sum_t += t[i] as u64;
                weighted += i as u64 * s[i] as u64;
            }
            let bb = b as u64 + n * a as u64 + 32 * sum_t - weighted;
            a = ((a as u64 + sum_s) % MOD as u64) as u32;
            b = (bb % MOD as u64) as u32;
        }
        for &byte in tail {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (a, b)
}

#[cfg(all(
    target_arch = "x86_64",
    any(
        all(feature = "zlib", not(feature = "embed")),
        feature = "checksum",
        test
    )
))]
fn adler32_swar(mut a: u32, mut b: u32, data: &[u8]) -> (u32, u32) {
    const MOD: u64 = ADLER_MOD as u64;
    const LO: u64 = 0x00FF_00FF_00FF_00FF;
    const BLOCK: usize = 256;
    let (chunks, tail) = data.as_chunks::<32>();
    for block in chunks.chunks(BLOCK) {
        let mut even = [0u64; 4];
        let mut odd = [0u64; 4];
        let mut sum = 0u64;
        let mut prefix = 0u64;
        for chunk in block {
            let (words, _) = chunk.as_chunks::<8>();
            let mut lanes = 0u64;
            for ((w, e), o) in words.iter().zip(&mut even).zip(&mut odd) {
                let w = u64::from_le_bytes(*w);
                let lo = w & LO;
                let hi = (w >> 8) & LO;
                *e += lo;
                *o += hi;
                lanes += lo + hi;
            }
            prefix += sum;
            sum += lanes.wrapping_mul(0x0001_0001_0001_0001) >> 48;
        }
        let k = block.len() as u64;
        let mut weighted = 0u64;
        for (j, (e, o)) in even.iter().zip(&odd).enumerate() {
            for l in 0..4 {
                let i = (8 * j + 2 * l) as u64;
                weighted += (32 - i) * ((e >> (16 * l)) & 0xFFFF);
                weighted += (31 - i) * ((o >> (16 * l)) & 0xFFFF);
            }
        }
        let bb = b as u64 + 32 * k * a as u64 + 32 * prefix + weighted;
        a = ((a as u64 + sum) % MOD) as u32;
        b = (bb % MOD) as u32;
    }
    for &byte in tail {
        a += byte as u32;
        b += a;
    }
    (a % ADLER_MOD, b % ADLER_MOD)
}

#[cfg(any(
    all(feature = "gzip", not(feature = "embed")),
    feature = "rar3",
    feature = "checksum",
    test
))]
#[derive(Debug, Clone, Copy)]
pub struct Crc32 {
    state: u32,
}

#[cfg(any(
    all(feature = "gzip", not(feature = "embed")),
    feature = "rar3",
    feature = "checksum",
    test
))]
impl Crc32 {
    pub const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.state = rustbox_primitive_core::crc::crc32_ieee_raw(self.state, data);
    }

    pub const fn finalize(&self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }

    #[cfg(any(
        all(feature = "gzip", not(feature = "embed")),
        feature = "checksum",
        test
    ))]
    #[cfg_attr(not(feature = "checksum"), allow(dead_code))]
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

#[cfg(any(
    all(feature = "gzip", not(feature = "embed")),
    feature = "rar3",
    feature = "checksum",
    test
))]
impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler32_known_vectors() {
        // RFC 1950 examples: Adler-32("") = 1, Adler-32("a") = 0x00620062.
        let mut a = Adler32::new();
        a.update(b"");
        assert_eq!(a.finalize(), 1);

        let mut a = Adler32::new();
        a.update(b"a");
        assert_eq!(a.finalize(), 0x0062_0062);

        // "Wikipedia" → 0x11E60398 per Wikipedia's article.
        let mut a = Adler32::new();
        a.update(b"Wikipedia");
        assert_eq!(a.finalize(), 0x11E6_0398);
    }

    #[test]
    fn crc32_known_vectors() {
        // CRC-32("") = 0; CRC-32("123456789") = 0xCBF43926 (the classic check
        // value from the CRC catalogue).
        let mut c = Crc32::new();
        c.update(b"");
        assert_eq!(c.finalize(), 0);

        let mut c = Crc32::new();
        c.update(b"123456789");
        assert_eq!(c.finalize(), 0xCBF4_3926);
    }

    #[test]
    fn crc32_chunked_matches_oneshot() {
        let data: alloc::vec::Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let mut whole = Crc32::new();
        whole.update(&data);

        let mut chunked = Crc32::new();
        for chunk in data.chunks(7) {
            chunked.update(chunk);
        }
        assert_eq!(whole.finalize(), chunked.finalize());
    }
    /// Bit-at-a-time CRC-32 and byte-at-a-time Adler-32, straight from the
    /// RFCs, to check the fast paths against.
    fn crc32_ref(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    }

    fn adler32_ref(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &x in data {
            a = (a + x as u32) % 65521;
            b = (b + a) % 65521;
        }
        b << 16 | a
    }

    #[test]
    fn fast_paths_match_reference() {
        let mut x = 0x1234_5678u32;
        let data: alloc::vec::Vec<u8> = (0..300_000)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                // A run of 0xFF over a whole block pushes the Adler lane sums
                // to their maximum.
                if i < 150_000 { 0xFF } else { x as u8 }
            })
            .collect();
        let lens = [
            0, 1, 7, 8, 15, 31, 32, 33, 63, 64, 65, 95, 96, 97, 4095, 8191, 8192, 8193, 5552,
            65536, 131_072, 140_000, 300_000,
        ];
        for &n in &lens {
            let d = &data[..n];
            let mut c = Crc32::new();
            c.update(d);
            assert_eq!(c.finalize(), crc32_ref(d), "crc32 len {n}");
            let mut a = Adler32::new();
            a.update(d);
            assert_eq!(a.finalize(), adler32_ref(d), "adler32 len {n}");
        }
        // Uneven splits give the same result as one call.
        for step in [1usize, 3, 1000, 8191, 70_001] {
            let mut c = Crc32::new();
            let mut a = Adler32::new();
            for piece in data.chunks(step) {
                c.update(piece);
                a.update(piece);
            }
            assert_eq!(c.finalize(), crc32_ref(&data), "crc32 step {step}");
            assert_eq!(a.finalize(), adler32_ref(&data), "adler32 step {step}");
        }
    }
}
