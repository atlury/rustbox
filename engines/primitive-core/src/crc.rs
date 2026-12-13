// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared table-driven CRC kernels (IEEE CRC-32, MSB/POSIX/Bzip2 CRC-32,
//! Castagnoli CRC-32C, and ECMA-182 CRC-64/XZ) with slice-by-8 folding.

const fn build_reflected_u32<const SLICES: usize>(poly: u32) -> [[u32; 256]; SLICES] {
    let mut t = [[0u32; 256]; SLICES];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { poly ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut s = 1;
    while s < SLICES {
        let mut j = 0;
        while j < 256 {
            let p = t[s - 1][j];
            t[s][j] = (p >> 8) ^ t[0][(p & 0xFF) as usize];
            j += 1;
        }
        s += 1;
    }
    t
}

const fn build_forward_u32<const SLICES: usize>(poly: u32) -> [[u32; 256]; SLICES] {
    let mut t = [[0u32; 256]; SLICES];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ poly
            } else {
                c << 1
            };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut s = 1;
    while s < SLICES {
        let mut j = 0;
        while j < 256 {
            let p = t[s - 1][j];
            t[s][j] = (p << 8) ^ t[0][(p >> 24) as usize];
            j += 1;
        }
        s += 1;
    }
    t
}

const fn build_reflected_u64<const SLICES: usize>(poly: u64) -> [[u64; 256]; SLICES] {
    let mut t = [[0u64; 256]; SLICES];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { poly ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut s = 1;
    while s < SLICES {
        let mut j = 0;
        while j < 256 {
            let p = t[s - 1][j];
            t[s][j] = (p >> 8) ^ t[0][(p & 0xFF) as usize];
            j += 1;
        }
        s += 1;
    }
    t
}

static IEEE_TABLES: [[u32; 256]; 8] = build_reflected_u32::<8>(0xEDB8_8320);
static MSB_TABLES: [[u32; 256]; 8] = build_forward_u32::<8>(0x04C1_1DB7);
static CRC32C_TABLE: [[u32; 256]; 1] = build_reflected_u32::<1>(0x82F6_3B78);
static CRC64_XZ_TABLES: [[u64; 256]; 8] = build_reflected_u64::<8>(0xC96C_5795_D787_0F42);

/// Update a raw (uninverted) reflected IEEE CRC-32 (`0xEDB88320`) state.
#[inline]
pub fn crc32_ieee_raw(mut state: u32, data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<8>();
    for w in words {
        let lo = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) ^ state;
        state = IEEE_TABLES[7][(lo & 0xFF) as usize]
            ^ IEEE_TABLES[6][((lo >> 8) & 0xFF) as usize]
            ^ IEEE_TABLES[5][((lo >> 16) & 0xFF) as usize]
            ^ IEEE_TABLES[4][(lo >> 24) as usize]
            ^ IEEE_TABLES[3][w[4] as usize]
            ^ IEEE_TABLES[2][w[5] as usize]
            ^ IEEE_TABLES[1][w[6] as usize]
            ^ IEEE_TABLES[0][w[7] as usize];
    }
    for &b in tail {
        state = (state >> 8) ^ IEEE_TABLES[0][((state ^ u32::from(b)) & 0xFF) as usize];
    }
    state
}

/// Standard IEEE 802.3 / ISO-HDLC / gzip / zip / GPT CRC-32 (`init = !0`, `xorout = !0`).
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    !crc32_ieee_raw(0xFFFF_FFFF, data)
}

#[derive(Clone, Copy, Debug)]
pub struct Crc32Ieee(u32);

impl Crc32Ieee {
    #[inline]
    pub const fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    #[inline]
    pub fn reset(&mut self) {
        self.0 = 0xFFFF_FFFF;
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0 = crc32_ieee_raw(self.0, data);
    }

    #[inline]
    pub const fn finalize(self) -> u32 {
        !self.0
    }
}

impl Default for Crc32Ieee {
    fn default() -> Self {
        Self::new()
    }
}

/// Update a raw (uninverted) forward MSB-first CRC-32 (`0x04C11DB7`) state.
#[inline]
pub fn crc32_msb_raw(mut state: u32, data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<8>();
    for w in words {
        let hi = u32::from_be_bytes([w[0], w[1], w[2], w[3]]) ^ state;
        state = MSB_TABLES[7][(hi >> 24) as usize]
            ^ MSB_TABLES[6][((hi >> 16) & 0xFF) as usize]
            ^ MSB_TABLES[5][((hi >> 8) & 0xFF) as usize]
            ^ MSB_TABLES[4][(hi & 0xFF) as usize]
            ^ MSB_TABLES[3][w[4] as usize]
            ^ MSB_TABLES[2][w[5] as usize]
            ^ MSB_TABLES[1][w[6] as usize]
            ^ MSB_TABLES[0][w[7] as usize];
    }
    for &b in tail {
        state = (state << 8) ^ MSB_TABLES[0][(((state >> 24) as u8) ^ b) as usize];
    }
    state
}

#[inline]
pub fn crc32_msb_byte(state: u32, b: u8) -> u32 {
    (state << 8) ^ MSB_TABLES[0][(((state >> 24) as u8) ^ b) as usize]
}

/// POSIX `cksum` CRC-32 (`init = 0`, MSB-first `0x04C11DB7`, length appended, `xorout = !0`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Crc32Cksum(u32);

impl Crc32Cksum {
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0 = crc32_msb_raw(self.0, data);
    }

    #[inline]
    pub const fn finalize_raw(self) -> u32 {
        !self.0
    }

    #[inline]
    pub fn finalize_posix(mut self, mut remaining: u64) -> u32 {
        while remaining != 0 {
            self.0 = crc32_msb_byte(self.0, remaining as u8);
            remaining >>= 8;
        }
        !self.0
    }
}

/// Bzip2 CRC-32 (`init = !0`, MSB-first `0x04C11DB7`, `xorout = !0`).
#[derive(Clone, Copy, Debug)]
pub struct Crc32Bzip2(u32);

impl Crc32Bzip2 {
    #[inline]
    pub const fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    #[inline]
    pub fn reset(&mut self) {
        self.0 = 0xFFFF_FFFF;
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0 = crc32_msb_raw(self.0, data);
    }

    #[inline]
    pub fn update_byte(&mut self, b: u8) {
        self.0 = crc32_msb_byte(self.0, b);
    }

    #[inline]
    pub const fn finalize(self) -> u32 {
        !self.0
    }
}

impl Default for Crc32Bzip2 {
    fn default() -> Self {
        Self::new()
    }
}

/// Update a raw (uninverted) reflected Castagnoli CRC-32C (`0x82F63B78`) state.
#[inline]
pub fn crc32c_raw(mut state: u32, data: &[u8]) -> u32 {
    for &b in data {
        state = (state >> 8) ^ CRC32C_TABLE[0][((state ^ u32::from(b)) & 0xFF) as usize];
    }
    state
}

/// Update a raw (uninverted) reflected ECMA-182 CRC-64/XZ (`0xC96C5795D7870F42`) state.
#[inline]
pub fn crc64_xz_raw(mut state: u64, data: &[u8]) -> u64 {
    let (words, tail) = data.as_chunks::<8>();
    for w in words {
        let x = u64::from_le_bytes(*w) ^ state;
        state = CRC64_XZ_TABLES[7][(x & 0xFF) as usize]
            ^ CRC64_XZ_TABLES[6][((x >> 8) & 0xFF) as usize]
            ^ CRC64_XZ_TABLES[5][((x >> 16) & 0xFF) as usize]
            ^ CRC64_XZ_TABLES[4][((x >> 24) & 0xFF) as usize]
            ^ CRC64_XZ_TABLES[3][((x >> 32) & 0xFF) as usize]
            ^ CRC64_XZ_TABLES[2][((x >> 40) & 0xFF) as usize]
            ^ CRC64_XZ_TABLES[1][((x >> 48) & 0xFF) as usize]
            ^ CRC64_XZ_TABLES[0][(x >> 56) as usize];
    }
    for &b in tail {
        state = (state >> 8) ^ CRC64_XZ_TABLES[0][((state ^ u64::from(b)) & 0xFF) as usize];
    }
    state
}

#[derive(Clone, Copy, Debug)]
pub struct Crc64Xz(u64);

impl Crc64Xz {
    #[inline]
    pub const fn new() -> Self {
        Self(0xFFFF_FFFF_FFFF_FFFF)
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0 = crc64_xz_raw(self.0, data);
    }

    #[inline]
    pub const fn finalize(self) -> u64 {
        !self.0
    }
}

impl Default for Crc64Xz {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_check_values() {
        let msg = b"123456789";
        assert_eq!(crc32_ieee(msg), 0xCBF4_3926);

        let mut cksum = Crc32Cksum::new();
        cksum.update(msg);
        assert_eq!(cksum.finalize_raw(), 0x765E_7680);
        assert_eq!(cksum.finalize_posix(9), 0x377A_6011);

        let mut bz = Crc32Bzip2::new();
        bz.update(msg);
        assert_eq!(bz.finalize(), 0xFC89_1918);

        assert_eq!(!crc32c_raw(0xFFFF_FFFF, msg), 0xE306_9283);

        let mut xz = Crc64Xz::new();
        xz.update(msg);
        assert_eq!(xz.finalize(), 0x995D_C9BB_DF19_39FA);
    }
}
