//! ZIP CRC-32 delegated to `rustbox_primitive_core::crc` to share `.rodata` tables.

use rustbox_primitive_core::crc::{Crc32Ieee, crc32_ieee};

#[inline]
pub fn crc32(data: &[u8]) -> u32 {
    crc32_ieee(data)
}

#[derive(Debug, Clone, Default)]
pub struct Crc32(Crc32Ieee);

impl Crc32 {
    #[inline]
    pub fn new() -> Self {
        Self(Crc32Ieee::new())
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    pub fn checksum(&self) -> u32 {
        self.0.finalize()
    }
}
