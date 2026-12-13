#![allow(dead_code)]

//! Bzip2 block & combined-stream CRC-32 delegated to `rustbox_primitive_core::crc`.

use rustbox_primitive_core::crc::Crc32Bzip2;

#[derive(Clone, Copy)]
pub(crate) struct Crc32(Crc32Bzip2);

impl Crc32 {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self(Crc32Bzip2::new())
    }

    #[inline]
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    #[inline]
    pub(crate) fn value(&self) -> u32 {
        self.0.finalize()
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.0.reset();
    }
}
