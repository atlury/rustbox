#![forbid(unsafe_code)]

use zrip_core::error::CompressError;

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

pub(crate) trait OutputSink {
    fn push(&mut self, byte: u8) -> Result<(), CompressError>;
    fn extend_from_slice(&mut self, data: &[u8]) -> Result<(), CompressError>;
    fn written(&self) -> usize;

    #[cfg(feature = "alloc")]
    #[inline]
    fn reserve(&mut self, _additional: usize) {}
}

#[cfg(feature = "alloc")]
impl OutputSink for Vec<u8> {
    #[inline]
    fn push(&mut self, byte: u8) -> Result<(), CompressError> {
        Vec::push(self, byte);
        Ok(())
    }

    #[inline]
    fn extend_from_slice(&mut self, data: &[u8]) -> Result<(), CompressError> {
        Vec::extend_from_slice(self, data);
        Ok(())
    }

    #[inline]
    fn written(&self) -> usize {
        self.len()
    }

    #[cfg(feature = "alloc")]
    #[inline]
    fn reserve(&mut self, additional: usize) {
        Vec::reserve(self, additional);
    }
}
