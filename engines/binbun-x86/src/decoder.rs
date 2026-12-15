use core::iter::FusedIterator;
use crate::{DecodeError, Instruction, MAX_LENGTH, Mode, decode};
#[derive(Debug, Clone)]
pub struct Decoder<'a> {
    bytes: &'a [u8],
    mode: Mode,
    base: u64,
    offset: usize,
}
impl<'a> Decoder<'a> {
    pub const fn new(bytes: &'a [u8], mode: Mode, address: u64) -> Self {
        Self {
            bytes,
            mode,
            base: address,
            offset: 0,
        }
    }
    pub const fn offset(&self) -> usize {
        self.offset
    }
    pub const fn address(&self) -> u64 {
        self.base.wrapping_add(self.offset as u64)
    }
    pub const fn set_offset(&mut self, offset: usize) {
        self.offset = offset;
    }
    pub fn remaining(&self) -> &'a [u8] {
        self.bytes.get(self.offset..).unwrap_or_default()
    }
}
impl Iterator for Decoder<'_> {
    type Item = (u64, Result<Instruction, DecodeError>);
    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.remaining();
        if rest.is_empty() {
            return None;
        }
        let address = self.address();
        let result = decode(rest, self.mode);
        self.offset += result.as_ref().map_or(1, Instruction::len);
        Some((address, result))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rest = self.remaining().len();
        (rest.div_ceil(MAX_LENGTH), Some(rest))
    }
}
impl FusedIterator for Decoder<'_> {}
