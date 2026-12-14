#![forbid(unsafe_code)]

use crate::bitstream::reader_reverse::ReverseBitReader;
use crate::error::DecompressError;
use crate::fse::FseDecodeEntry;

pub struct FseState<'t> {
    table: &'t [FseDecodeEntry],
    state: u32,
}

impl<'t> FseState<'t> {
    pub fn new(
        table: &'t [FseDecodeEntry],
        accuracy_log: u8,
        reader: &mut ReverseBitReader,
    ) -> Result<Self, DecompressError> {
        let state = reader.read_bits(accuracy_log)?;
        Ok(Self { table, state })
    }

    #[inline]
    pub fn symbol(&self) -> u8 {
        self.table[self.state as usize].symbol
    }

    #[inline]
    pub fn num_bits(&self) -> u8 {
        self.table[self.state as usize].num_bits
    }

    #[inline]
    pub fn update_state(&mut self, reader: &mut ReverseBitReader) -> Result<(), DecompressError> {
        let entry = &self.table[self.state as usize];
        let bits = reader.read_bits(entry.num_bits)?;
        self.state = entry.base_line as u32 + bits;
        Ok(())
    }

    pub fn state(&self) -> u32 {
        self.state
    }
}
