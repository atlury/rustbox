pub mod decode;
pub(crate) mod decode_4stream;
pub mod encode;
pub(crate) mod primitives;
pub mod weights;

pub const MAX_SYMBOL_VALUE: usize = 255;
pub const MAX_BITS: u8 = 11;
pub const MAX_TABLE_LOG: u8 = 12;
pub const FAST_TABLE_LOG: u8 = 11;
pub const DECODE_TABLE_SIZE: usize = 1 << FAST_TABLE_LOG;

pub const PAIR_TABLE_LOG: u8 = 11;
pub const PAIR_TABLE_SIZE: usize = 1 << PAIR_TABLE_LOG;

pub const FAST_LOOP_ROWS: bool = !cfg!(any(target_arch = "x86", target_arch = "x86_64"));

#[inline(always)]
pub(crate) const fn decode_row(symbol: u8, num_bits: u8) -> u16 {
    num_bits as u16 | ((symbol as u16) << 8)
}

#[derive(Clone, Copy, Default)]
pub struct HuffmanDecodeEntry {
    pub symbol: u8,
    pub num_bits: u8,
}
