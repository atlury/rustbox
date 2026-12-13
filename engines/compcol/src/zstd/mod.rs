//! Zstandard high-level hash-chain / optimal encoder (`levels 5..=22`).
//! Decoding and fast levels (`<= 4`) are handled by `zrip-*` in `rustbox-compression`.

mod encoder;
mod encoder_bitwriter;
mod encoder_fse;
mod encoder_huffman;
mod encoder_seq;
mod matcher;

pub use encoder::{DEFAULT_LEVEL, Encoder, EncoderConfig, MAX_LEVEL, MIN_LEVEL};
