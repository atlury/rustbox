mod bits;
mod bwt;
mod crc;
mod decoder;
mod encoder;
mod huffman;
mod mtf;
#[path = "../mtf/ops.rs"]
#[allow(clippy::duplicate_mod)]
mod mtf_ops;
mod rle;
#[path = "../bwt/sais.rs"]
#[allow(clippy::duplicate_mod)]
mod sais;

pub use decoder::{Decoder, DecoderConfig};
pub use encoder::{Encoder, EncoderConfig};
