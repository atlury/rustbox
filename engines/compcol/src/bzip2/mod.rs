use crate::traits::Algorithm;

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

#[derive(Debug, Clone, Copy, Default)]
pub struct Bzip2;

impl Algorithm for Bzip2 {
    const NAME: &'static str = "bzip2";
    type Encoder = Encoder;
    type Decoder = Decoder;
    type EncoderConfig = EncoderConfig;
    type DecoderConfig = DecoderConfig;

    fn encoder_with(c: Self::EncoderConfig) -> Encoder {
        Encoder::with_config(c)
    }
    fn decoder_with(c: DecoderConfig) -> Decoder {
        Decoder::with_config(c)
    }
}
