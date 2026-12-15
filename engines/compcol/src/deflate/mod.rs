#[cfg(not(feature = "embed"))]
mod tables;

#[cfg(not(feature = "embed"))]
pub mod decoder;
#[cfg(not(feature = "embed"))]
pub mod encoder;
#[cfg(not(feature = "embed"))]
mod inftable;
#[cfg(not(feature = "embed"))]
pub mod lz77;

#[cfg(not(feature = "embed"))]
pub use decoder::{Decoder, DecoderConfig};
#[cfg(not(feature = "embed"))]
pub use encoder::{Encoder, EncoderConfig, Strategy};

#[cfg(feature = "embed")]
mod embed;
#[cfg(feature = "embed")]
pub use embed::{
    BlockEncoder, Decoder, DecoderConfig, Encoder, EncoderConfig, WindowedDecoder, compress,
    decompress, decompressed_len,
};

use crate::traits::Algorithm;

#[derive(Debug, Clone, Copy, Default)]
pub struct Deflate;

impl Algorithm for Deflate {
    const NAME: &'static str = "deflate";
    type Encoder = Encoder;
    type Decoder = Decoder;
    type EncoderConfig = EncoderConfig;
    type DecoderConfig = DecoderConfig;

    fn encoder_with(c: Self::EncoderConfig) -> Encoder {
        Encoder::with_config(c)
    }
    fn decoder_with(c: Self::DecoderConfig) -> Decoder {
        Decoder::with_config(c)
    }
}
