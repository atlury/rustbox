#[cfg(not(feature = "embed"))]
mod full;
#[cfg(not(feature = "embed"))]
pub use full::{Decoder, Encoder, EncoderConfig};

#[cfg(feature = "embed")]
mod embed;
#[cfg(feature = "embed")]
pub use embed::{
    BlockEncoder, Decoder, Encoder, EncoderConfig, WindowedDecoder, compress, decompress,
    decompressed_len,
};
