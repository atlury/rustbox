mod tables;

pub mod decoder;
pub mod encoder;
mod inftable;
pub mod lz77;

pub use decoder::{Decoder, DecoderConfig};
pub use encoder::{Encoder, EncoderConfig, Strategy};
