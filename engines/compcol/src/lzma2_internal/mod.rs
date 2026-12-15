pub(crate) mod lzma2_decoder;

#[cfg(any(feature = "xz", feature = "lzma2", test))]
pub(crate) mod lzma2_encoder;
