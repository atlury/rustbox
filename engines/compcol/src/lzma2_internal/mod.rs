pub(crate) mod lzma2_decoder;

#[cfg(any(feature = "xz", test))]
pub(crate) mod lzma2_encoder;
