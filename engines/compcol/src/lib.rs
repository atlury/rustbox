#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

mod error;
mod traits;

pub use error::Error;
pub use traits::{Algorithm, ContiguousDecoder, Decoder, Encoder, Flush, Progress, Status};

#[cfg(feature = "deflate")]
mod bits;
#[cfg(any(feature = "zlib", feature = "gzip"))]
mod checksum;
#[cfg(feature = "deflate")]
mod huffman;

#[cfg(all(feature = "deflate", feature = "alloc"))]
pub mod deflate;
#[cfg(all(feature = "zlib", feature = "alloc"))]
pub mod zlib;
#[cfg(all(feature = "gzip", feature = "alloc"))]
pub mod gzip;
#[cfg(feature = "lzma")]
pub mod lzma;
#[cfg(feature = "xz")]
pub(crate) mod lzma2_internal;
#[cfg(feature = "xz")]
pub mod xz;
#[cfg(feature = "lz4")]
pub mod lz4;
#[cfg(feature = "bzip2")]
pub mod bzip2;
#[cfg(feature = "bcj")]
pub mod bcj;
#[cfg(feature = "delta")]
pub mod delta;
