//! Slice-based zero-copy `no_std` ZIP archive parser (`rawzip`).
#![forbid(unsafe_code)]
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

mod archive;
mod crc;
mod errors;
pub mod extra_fields;
mod headers;
mod locator;
mod mode;
pub mod path;
pub mod time;
mod utils;

pub use archive::*;
pub use crc::{Crc32, crc32};
pub use errors::{Error, ErrorKind};
pub use headers::EntryFlags;
pub use locator::*;
pub use mode::{CreatorSystem, EntryMode, VersionMadeBy};
