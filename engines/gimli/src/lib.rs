//! Safe DWARF unit and line-number reader subset of gimli 0.34.0.
#![no_std]
#![forbid(unsafe_code)]
#[cfg_attr(feature = "read", macro_use)]
extern crate alloc;
mod common;
pub use common::*;
pub mod constants;
pub use constants::*;
mod endianity;
pub use endianity::*;
pub mod leb128;
pub mod read;
pub use read::*;
