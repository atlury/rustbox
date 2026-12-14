//! Signature-only profile. See LICENSE and ../CATALOG.md for provenance.
#![no_std]
#![forbid(unsafe_code)]
mod common;
mod error;
mod field25519;
mod ed25519;
mod edwards25519;

pub use common::*;
pub use error::*;
pub use ed25519::*;

mod sha512 {
    use rustbox_primitive_core::digest::Sha512;
    #[derive(Clone, Copy)]
    pub struct Hash(Sha512);
    impl Hash {
        pub fn new() -> Self { Self(Sha512::new()) }
        pub fn update(&mut self, bytes: impl AsRef<[u8]>) { self.0.update_mut(bytes.as_ref()) }
        pub fn finalize(self) -> [u8;64] { self.0.finalize() }
        pub fn hash(bytes: impl AsRef<[u8]>) -> [u8;64] { Sha512::new().update(bytes.as_ref()).finalize() }
    }
}
