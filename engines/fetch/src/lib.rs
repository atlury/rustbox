// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use rustbox_primitive_core::{base_encoding, digest, dns, limits};

pub mod ed25519;
pub mod http_client;
pub mod tls13;

fn encode_raw(data: &[u8]) -> alloc::vec::Vec<u8> {
    base_encoding::encode_base64_std(data)
}

fn sha256(d: &[u8]) -> [u8; 32] {
    digest::Sha256::new().update(d).finalize()
}
fn sha384(d: &[u8]) -> [u8; 48] {
    digest::Sha384::new().update(d).finalize()
}
fn sha512(d: &[u8]) -> [u8; 64] {
    digest::Sha512::new().update(d).finalize()
}
