// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use rustbox_primitive_core::{dns, limits};

pub mod http_client;
pub mod tls13;

fn encode_raw(data: &[u8]) -> alloc::vec::Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data).into_bytes()
}

fn sha256(d: &[u8]) -> [u8;32] { sha2_const::Sha256::new().update(d).finalize() }
fn sha384(d: &[u8]) -> [u8;48] { sha2_const::Sha384::new().update(d).finalize() }
fn sha512(d: &[u8]) -> [u8;64] { sha2_const::Sha512::new().update(d).finalize() }
