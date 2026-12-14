extern crate alloc;
use alloc::vec::Vec;

use super::mtf_ops::Encoder;

pub(crate) fn mtf_forward_into(input: &[u8], alphabet: &[u8], out: &mut Vec<u8>) {
    debug_assert!(alphabet.len() <= 256);
    let mut list = Encoder::IDENTITY;
    let mut scratch = [0u8; 256];
    let mut rev = [0u8; 256];
    let alen = alphabet.len();
    for (i, &b) in alphabet.iter().rev().enumerate() {
        rev[i] = b;
    }
    list.encode(&rev[..alen], &mut scratch[..alen]);
    out.resize(input.len(), 0);
    list.encode(input, out);
}
