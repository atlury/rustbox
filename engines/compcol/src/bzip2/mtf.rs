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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn forward_then_inverse_roundtrip() {
        let input = b"banana banana banana";
        // Reduced alphabet = sorted distinct bytes.
        let mut alpha: Vec<u8> = input.to_vec();
        alpha.sort_unstable();
        alpha.dedup();
        let f = mtf_forward_reduced(input, &alpha);
        let inv = mtf_inverse_reduced(&f, &alpha);
        assert_eq!(inv, input);
    }

    #[test]
    fn long_run_becomes_zeros() {
        let input = vec![b'a'; 100];
        let alpha = vec![b'a'];
        let f = mtf_forward_reduced(&input, &alpha);
        // First emit is the position of 'a' in [a] = 0; after that the
        // MTF list is still [a], so every position is 0.
        assert!(f.iter().all(|&x| x == 0));
    }
}

#[cfg(test)]
pub(crate) fn mtf_forward_reduced(input: &[u8], alphabet: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    mtf_forward_into(input, alphabet, &mut out);
    out
}

#[cfg(test)]
pub(crate) fn mtf_inverse_reduced(indices: &[u8], alphabet: &[u8]) -> Vec<u8> {
    debug_assert!(alphabet.len() <= 256);
    let mut list: [u8; 256] = [0u8; 256];
    let n = alphabet.len();
    list[..n].copy_from_slice(alphabet);

    let mut out = Vec::with_capacity(indices.len());
    for &idx in indices {
        let pos = idx as usize;
        debug_assert!(pos < n);
        let b = list[pos];
        out.push(b);
        if pos > 0 {
            list.copy_within(0..pos, 1);
            list[0] = b;
        }
    }
    out
}
