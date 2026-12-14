//! Canonical Huffman tables.
//!
//! - [`CanonicalDecoder`] decodes one symbol per call by walking codes from
//!   length 1 upward against the bit reader. Slow per-symbol (~3× a lookup
//!   table) but small, allocation-free, easy to verify, and streaming-safe:
//!   if the reader runs out of bits mid-symbol the call returns
//!   `Ok(None)` and the reader is left unchanged.
//!
//! - [`length_limited_huffman`] computes optimal code lengths bounded by a
//!   maximum length, using the Larmore–Hirschberg package-merge algorithm.
//!   Required by the deflate encoder because RFC 1951 caps code lengths at
//!   15 (and the code-lengths-code at 7).
//!
//! - [`canonical_codes_from_lengths`] turns a code-length array into the
//!   actual MSB-first canonical code values per RFC 1951 §3.2.2. The deflate
//!   encoder bit-reverses each code before writing because the bit stream
//!   is LSB-first.

use crate::bits::BitReader;
use crate::error::Error;

/// Primary-LUT width for the fast-path symbol lookup. Codes of length
/// ≤ `PRIMARY_BITS` resolve in O(1); longer codes fall back to the
/// per-bit walk. 9 matches zlib's `inflate_fast` and covers the vast
/// majority of literals in practice.
const PRIMARY_BITS: u32 = 9;
const PRIMARY_SIZE: usize = 1 << PRIMARY_BITS;

/// Packed (symbol, length) entry in the primary LUT. The low 12 bits hold
/// the symbol (deflate symbols fit in 9 bits, so 12 is plenty) and the
/// top 4 bits hold the code length. A length of 0 marks "long code —
/// take the slow path".
const LUT_LEN_SHIFT: u32 = 12;
const LUT_SYM_MASK: u16 = (1 << LUT_LEN_SHIFT) - 1;

/// Try to decode one symbol from `reader`.
///
/// Returns `Ok(Some(symbol))` on success, `Ok(None)` if the reader doesn't
/// have enough bits yet (in which case it is left unchanged), or an error
/// if the bits don't match any valid code in this table.
#[derive(Debug, Clone)]
pub struct CanonicalDecoder<const N: usize> {
    /// `counts[l]` = number of symbols whose code is exactly `l` bits.
    counts: [u16; 16],
    /// Symbols in canonical order: all length-1 symbols (ascending), then
    /// length-2, etc.
    symbols: [u16; N],
    /// First numeric code value used at each length.
    first_code: [u32; 16],
    /// Index into [`Self::symbols`] where length-`l` codes start.
    first_idx: [u16; 16],
    /// Longest code length actually present; 0 if no symbols.
    max_length: u8,
    /// Primary lookup table: indexed by the next `PRIMARY_BITS` LSB-first
    /// stream bits. Each slot holds a packed `(symbol, length)` for codes
    /// of length ≤ `PRIMARY_BITS`, or `0` to signal the slow path.
    lut: [u16; PRIMARY_SIZE],
}

impl<const N: usize> CanonicalDecoder<N> {
    /// Build a decoder from `code_lengths` per RFC 1951 §3.2.2.
    ///
    /// Rejects code lengths > 15 (deflate cap) and tables that violate
    /// the Kraft inequality.
    pub fn from_lengths(code_lengths: &[u8]) -> Result<Self, Error> {
        assert!(code_lengths.len() <= N);

        let mut counts = [0u16; 16];
        let mut max_length: u8 = 0;
        for &len in code_lengths {
            if len > 15 {
                return Err(Error::InvalidHuffmanTree);
            }
            if len > 0 {
                counts[len as usize] += 1;
                if len > max_length {
                    max_length = len;
                }
            }
        }

        // Kraft inequality: Σ counts[l] / 2^l ≤ 1.
        // Equivalent integer test: Σ counts[l] · 2^(15-l) ≤ 2^15.
        let mut kraft: u32 = 0;
        for l in 1..=15u32 {
            kraft += (counts[l as usize] as u32) << (15 - l);
        }
        if kraft > (1 << 15) {
            return Err(Error::InvalidHuffmanTree);
        }

        let mut first_code = [0u32; 16];
        let mut first_idx = [0u16; 16];
        let mut code: u32 = 0;
        let mut idx: u16 = 0;
        for l in 1..=15 {
            code <<= 1;
            first_code[l] = code;
            first_idx[l] = idx;
            code += counts[l] as u32;
            idx += counts[l];
        }

        // Place each symbol at its canonical slot.
        let mut symbols = [0u16; N];
        let mut next = first_idx;
        for (sym, &len) in code_lengths.iter().enumerate() {
            if len > 0 {
                symbols[next[len as usize] as usize] = sym as u16;
                next[len as usize] += 1;
            }
        }

        // Build the primary LUT. For each symbol whose code length is
        // ≤ PRIMARY_BITS, compute its LSB-first stream representation
        // (= bit-reverse of the canonical MSB-first code value) and
        // populate every entry whose low `len` bits match.
        let mut lut = [0u16; PRIMARY_SIZE];
        if max_length > 0 {
            // Same recurrence as `canonical_codes_from_lengths`: the
            // first code at length `l` is `(first_at_l-1 + count[l-1]) << 1`.
            let mut next_code = [0u32; 16];
            let mut acc: u32 = 0;
            for l in 1..=15usize {
                acc = (acc + counts[l - 1] as u32) << 1;
                next_code[l] = acc;
            }
            for (sym, &len) in code_lengths.iter().enumerate() {
                if len == 0 {
                    continue;
                }
                let code = next_code[len as usize];
                next_code[len as usize] += 1;
                if (len as u32) > PRIMARY_BITS {
                    continue;
                }
                let reversed = reverse_bits_lo(code, len as u32);
                let entry = (sym as u16) | ((len as u16) << LUT_LEN_SHIFT);
                let stride = 1usize << len;
                let mut slot = reversed as usize;
                while slot < PRIMARY_SIZE {
                    lut[slot] = entry;
                    slot += stride;
                }
            }
        }

        Ok(Self {
            counts,
            symbols,
            first_code,
            first_idx,
            max_length,
            lut,
        })
    }

    /// Try to decode the next symbol. See struct docs for streaming semantics.
    pub fn decode(&self, reader: &mut BitReader) -> Result<Option<u16>, Error> {
        if self.max_length == 0 {
            // No symbols defined; any input is invalid.
            return Err(Error::InvalidHuffmanTree);
        }

        let available = reader.bits_available();
        let max = self.max_length as u32;

        // Fast path: if we have ≥ PRIMARY_BITS bits buffered, one peek +
        // one table lookup resolves any code of length ≤ PRIMARY_BITS.
        if available >= PRIMARY_BITS {
            let idx = reader.peek(PRIMARY_BITS) as usize;
            let entry = self.lut[idx];
            let len = (entry >> LUT_LEN_SHIFT) as u32;
            if len > 0 {
                reader.drop_bits(len);
                return Ok(Some(entry & LUT_SYM_MASK));
            }
            // Long code (>PRIMARY_BITS) — fall through to the slow path.
        }

        // Slow path: walk lengths one bit at a time. Used for codes
        // longer than PRIMARY_BITS and during the tail of a stream where
        // fewer than PRIMARY_BITS bits are buffered.
        let mut code: u32 = 0;
        for length in 1..=max {
            if length > available {
                // Not enough bits in the accumulator yet. Reader untouched.
                return Ok(None);
            }
            // The bit at position (length-1) in the LSB-first accumulator is
            // the most-recently-fed bit. Because Huffman codes are written
            // MSB-first into the LSB-first stream, that bit is the next code
            // bit in MSB order — append it as the new LSB of `code`.
            let bit = ((reader.peek(length) >> (length - 1)) & 1) as u32;
            code = (code << 1) | bit;

            let count = self.counts[length as usize] as u32;
            if count > 0 {
                let first = self.first_code[length as usize];
                if code >= first && code < first + count {
                    let sym_idx = self.first_idx[length as usize] as u32 + (code - first);
                    reader.drop_bits(length);
                    return Ok(Some(self.symbols[sym_idx as usize]));
                }
            }
        }
        Err(Error::InvalidHuffmanTree)
    }
}

/// Reverse the lowest `n` bits of `v`. Used at table-build time so the
/// LUT can be indexed directly by the next `n` LSB-first stream bits.
const fn reverse_bits_lo(mut v: u32, n: u32) -> u32 {
    let mut out = 0u32;
    let mut i = 0;
    while i < n {
        out = (out << 1) | (v & 1);
        v >>= 1;
        i += 1;
    }
    out
}

// ─── encoder side: length-limited Huffman + canonical code generation ───
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Compute optimal code lengths bounded by `max_length` for `freqs` via
/// zero-scratch bitmask + prefix-sum package-merge (Larmore–Hirschberg / Katajainen).
#[cfg(feature = "alloc")]
pub fn length_limited_huffman(freqs: &[u32], max_length: u8) -> Vec<u8> {
    assert!(
        max_length > 0 && max_length <= 15,
        "max_length must be 1..=15"
    );

    let mut out = vec![0u8; freqs.len()];
    let mut coins_stack = [(0u32, 0u16); 320];
    let mut coins_heap = Vec::new();
    let coins: &mut [(u32, u16)] = if freqs.len() <= 320 {
        let mut n = 0usize;
        for (i, &f) in freqs.iter().enumerate() {
            if f > 0 {
                coins_stack[n] = (f, i as u16);
                n += 1;
            }
        }
        &mut coins_stack[..n]
    } else {
        for (i, &f) in freqs.iter().enumerate() {
            if f > 0 {
                coins_heap.push((f, i as u16));
            }
        }
        coins_heap.as_mut_slice()
    };

    let n = coins.len();
    if n == 0 {
        return out;
    }
    if n == 1 {
        out[coins[0].1 as usize] = 1;
        return out;
    }
    assert!(n <= 1usize << max_length, "alphabet too big for max_length");
    coins.sort_unstable_by_key(|&(f, s)| (f, s));

    // Fast zero-alloc stack path for all DEFLATE alphabets (n <= 320, 2*n <= 640).
    if n <= 320 {
        let mut curr_w = [0u64; 640];
        let mut next_w = [0u64; 640];
        let mut is_pkg = [[0u64; 10]; 15];
        for (i, &(f, _)) in coins.iter().enumerate() {
            curr_w[i] = f as u64;
        }
        let mut curr_len = n;
        let levels = max_length as usize;
        for row in is_pkg.iter_mut().take(levels).skip(1) {
            let num_pkg = curr_len / 2;
            let (mut ci, mut pi, mut mi) = (0usize, 0usize, 0usize);
            while ci < n && pi < num_pkg {
                let cw = coins[ci].0 as u64;
                let pw = curr_w[2 * pi] + curr_w[2 * pi + 1];
                if cw <= pw {
                    next_w[mi] = cw;
                    ci += 1;
                } else {
                    next_w[mi] = pw;
                    row[mi >> 6] |= 1u64 << (mi & 63);
                    pi += 1;
                }
                mi += 1;
            }
            while ci < n {
                next_w[mi] = coins[ci].0 as u64;
                ci += 1;
                mi += 1;
            }
            while pi < num_pkg {
                next_w[mi] = curr_w[2 * pi] + curr_w[2 * pi + 1];
                row[mi >> 6] |= 1u64 << (mi & 63);
                pi += 1;
                mi += 1;
            }
            curr_w[..mi].copy_from_slice(&next_w[..mi]);
            curr_len = mi;
        }

        let mut prefix_add = [0u8; 321];
        let mut take = 2 * n - 2;
        for row in is_pkg[1..levels].iter().rev() {
            let full = take >> 6;
            let rem = take & 63;
            let mut pkgs = 0usize;
            for &w in &row[..full] {
                pkgs += w.count_ones() as usize;
            }
            if rem > 0 {
                pkgs += (row[full] & ((1u64 << rem) - 1)).count_ones() as usize;
            }
            prefix_add[take - pkgs] += 1;
            take = 2 * pkgs;
        }
        prefix_add[take] += 1;

        let mut acc = 0u8;
        for i in (0..n).rev() {
            acc += prefix_add[i + 1];
            out[coins[i].1 as usize] = acc;
        }
        return out;
    }

    // Fallback for oversized synthetic test alphabets (> 320 symbols).
    let words = (2 * n).div_ceil(64);
    let levels = max_length as usize;
    let mut curr_w: Vec<u64> = coins.iter().map(|&(f, _)| f as u64).collect();
    let mut next_w = Vec::with_capacity(2 * n);
    let mut is_pkg = vec![0u64; levels * words];
    for lvl in 1..levels {
        next_w.clear();
        let row = &mut is_pkg[lvl * words..(lvl + 1) * words];
        let num_pkg = curr_w.len() / 2;
        let (mut ci, mut pi) = (0usize, 0usize);
        while ci < n && pi < num_pkg {
            let cw = coins[ci].0 as u64;
            let pw = curr_w[2 * pi] + curr_w[2 * pi + 1];
            let mi = next_w.len();
            if cw <= pw {
                next_w.push(cw);
                ci += 1;
            } else {
                next_w.push(pw);
                row[mi >> 6] |= 1u64 << (mi & 63);
                pi += 1;
            }
        }
        while ci < n {
            next_w.push(coins[ci].0 as u64);
            ci += 1;
        }
        while pi < num_pkg {
            let mi = next_w.len();
            next_w.push(curr_w[2 * pi] + curr_w[2 * pi + 1]);
            row[mi >> 6] |= 1u64 << (mi & 63);
            pi += 1;
        }
        core::mem::swap(&mut curr_w, &mut next_w);
    }
    let mut prefix_add = vec![0u8; n + 1];
    let mut take = 2 * n - 2;
    for lvl in (1..levels).rev() {
        let row = &is_pkg[lvl * words..(lvl + 1) * words];
        let full = take >> 6;
        let rem = take & 63;
        let mut pkgs = 0usize;
        for &w in &row[..full] {
            pkgs += w.count_ones() as usize;
        }
        if rem > 0 {
            pkgs += (row[full] & ((1u64 << rem) - 1)).count_ones() as usize;
        }
        prefix_add[take - pkgs] += 1;
        take = 2 * pkgs;
    }
    prefix_add[take] += 1;
    let mut acc = 0u8;
    for i in (0..n).rev() {
        acc += prefix_add[i + 1];
        out[coins[i].1 as usize] = acc;
    }
    out
}

/// Compute the canonical (MSB-first) Huffman codes for an array of code
/// lengths per RFC 1951 §3.2.2. Slot `i` holds the code for symbol `i`;
/// the value is meaningless when `lengths[i] == 0`.
#[cfg(feature = "alloc")]
pub fn canonical_codes_from_lengths(lengths: &[u8]) -> Vec<u16> {
    let mut count = [0u32; 16];
    for &len in lengths {
        debug_assert!(len <= 15);
        if len > 0 {
            count[len as usize] += 1;
        }
    }

    let mut next_code = [0u32; 16];
    let mut code: u32 = 0;
    for bits in 1..=15 {
        code = (code + count[bits - 1]) << 1;
        next_code[bits] = code;
    }

    let mut out = vec![0u16; lengths.len()];
    for (i, &len) in lengths.iter().enumerate() {
        if len > 0 {
            out[i] = next_code[len as usize] as u16;
            next_code[len as usize] += 1;
        }
    }
    out
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn canonical_decoder_rfc1951_example() {
        // RFC 1951 §3.2.2 example: code lengths [3, 3, 3, 3, 3, 2, 4, 4].
        // Resulting canonical codes:
        //   A=010, B=011, C=100, D=101, E=110, F=00, G=1110, H=1111
        let lens = [3u8, 3, 3, 3, 3, 2, 4, 4];
        let dec = CanonicalDecoder::<8>::from_lengths(&lens).unwrap();

        // Try decoding "00" → F.
        let mut r = BitReader::new();
        // "F" code MSB-first = "00" → in LSB-first stream that's 0b00 (two zero bits).
        r.feed(0b0000_0000);
        let sym = dec.decode(&mut r).unwrap().unwrap();
        assert_eq!(sym, 5); // F = symbol 5

        // Decoding "010" → A. MSB-first "010" → bits in order 0,1,0 → LSB-first acc = 0b010
        let mut r = BitReader::new();
        r.feed(0b0000_0010); // bits 0,1,0 followed by zeros
        let sym = dec.decode(&mut r).unwrap().unwrap();
        assert_eq!(sym, 0); // A = symbol 0
    }

    #[test]
    fn canonical_codes_roundtrip() {
        let lens = [3u8, 3, 3, 3, 3, 2, 4, 4];
        let codes = canonical_codes_from_lengths(&lens);
        // Spec values:
        assert_eq!(codes[5], 0b00); // F
        assert_eq!(codes[0], 0b010); // A
        assert_eq!(codes[1], 0b011); // B
        assert_eq!(codes[6], 0b1110); // G
        assert_eq!(codes[7], 0b1111); // H
    }

    #[test]
    fn length_limited_basic() {
        // Frequencies [1, 1, 1, 1]: all equal -> all codes get length 2 with no limit.
        let lens = length_limited_huffman(&[1, 1, 1, 1], 15);
        assert_eq!(lens, vec![2, 2, 2, 2]);
    }

    #[test]
    fn length_limited_enforces_cap() {
        // Highly skewed frequencies that would naturally produce a very deep
        // tree but must be clamped to max_length = 3.
        // 8 symbols force codes of at least 3 bits with max_length=3.
        let freqs = [1u32, 1, 1, 1, 1, 1, 1, 100];
        let lens = length_limited_huffman(&freqs, 3);
        // Every symbol gets at most 3 bits.
        assert!(lens.iter().all(|&l| l <= 3));
        // The most frequent symbol gets the shortest code.
        let min_len = *lens.iter().filter(|&&l| l > 0).min().unwrap();
        assert!(lens[7] <= min_len); // 7 (freq 100) is among shortest
    }

    #[test]
    fn single_symbol_gets_length_one() {
        let lens = length_limited_huffman(&[0, 0, 5, 0], 15);
        assert_eq!(lens[2], 1);
        assert!(lens.iter().enumerate().all(|(i, &l)| (i == 2) == (l > 0)));
    }
}
