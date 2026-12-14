use crate::bits::BitReader;
use crate::error::Error;

const PRIMARY_BITS: u32 = 9;
const PRIMARY_SIZE: usize = 1 << PRIMARY_BITS;

const LUT_LEN_SHIFT: u32 = 12;
const LUT_SYM_MASK: u16 = (1 << LUT_LEN_SHIFT) - 1;

#[derive(Debug, Clone)]
pub struct CanonicalDecoder<const N: usize> {
    counts: [u16; 16],
    symbols: [u16; N],
    first_code: [u32; 16],
    first_idx: [u16; 16],
    max_length: u8,
    lut: [u16; PRIMARY_SIZE],
}

impl<const N: usize> CanonicalDecoder<N> {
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

        let mut symbols = [0u16; N];
        let mut next = first_idx;
        for (sym, &len) in code_lengths.iter().enumerate() {
            if len > 0 {
                symbols[next[len as usize] as usize] = sym as u16;
                next[len as usize] += 1;
            }
        }

        let mut lut = [0u16; PRIMARY_SIZE];
        if max_length > 0 {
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

    pub fn decode(&self, reader: &mut BitReader) -> Result<Option<u16>, Error> {
        if self.max_length == 0 {
            return Err(Error::InvalidHuffmanTree);
        }

        let available = reader.bits_available();
        let max = self.max_length as u32;

        if available >= PRIMARY_BITS {
            let idx = reader.peek(PRIMARY_BITS) as usize;
            let entry = self.lut[idx];
            let len = (entry >> LUT_LEN_SHIFT) as u32;
            if len > 0 {
                reader.drop_bits(len);
                return Ok(Some(entry & LUT_SYM_MASK));
            }
        }

        let mut code: u32 = 0;
        for length in 1..=max {
            if length > available {
                return Ok(None);
            }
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

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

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
