extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::Error;

pub(crate) const MAX_CODE_LEN: usize = 20;
const FAST_BITS: usize = 10;

pub(crate) struct DecodeTable {
    base: [i32; MAX_CODE_LEN + 1],
    limit: [i32; MAX_CODE_LEN + 1],
    perm: Vec<u16>,
    fast: [u16; 1 << FAST_BITS],
}

impl DecodeTable {
    pub(crate) fn from_lengths(lengths: &[u8]) -> Result<Self, Error> {
        // The alphabet adds two symbols to the number of distinct input bytes.
        if lengths.is_empty() || lengths.len() > 258 {
            return Err(Error::InvalidHuffmanTree);
        }
        let mut cursor = [0usize; MAX_CODE_LEN + 1];
        for &l in lengths {
            if l == 0 || l as usize > MAX_CODE_LEN {
                return Err(Error::InvalidHuffmanTree);
            }
            cursor[l as usize] += 1;
        }

        // Replace each count with the start of its run in canonical order.
        let mut base = [0; MAX_CODE_LEN + 1];
        let mut limit = [-1; MAX_CODE_LEN + 1];
        let (mut code, mut start) = (0, 0);
        for len in 1..=MAX_CODE_LEN {
            let count = cursor[len];
            cursor[len] = start;
            if count != 0 {
                base[len] = code as i32 - start as i32;
                code += count;
                if code > 1 << len {
                    return Err(Error::InvalidHuffmanTree);
                }
                limit[len] = code as i32 - 1;
                start += count;
            }
            code <<= 1;
        }

        let mut perm = vec![0; lengths.len()];
        let mut fast = [0; 1 << FAST_BITS];
        for (sym, &l) in lengths.iter().enumerate() {
            let len = l as usize;
            let pos = cursor[len];
            perm[pos] = sym as u16;
            cursor[len] += 1;
            if len <= FAST_BITS {
                let code = (base[len] + pos as i32) as usize;
                let span = 1 << (FAST_BITS - len);
                fast[code * span..(code + 1) * span].fill((l as u16) << 10 | sym as u16);
            }
        }
        Ok(Self {
            base,
            limit,
            perm,
            fast,
        })
    }

    #[inline(always)]
    pub(crate) fn decode_window(&self, w: u32, avail: usize) -> Result<(u16, usize), Error> {
        let e = self.fast[(w >> (32 - FAST_BITS)) as usize];
        if e == 0 {
            return self.decode_window_long(w, avail);
        }
        let len = (e >> 10) as usize;
        if len > avail {
            return Err(Error::UnexpectedEnd);
        }
        Ok((e & 0x3FF, len))
    }

    #[cold]
    fn decode_window_long(&self, w: u32, avail: usize) -> Result<(u16, usize), Error> {
        for len in FAST_BITS + 1..=MAX_CODE_LEN {
            if len > avail {
                return Err(Error::UnexpectedEnd);
            }
            let code = (w >> (32 - len)) as i32;
            if code <= self.limit[len] {
                let pos = (code - self.base[len]) as usize;
                let sym = self.perm.get(pos).ok_or(Error::InvalidHuffmanTree)?;
                return Ok((*sym, len));
            }
        }
        Err(Error::InvalidHuffmanTree)
    }
}

pub(crate) fn build_canonical_lengths(freqs: &[u32], max_len: usize) -> Vec<u8> {
    let design_max = max_len.min(17);
    hb_make_code_lengths(freqs, design_max)
}

fn hb_make_code_lengths(freqs: &[u32], max_len: usize) -> Vec<u8> {
    let alpha_size = freqs.len();
    if alpha_size == 0 {
        return Vec::new();
    }
    if alpha_size == 1 {
        return vec![1];
    }

    let cap_nodes = alpha_size * 2 + 2;
    let mut weight = vec![0i64; cap_nodes];
    let mut parent = vec![0i32; cap_nodes];
    let mut heap = vec![0i32; alpha_size + 2];

    let mut cur_freq: Vec<i64> = freqs
        .iter()
        .map(|&f| if f == 0 { 1i64 } else { f as i64 })
        .collect();

    const DEPTH_MASK: i64 = 0x0000_00ff;
    fn weight_of(w: i64) -> i64 {
        w & !DEPTH_MASK
    }
    fn depth_of(w: i64) -> i64 {
        w & DEPTH_MASK
    }
    fn add_weights(a: i64, b: i64) -> i64 {
        (weight_of(a) + weight_of(b)) | (1 + core::cmp::max(depth_of(a), depth_of(b)))
    }

    loop {
        for i in 0..alpha_size {
            weight[i + 1] = cur_freq[i] << 8;
        }

        let mut n_nodes = alpha_size as i32;
        let mut n_heap = 0i32;

        heap[0] = 0;
        weight[0] = 0;
        parent[0] = -2;

        for i in 1..=alpha_size as i32 {
            parent[i as usize] = -1;
            n_heap += 1;
            heap[n_heap as usize] = i;
            let mut zz = n_heap;
            let tmp = heap[zz as usize];
            while weight[tmp as usize] < weight[heap[(zz >> 1) as usize] as usize] {
                heap[zz as usize] = heap[(zz >> 1) as usize];
                zz >>= 1;
            }
            heap[zz as usize] = tmp;
        }

        while n_heap > 1 {
            let n1 = heap[1];
            heap[1] = heap[n_heap as usize];
            n_heap -= 1;
            downheap(&mut heap, &weight, n_heap, 1);

            let n2 = heap[1];
            heap[1] = heap[n_heap as usize];
            n_heap -= 1;
            downheap(&mut heap, &weight, n_heap, 1);

            n_nodes += 1;
            parent[n1 as usize] = n_nodes;
            parent[n2 as usize] = n_nodes;
            weight[n_nodes as usize] = add_weights(weight[n1 as usize], weight[n2 as usize]);
            parent[n_nodes as usize] = -1;
            n_heap += 1;
            heap[n_heap as usize] = n_nodes;
            let mut zz = n_heap;
            let tmp = heap[zz as usize];
            while weight[tmp as usize] < weight[heap[(zz >> 1) as usize] as usize] {
                heap[zz as usize] = heap[(zz >> 1) as usize];
                zz >>= 1;
            }
            heap[zz as usize] = tmp;
        }

        let mut lengths = vec![0u8; alpha_size];
        let mut too_long = false;
        for i in 1..=alpha_size {
            let mut j = 0i32;
            let mut k = i as i32;
            while parent[k as usize] >= 0 {
                k = parent[k as usize];
                j += 1;
            }
            lengths[i - 1] = j as u8;
            if j as usize > max_len {
                too_long = true;
            }
        }

        if !too_long {
            return lengths;
        }

        for f in cur_freq.iter_mut() {
            let j = *f;
            *f = 1 + (j / 2);
        }
    }
}

fn downheap(heap: &mut [i32], weight: &[i64], n_heap: i32, z: i32) {
    let mut zz = z;
    let tmp = heap[zz as usize];
    loop {
        let mut yy = zz << 1;
        if yy > n_heap {
            break;
        }
        if yy < n_heap
            && weight[heap[(yy + 1) as usize] as usize] < weight[heap[yy as usize] as usize]
        {
            yy += 1;
        }
        if weight[tmp as usize] < weight[heap[yy as usize] as usize] {
            break;
        }
        heap[zz as usize] = heap[yy as usize];
        zz = yy;
    }
    heap[zz as usize] = tmp;
}

pub(crate) fn build_canonical_codes(lengths: &[u8]) -> Vec<u32> {
    let mut next_code = [0u32; MAX_CODE_LEN + 1];
    for &l in lengths {
        next_code[l as usize] += 1;
    }
    let mut first = 0;
    for count in &mut next_code[1..] {
        let next = (first + *count) << 1;
        *count = first;
        first = next;
    }
    let mut codes = vec![0u32; lengths.len()];
    for (sym, &l) in lengths.iter().enumerate() {
        if l > 0 {
            codes[sym] = next_code[l as usize];
            next_code[l as usize] += 1;
        }
    }
    codes
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn round_trip_decode_table_simple() {
        // Trivial uniform code: 4 symbols at length 2 each.
        let lengths = [2u8, 2, 2, 2];
        let tbl = DecodeTable::from_lengths(&lengths).unwrap();
        let codes = build_canonical_codes(&lengths);
        // Symbol 0 → code 00, symbol 1 → 01, symbol 2 → 10, symbol 3 → 11.
        assert_eq!(codes, vec![0b00, 0b01, 0b10, 0b11]);
        assert_eq!(tbl.decode_window(u32::MAX, 2), Ok((3, 2)));
    }

    #[test]
    fn round_trip_encode_decode() {
        // Encode a symbol stream and round-trip through the bit packer.
        let lengths = [3u8, 3, 3, 3, 2, 2];
        let codes = build_canonical_codes(&lengths);

        let mut bw = super::super::bits::BitWriter::new();
        let stream = [0u16, 5, 3, 1, 4];
        for &s in &stream {
            bw.write_bits(lengths[s as usize] as u32, codes[s as usize]);
        }
        bw.align_to_byte();
        let buf = bw.into_bytes();

        let tbl = DecodeTable::from_lengths(&lengths).unwrap();
        let mut br = super::super::bits::BitReader::new(&buf);
        for &expect in &stream {
            let (w, avail) = br.peek32();
            let (got, len) = tbl.decode_window(w, avail).unwrap();
            br.skip(len);
            assert_eq!(got, expect);
        }
    }

    #[test]
    fn build_lengths_does_not_explode() {
        let freqs = [50u32, 30, 20, 10, 5, 3, 2, 1];
        let lens = build_canonical_lengths(&freqs, MAX_CODE_LEN);
        assert!(lens.iter().all(|&l| (1..=20).contains(&l)));
        assert_eq!(lens.len(), freqs.len());
    }

    #[test]
    fn build_lengths_caps_at_17_and_is_kraft_valid() {
        // The reference-faithful builder must (a) never emit a code
        // longer than 17 bits, and (b) always produce a Kraft-valid
        // canonical prefix code that `DecodeTable::from_lengths`
        // accepts — even for skewed and degenerate distributions.
        let cases: alloc::vec::Vec<alloc::vec::Vec<u32>> = alloc::vec![
            alloc::vec![1, 1],
            alloc::vec![0, 0, 0, 5],
            alloc::vec![1000000, 1, 1, 1, 1, 1, 1, 1],
            (0..50u32).map(|i| 1 << (i % 24)).collect(),
            alloc::vec![1u32; 258],
        ];
        for freqs in &cases {
            let lens = build_canonical_lengths(freqs, MAX_CODE_LEN);
            assert_eq!(lens.len(), freqs.len());
            assert!(
                lens.iter().all(|&l| (1..=17).contains(&l)),
                "length out of 1..=17: {lens:?}"
            );
            // Must be a complete prefix code (Kraft sum exactly 1).
            let kraft: u64 = lens.iter().map(|&l| 1u64 << (17 - l)).sum();
            assert_eq!(kraft, 1 << 17, "not a complete prefix code: {lens:?}");
        }
    }
}
