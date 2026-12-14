#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::bitstream::reader::BitReader;
use crate::bitstream::reader_reverse::ReverseBitReader;
use crate::error::DecompressError;
use crate::fse::decode::FseState;
use crate::fse::table_builder::build_decode_table;

pub fn parse_huffman_weights(data: &[u8]) -> Result<(Vec<u8>, usize), DecompressError> {
    if data.is_empty() {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let header_byte = data[0];

    if header_byte >= 128 {
        parse_direct_weights(data)
    } else {
        parse_fse_compressed_weights(data)
    }
}

#[cfg(feature = "alloc")]
#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
pub fn parse_huffman_weights_into(
    data: &[u8],
    weights: &mut Vec<u8>,
    fse_table: &mut Vec<crate::fse::FseDecodeEntry>,
    fse_dist: &mut Vec<i16>,
) -> Result<usize, DecompressError> {
    if data.is_empty() {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let header_byte = data[0];

    if header_byte >= 128 {
        parse_direct_weights_into(data, weights)
    } else {
        parse_fse_compressed_weights_into(data, weights, fse_table, fse_dist)
    }
}

fn parse_direct_weights(data: &[u8]) -> Result<(Vec<u8>, usize), DecompressError> {
    let num_symbols = (data[0] as usize) - 127;
    let num_bytes = num_symbols.div_ceil(2);

    if data.len() < 1 + num_bytes {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let mut weights = Vec::with_capacity(num_symbols);
    for i in 0..num_symbols {
        let byte_idx = 1 + i / 2;
        let weight = if i % 2 == 0 {
            data[byte_idx] >> 4
        } else {
            data[byte_idx] & 0x0F
        };
        weights.push(weight);
    }

    Ok((weights, 1 + num_bytes))
}

#[cfg(feature = "alloc")]
#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
fn parse_direct_weights_into(data: &[u8], weights: &mut Vec<u8>) -> Result<usize, DecompressError> {
    let num_symbols = (data[0] as usize) - 127;
    let num_bytes = num_symbols.div_ceil(2);

    if data.len() < 1 + num_bytes {
        return Err(DecompressError::BadHuffmanWeights);
    }

    weights.clear();
    for i in 0..num_symbols {
        let byte_idx = 1 + i / 2;
        let weight = if i % 2 == 0 {
            data[byte_idx] >> 4
        } else {
            data[byte_idx] & 0x0F
        };
        weights.push(weight);
    }

    Ok(1 + num_bytes)
}

#[inline(always)]
const fn c_takes_weight_table(accuracy_log: u8, symbols: usize) -> bool {
    const fn words(table_log: u8, symbols: usize) -> usize {
        let cells = 1usize << table_log;
        (1 + cells) + 1 + (2 * symbols + cells + 8).div_ceil(4) + 256 / 2 + 1
    }
    accuracy_log <= 6 && words(accuracy_log, symbols) <= words(6, 12)
}

#[inline(always)]
fn above_12(symbols: usize, weights: &[u8]) -> bool {
    symbols > 13 && weights.iter().any(|&w| w > 12)
}

fn parse_fse_compressed_weights(data: &[u8]) -> Result<(Vec<u8>, usize), DecompressError> {
    let compressed_size = data[0] as usize;
    if compressed_size == 0 || data.len() < 1 + compressed_size {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let compressed = &data[1..=compressed_size];

    let mut bit_reader = BitReader::new(compressed);
    let (distribution, accuracy_log) =
        crate::fse::table_builder::parse_fse_table_description(&mut bit_reader, 255)?;
    if !c_takes_weight_table(accuracy_log, distribution.len()) {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let table = build_decode_table(&distribution, accuracy_log)
        .map_err(|_| DecompressError::BadHuffmanWeights)?;

    let table_desc_bytes = bit_reader.bytes_consumed();
    let fse_stream = &compressed[table_desc_bytes..];

    if fse_stream.is_empty() {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let mut rev_reader =
        ReverseBitReader::new(fse_stream).map_err(|_| DecompressError::BadHuffmanWeights)?;

    let mut state1 = FseState::new(&table, accuracy_log, &mut rev_reader)
        .map_err(|_| DecompressError::BadHuffmanWeights)?;
    let mut state2 = FseState::new(&table, accuracy_log, &mut rev_reader)
        .map_err(|_| DecompressError::BadHuffmanWeights)?;

    let mut weights = Vec::new();

    loop {
        weights.push(state1.symbol());
        let nb1 = state1.num_bits();
        if nb1 > 0 && rev_reader.bits_remaining() < nb1 as usize {
            weights.push(state2.symbol());
            break;
        }
        state1
            .update_state(&mut rev_reader)
            .map_err(|_| DecompressError::BadHuffmanWeights)?;

        weights.push(state2.symbol());
        let nb2 = state2.num_bits();
        if nb2 > 0 && rev_reader.bits_remaining() < nb2 as usize {
            weights.push(state1.symbol());
            break;
        }
        state2
            .update_state(&mut rev_reader)
            .map_err(|_| DecompressError::BadHuffmanWeights)?;

        if weights.len() > 255 {
            return Err(DecompressError::BadHuffmanWeights);
        }
    }

    if weights.len() > 255 || above_12(distribution.len(), &weights) {
        return Err(DecompressError::BadHuffmanWeights);
    }

    Ok((weights, 1 + compressed_size))
}

#[cfg(feature = "alloc")]
#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
fn parse_fse_compressed_weights_into(
    data: &[u8],
    weights: &mut Vec<u8>,
    fse_table: &mut Vec<crate::fse::FseDecodeEntry>,
    fse_dist: &mut Vec<i16>,
) -> Result<usize, DecompressError> {
    use crate::fse::table_builder::{build_decode_table_into, parse_fse_table_description_into};

    let compressed_size = data[0] as usize;
    if compressed_size == 0 || data.len() < 1 + compressed_size {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let compressed = &data[1..=compressed_size];

    let mut bit_reader = BitReader::new(compressed);
    let accuracy_log = parse_fse_table_description_into(&mut bit_reader, 255, fse_dist)?;
    if !c_takes_weight_table(accuracy_log, fse_dist.len()) {
        return Err(DecompressError::BadHuffmanWeights);
    }

    build_decode_table_into(fse_dist, accuracy_log, fse_table)
        .map_err(|_| DecompressError::BadHuffmanWeights)?;

    let table_desc_bytes = bit_reader.bytes_consumed();
    let fse_stream = &compressed[table_desc_bytes..];

    if fse_stream.is_empty() {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let mut rev_reader =
        ReverseBitReader::new(fse_stream).map_err(|_| DecompressError::BadHuffmanWeights)?;

    fse_table.resize(
        64,
        crate::fse::FseDecodeEntry {
            base_line: 0,
            num_bits: 0,
            symbol: 0,
        },
    );
    let table: &[crate::fse::FseDecodeEntry; 64] = fse_table[..64].try_into().unwrap();
    let mut state1 = FseState::new(fse_table, accuracy_log, &mut rev_reader)
        .map_err(|_| DecompressError::BadHuffmanWeights)?
        .state() as usize;
    let mut state2 = FseState::new(fse_table, accuracy_log, &mut rev_reader)
        .map_err(|_| DecompressError::BadHuffmanWeights)?
        .state() as usize;

    let mut out = [0u8; 260];
    let mut n = 0usize;

    while n <= 251 {
        rev_reader.refill_fast_or_regular();
        if rev_reader.bits_remaining() < 24 {
            break;
        }
        let e1 = table[state1 & 63];
        state1 = e1.base_line as usize + rev_reader.read_bits_branchless(e1.num_bits) as usize;
        let e2 = table[state2 & 63];
        state2 = e2.base_line as usize + rev_reader.read_bits_branchless(e2.num_bits) as usize;
        let e3 = table[state1 & 63];
        state1 = e3.base_line as usize + rev_reader.read_bits_branchless(e3.num_bits) as usize;
        let e4 = table[state2 & 63];
        state2 = e4.base_line as usize + rev_reader.read_bits_branchless(e4.num_bits) as usize;
        out[n..n + 4].copy_from_slice(&[e1.symbol, e2.symbol, e3.symbol, e4.symbol]);
        n += 4;
    }

    loop {
        let e1 = table[state1 & 63];
        out[n] = e1.symbol;
        n += 1;
        if e1.num_bits > 0 && rev_reader.bits_remaining() < e1.num_bits as usize {
            out[n] = table[state2 & 63].symbol;
            n += 1;
            break;
        }
        rev_reader.refill();
        state1 = e1.base_line as usize + rev_reader.read_bits_branchless(e1.num_bits) as usize;

        let e2 = table[state2 & 63];
        out[n] = e2.symbol;
        n += 1;
        if e2.num_bits > 0 && rev_reader.bits_remaining() < e2.num_bits as usize {
            out[n] = table[state1 & 63].symbol;
            n += 1;
            break;
        }
        rev_reader.refill();
        state2 = e2.base_line as usize + rev_reader.read_bits_branchless(e2.num_bits) as usize;

        if n > 255 {
            return Err(DecompressError::BadHuffmanWeights);
        }
    }

    if n > 255 || above_12(fse_dist.len(), &out[..n]) {
        return Err(DecompressError::BadHuffmanWeights);
    }

    weights.clear();
    weights.extend_from_slice(&out[..n]);
    Ok(1 + compressed_size)
}

#[cfg(feature = "alloc")]
pub fn build_huffman_decode_table(
    weights: &[u8],
) -> Result<(Vec<crate::huffman::HuffmanDecodeEntry>, u8), DecompressError> {
    use crate::huffman::{HuffmanDecodeEntry, MAX_TABLE_LOG};

    if weights.is_empty() || weights.len() > 255 {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let mut weight_sum: u32 = 0;
    let mut max_weight = 0u8;
    for &w in weights.iter() {
        max_weight = max_weight.max(w);
        if w > 0 {
            weight_sum += 1u32 << (w - 1);
        }
    }

    if max_weight > MAX_TABLE_LOG {
        return Err(DecompressError::BadHuffmanWeights);
    }

    if weight_sum == 0 {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let table_log = high_bit(weight_sum) + 1;
    if table_log > MAX_TABLE_LOG as u32 {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let total_capacity = 1u32 << table_log;
    let last_weight_value = total_capacity - weight_sum;
    if last_weight_value == 0 || !last_weight_value.is_power_of_two() {
        return Err(DecompressError::BadHuffmanWeights);
    }
    let last_weight = high_bit(last_weight_value) as u8 + 1;
    let longest =
        weights.iter().map(|&w| usize::from(w == 1)).sum::<usize>() + usize::from(last_weight == 1);
    if longest < 2 || longest % 2 == 1 {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let mut all_weights: Vec<u8> = weights.to_vec();
    all_weights.push(last_weight);

    let size = super::DECODE_TABLE_SIZE.max(1 << table_log);
    let mut table = vec![HuffmanDecodeEntry::default(); size];

    let max_w = table_log as u8 + 1;

    let mut rank_count = vec![0u32; max_w as usize + 1];
    for &w in all_weights.iter() {
        if w > 0 && w <= max_w {
            rank_count[w as usize] += 1;
        }
    }

    let mut rank_start = vec![0u32; max_w as usize + 1];
    {
        let mut cumul = 0u32;
        for w in 1..=max_w {
            rank_start[w as usize] = cumul;
            cumul += rank_count[w as usize] * (1u32 << (w - 1));
        }
    }

    for (symbol, &w) in all_weights.iter().enumerate() {
        if w == 0 {
            continue;
        }
        let num_bits = (table_log as u8 + 1) - w;
        let entries = 1usize << (w - 1);
        let start = rank_start[w as usize] as usize;
        rank_start[w as usize] += entries as u32;
        let entry = HuffmanDecodeEntry {
            symbol: symbol as u8,
            num_bits,
        };
        table[start..start + entries].fill(entry);
    }

    Ok((table, table_log as u8))
}

#[cfg(feature = "alloc")]
#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
pub fn build_huffman_decode_table_into(
    weights: &[u8],
    table: &mut Vec<crate::huffman::HuffmanDecodeEntry>,
    all_weights: &mut Vec<u8>,
) -> Result<u8, DecompressError> {
    build_huffman_decode_tables_into(weights, table, None, all_weights)
}

#[cfg(feature = "alloc")]
#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
pub fn build_huffman_decode_tables_into(
    weights: &[u8],
    table: &mut Vec<crate::huffman::HuffmanDecodeEntry>,
    rows: Option<&mut Vec<u16>>,
    all_weights: &mut Vec<u8>,
) -> Result<u8, DecompressError> {
    use crate::huffman::{HuffmanDecodeEntry, MAX_TABLE_LOG};

    if weights.is_empty() || weights.len() > 255 {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let mut weight_sum: u32 = 0;
    let mut max_weight = 0u8;
    for &w in weights.iter() {
        max_weight = max_weight.max(w);
        if w > 0 {
            weight_sum += 1u32 << (w - 1);
        }
    }

    if max_weight > MAX_TABLE_LOG {
        return Err(DecompressError::BadHuffmanWeights);
    }

    if weight_sum == 0 {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let table_log = high_bit(weight_sum) + 1;
    if table_log > MAX_TABLE_LOG as u32 {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let total_capacity = 1u32 << table_log;
    let last_weight_value = total_capacity - weight_sum;
    if last_weight_value == 0 || !last_weight_value.is_power_of_two() {
        return Err(DecompressError::BadHuffmanWeights);
    }
    let last_weight = high_bit(last_weight_value) as u8 + 1;

    all_weights.clear();
    all_weights.extend_from_slice(weights);
    all_weights.push(last_weight);

    let max_w = table_log as usize + 1;

    let q = all_weights.len().div_ceil(4);
    all_weights.resize(4 * q, 0);
    let aw = &all_weights[..];
    let mut hist = [[0u32; 16]; 4];
    for i in 0..q {
        for (k, h) in hist.iter_mut().enumerate() {
            h[(aw[k * q + i] & 15) as usize] += 1;
        }
    }
    let mut rank_count = [0u32; 16];
    for (w, count) in rank_count.iter_mut().enumerate() {
        *count = hist[0][w] + hist[1][w] + hist[2][w] + hist[3][w];
    }
    if rank_count[1] < 2 || rank_count[1] % 2 == 1 {
        return Err(DecompressError::BadHuffmanWeights);
    }

    let size = super::DECODE_TABLE_SIZE.max(1 << table_log);
    if table.len() != size {
        table.clear();
        table.resize(size, HuffmanDecodeEntry::default());
    }

    let mut next = [[0u32; 16]; 4];
    let mut acc = 0u32;
    for w in 0..16 {
        for k in 0..4 {
            next[k][w] = acc;
            acc += hist[k][w];
        }
    }
    let mut sorted = [0u8; 256];
    for i in 0..q {
        for (k, slots) in next.iter_mut().enumerate() {
            let symbol = k * q + i;
            let slot = &mut slots[(aw[symbol] & 15) as usize];
            sorted[*slot as usize & 255] = symbol as u8;
            *slot += 1;
        }
    }
    match rows {
        Some(rows) => {
            if rows.len() != size {
                rows.clear();
                rows.resize(size, 0);
            }
            fill_table::<true>(table, rows, &rank_count, &sorted, max_w);
        }
        None => fill_table::<false>(table, &mut [], &rank_count, &sorted, max_w),
    }

    Ok(table_log as u8)
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn fill_table<const ROWS: bool>(
    table: &mut [crate::huffman::HuffmanDecodeEntry],
    rows: &mut [u16],
    rank_count: &[u32; 16],
    sorted: &[u8; 256],
    max_w: usize,
) {
    use crate::huffman::{HuffmanDecodeEntry, decode_row};

    let mut first = rank_count[0] as usize;
    let mut start = 0usize;
    for (w, &count) in rank_count.iter().enumerate().take(max_w + 1).skip(1) {
        let count = count as usize;
        let symbols = &sorted[first..first + count];
        first += count;
        let num_bits = (max_w - w) as u8;
        match w {
            1 => fill_runs::<1, ROWS>(table, rows, start, symbols, num_bits),
            2 => fill_runs::<2, ROWS>(table, rows, start, symbols, num_bits),
            3 => fill_runs::<4, ROWS>(table, rows, start, symbols, num_bits),
            4 => fill_runs::<8, ROWS>(table, rows, start, symbols, num_bits),
            5 => fill_runs::<16, ROWS>(table, rows, start, symbols, num_bits),
            _ => {
                let entries = 1usize << (w - 1);
                for (i, &symbol) in symbols.iter().enumerate() {
                    let pos = start + i * entries;
                    table[pos..pos + entries].fill(HuffmanDecodeEntry { symbol, num_bits });
                    if ROWS {
                        rows[pos..pos + entries].fill(decode_row(symbol, num_bits));
                    }
                }
            }
        }
        start += count << (w - 1);
    }
}

#[inline(always)]
fn fill_runs<const L: usize, const ROWS: bool>(
    table: &mut [crate::huffman::HuffmanDecodeEntry],
    rows: &mut [u16],
    start: usize,
    symbols: &[u8],
    num_bits: u8,
) {
    let end = start + symbols.len() * L;
    let run = &mut table[start..end];
    for (chunk, &symbol) in run.as_chunks_mut::<L>().0.iter_mut().zip(symbols) {
        *chunk = [crate::huffman::HuffmanDecodeEntry { symbol, num_bits }; L];
    }
    if ROWS {
        let run = &mut rows[start..end];
        for (chunk, &symbol) in run.as_chunks_mut::<L>().0.iter_mut().zip(symbols) {
            *chunk = [crate::huffman::decode_row(symbol, num_bits); L];
        }
    }
}

fn high_bit(val: u32) -> u32 {
    debug_assert!(val > 0);
    31 - val.leading_zeros()
}
