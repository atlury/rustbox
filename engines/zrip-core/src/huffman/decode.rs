#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use super::primitives;
use crate::bitstream::reader_reverse::ReverseBitReader;
use crate::error::DecompressError;
use crate::huffman::{
    DECODE_TABLE_SIZE, FAST_LOOP_ROWS, FAST_TABLE_LOG, HuffmanDecodeEntry, MAX_TABLE_LOG,
    PAIR_TABLE_LOG, PAIR_TABLE_SIZE,
};

pub fn decode_single_stream(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    data: &[u8],
    output_size: usize,
) -> Result<Vec<u8>, DecompressError> {
    validate_decode_table(table, table_log)?;
    let mut reader = ReverseBitReader::new(data).map_err(|_| DecompressError::BadHuffmanStream)?;

    let mut output = Vec::with_capacity(output_size);

    let tl = table_log as usize;
    while output.len() + 4 <= output_size && reader.bits_remaining() >= tl + tl + tl + tl {
        for _ in 0..4 {
            let bits = reader.peek_bits(table_log);
            let entry = primitives::huf_table_lookup(table, bits as usize);
            output.push(entry.symbol);
            reader.consume_bits(entry.num_bits);
        }
    }

    while output.len() < output_size {
        reader.refill();
        let remaining = reader.bits_remaining();
        if remaining == 0 {
            return Err(DecompressError::BadHuffmanStream);
        }
        let bits = if remaining >= tl {
            reader.peek_bits(table_log)
        } else {
            reader.peek_bits(remaining as u8) << (tl - remaining)
        };
        let entry = primitives::huf_table_lookup(table, bits as usize);
        if entry.num_bits as usize > remaining {
            return Err(DecompressError::BadHuffmanStream);
        }
        output.push(entry.symbol);
        reader.bits_consumed += entry.num_bits as u32;
    }

    if reader.bits_remaining() != 0 {
        return Err(DecompressError::BadHuffmanStream);
    }

    Ok(output)
}

#[inline(always)]
pub fn decode_single_stream_into(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    data: &[u8],
    output: &mut [u8],
) -> Result<(), DecompressError> {
    validate_decode_table(table, table_log)?;
    let mut reader = ReverseBitReader::new(data).map_err(|_| DecompressError::BadHuffmanStream)?;
    decode_stream_tail(table, table_log, &mut reader, output)
}

#[inline(always)]
pub fn decode_single_stream_vec(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    data: &[u8],
    output_size: usize,
    output: &mut Vec<u8>,
) -> Result<(), DecompressError> {
    validate_decode_table(table, table_log)?;
    prepare_output(output, output_size);
    let result = decode_single_stream_into(table, table_log, data, output);
    if result.is_err() {
        output.clear();
    }
    result
}

pub fn decode_4_streams(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    data: &[u8],
    output_size: usize,
) -> Result<Vec<u8>, DecompressError> {
    validate_decode_table(table, table_log)?;
    let mut output = vec![0u8; output_size];
    let rows = row_table_for(table, table_log);
    decode_4_streams_core_safe(
        table,
        table_log,
        None,
        rows_of(rows.as_ref()),
        data,
        output_size,
        &mut output,
    )?;
    Ok(output)
}

#[inline(always)]
pub fn decode_4_streams_into(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    data: &[u8],
    output_size: usize,
    output: &mut Vec<u8>,
) -> Result<(), DecompressError> {
    let rows = row_table_for(table, table_log);
    decode_4_streams_with(
        table,
        table_log,
        None,
        rows_of(rows.as_ref()),
        data,
        output_size,
        output,
    )
}

#[inline(always)]
pub fn decode_4_streams_rows_into(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    rows: &[u16],
    data: &[u8],
    output_size: usize,
    output: &mut Vec<u8>,
) -> Result<(), DecompressError> {
    decode_4_streams_with(table, table_log, None, rows, data, output_size, output)
}

#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
#[cfg_attr(
    not(all(target_arch = "x86_64", not(target_feature = "avx2"))),
    inline(never)
)]
pub fn decode_4_streams_pairs_into(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    pairs: &[u32],
    data: &[u8],
    output_size: usize,
    output: &mut Vec<u8>,
) -> Result<(), DecompressError> {
    let pairs: &[u32; PAIR_TABLE_SIZE] = pairs
        .first_chunk()
        .ok_or(DecompressError::BadHuffmanStream)?;
    let rows = row_table_for(table, table_log);
    decode_4_streams_with(
        table,
        table_log,
        Some(pairs),
        rows_of(rows.as_ref()),
        data,
        output_size,
        output,
    )
}

#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
#[cfg_attr(
    not(all(target_arch = "x86_64", not(target_feature = "avx2"))),
    inline(never)
)]
pub fn decode_4_streams_pairs_rows_into(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    pairs: &[u32],
    rows: &[u16],
    data: &[u8],
    output_size: usize,
    output: &mut Vec<u8>,
) -> Result<(), DecompressError> {
    let pairs: &[u32; PAIR_TABLE_SIZE] = pairs
        .first_chunk()
        .ok_or(DecompressError::BadHuffmanStream)?;
    decode_4_streams_with(
        table,
        table_log,
        Some(pairs),
        rows,
        data,
        output_size,
        output,
    )
}

const ALGO_TIME: [[(u32, u32); 2]; 16] = [
    [(0, 0), (1, 1)],
    [(0, 0), (1, 1)],
    [(150, 216), (381, 119)],
    [(170, 205), (514, 112)],
    [(177, 199), (539, 110)],
    [(197, 194), (644, 107)],
    [(221, 192), (735, 107)],
    [(256, 189), (881, 106)],
    [(359, 188), (1167, 109)],
    [(582, 187), (1570, 114)],
    [(688, 187), (1712, 122)],
    [(825, 186), (1965, 136)],
    [(976, 185), (2131, 150)],
    [(1180, 186), (2070, 175)],
    [(1377, 185), (1731, 202)],
    [(1412, 185), (1695, 202)],
];

const PAIR_MIN_LITERALS: usize = 24 * 1024;

pub fn prefers_pairs(literals: usize, compressed: usize) -> bool {
    if literals < PAIR_MIN_LITERALS || compressed * 8 > literals * 5 {
        return false;
    }
    let bucket = if compressed >= literals {
        15
    } else {
        compressed * 16 / literals
    };
    let blocks = (literals >> 8) as u32;
    let [single, pair] = ALGO_TIME[bucket];
    let single = single.0 + single.1 * blocks;
    let pair = pair.0 + pair.1 * blocks;
    pair + (pair >> 5) < single
}

pub fn build_row_table(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    rows: &mut Vec<u16>,
) -> Result<(), DecompressError> {
    validate_decode_table(table, table_log)?;
    rows.resize(DECODE_TABLE_SIZE, 0);
    let n = 1usize << table_log;
    for (row, entry) in rows[..n].iter_mut().zip(&table[..n]) {
        *row = row_of(*entry);
    }
    Ok(())
}

#[inline(always)]
const fn row_of(entry: HuffmanDecodeEntry) -> u16 {
    super::decode_row(entry.symbol, entry.num_bits)
}

fn row_table_for(table: &[HuffmanDecodeEntry], table_log: u8) -> Option<[u16; DECODE_TABLE_SIZE]> {
    if !FAST_LOOP_ROWS {
        return None;
    }
    let mut rows = [0u16; DECODE_TABLE_SIZE];
    if table_log <= FAST_TABLE_LOG {
        let n = (1usize << table_log).min(table.len());
        for (row, entry) in rows[..n].iter_mut().zip(&table[..n]) {
            *row = row_of(*entry);
        }
    }
    Some(rows)
}

#[inline(always)]
fn rows_of(rows: Option<&[u16; DECODE_TABLE_SIZE]>) -> &[u16] {
    rows.map_or(&[], |rows| rows)
}

#[inline(always)]
const fn pair_row(symbols: u32, nb_bits: u32, count: u32) -> u32 {
    symbols | (nb_bits << 16) | (count << 24)
}

pub fn build_pair_table(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    pairs: &mut Vec<u32>,
) -> Result<(), DecompressError> {
    validate_decode_table(table, table_log)?;
    if table_log > PAIR_TABLE_LOG {
        return Err(DecompressError::BadHuffmanStream);
    }
    let table: &[HuffmanDecodeEntry; DECODE_TABLE_SIZE] = table
        .first_chunk()
        .ok_or(DecompressError::BadHuffmanStream)?;
    pairs.resize(PAIR_TABLE_SIZE, 0);
    let down = u32::from(PAIR_TABLE_LOG - table_log);
    let mask = PAIR_TABLE_SIZE - 1;
    for (index, row) in pairs[..PAIR_TABLE_SIZE].iter_mut().enumerate() {
        let first = table[(index >> down) & (DECODE_TABLE_SIZE - 1)];
        let first_bits = u32::from(first.num_bits) & 15;
        let second = table[((index << first_bits) & mask) >> down];
        let second_bits = u32::from(second.num_bits);
        *row = if first_bits + second_bits <= u32::from(PAIR_TABLE_LOG) {
            pair_row(
                u32::from(first.symbol) | (u32::from(second.symbol) << 8),
                first_bits + second_bits,
                2,
            )
        } else {
            pair_row(u32::from(first.symbol), first_bits, 1)
        };
    }
    Ok(())
}

#[inline(always)]
fn decode_4_streams_with(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    pairs: Option<&[u32; PAIR_TABLE_SIZE]>,
    rows: &[u16],
    data: &[u8],
    output_size: usize,
    output: &mut Vec<u8>,
) -> Result<(), DecompressError> {
    validate_decode_table(table, table_log)?;
    prepare_output(output, output_size);
    let result =
        decode_4_streams_core_safe(table, table_log, pairs, rows, data, output_size, output);
    if result.is_err() {
        output.clear();
    }
    result
}

fn validate_decode_table(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
) -> Result<(), DecompressError> {
    if table_log == 0 || table_log > MAX_TABLE_LOG {
        return Err(DecompressError::BadHuffmanStream);
    }
    if table.len() < (1usize << table_log) {
        return Err(DecompressError::BadHuffmanStream);
    }
    Ok(())
}

#[inline(always)]
fn decode_4_streams_core_safe(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    pairs: Option<&[u32; PAIR_TABLE_SIZE]>,
    rows: &[u16],
    data: &[u8],
    output_size: usize,
    output: &mut [u8],
) -> Result<(), DecompressError> {
    super::decode_4stream::decode_4_streams_core(
        table,
        table_log,
        pairs,
        rows,
        data,
        output_size,
        output,
    )
}

#[inline(always)]
fn prepare_output(output: &mut Vec<u8>, output_size: usize) {
    output.resize(output_size, 0);
}

#[inline(always)]
pub(super) fn decode_stream_tail(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    reader: &mut ReverseBitReader,
    output: &mut [u8],
) -> Result<(), DecompressError> {
    if table_log <= FAST_TABLE_LOG {
        decode_stream_tail_n::<5>(table, table_log, reader, output)
    } else {
        decode_stream_tail_n::<4>(table, table_log, reader, output)
    }
}

#[inline(always)]
fn decode_stream_tail_n<const N: usize>(
    table: &[HuffmanDecodeEntry],
    table_log: u8,
    reader: &mut ReverseBitReader,
    output: &mut [u8],
) -> Result<(), DecompressError> {
    let output_size = output.len();
    let tl = table_log as usize;
    let mut pos = 0;

    let round_bits = (N * tl) as u32;
    while pos + N <= output_size {
        reader.refill();
        if reader.bits_remaining() < round_bits as usize
            || 64u32.saturating_sub(reader.bits_consumed) < round_bits
        {
            break;
        }

        for _ in 0..N {
            let bits =
                ((reader.container << reader.bits_consumed) >> (64 - table_log as u32)) as usize;
            let entry = primitives::huf_table_lookup(table, bits);
            primitives::huf_output_write(output, pos, entry.symbol);
            pos += 1;
            reader.bits_consumed += entry.num_bits as u32;
        }
    }

    reader.refill();
    let container = reader.container;
    let mut consumed = reader.bits_consumed;
    while pos < output_size {
        if consumed >= 64 {
            return Err(DecompressError::BadHuffmanStream);
        }
        let bits = ((container << consumed) >> (64 - table_log as u32)) as usize;
        let entry = primitives::huf_table_lookup(table, bits);
        primitives::huf_output_write(output, pos, entry.symbol);
        pos += 1;
        consumed += entry.num_bits as u32;
    }
    reader.bits_consumed = consumed;

    if reader.ptr != 0 || consumed != 64 {
        return Err(DecompressError::BadHuffmanStream);
    }

    Ok(())
}
