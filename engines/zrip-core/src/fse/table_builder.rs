#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::bitstream::reader::BitReader;
use crate::error::DecompressError;
use crate::fse::{FseDecodeEntry, MAX_TABLE_LOG};
use crate::hint::unlikely;

const SPREAD_MAX: usize = 1 << 9;

#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
pub fn parse_fse_table_description_into(
    reader: &mut BitReader,
    max_symbol: u8,
    distribution: &mut Vec<i16>,
) -> Result<u8, DecompressError> {
    let end = reader.bits_consumed() + reader.bits_remaining();
    let mut bit = reader.bits_consumed();
    if bit + 4 > end {
        return Err(DecompressError::InputExhausted);
    }
    let accuracy_log = (reader.window_at(bit) & 15) as u8 + 5;
    bit += 4;
    if accuracy_log > MAX_TABLE_LOG {
        return Err(DecompressError::BadFseTable);
    }

    let table_size = 1i32 << accuracy_log;
    let mut remaining = table_size + 1;
    let mut threshold = table_size;
    let mut nb_bits = accuracy_log as usize + 1;
    let max_len = max_symbol as usize + 1;
    let mut out = [0i16; 256];
    let mut n = 0usize;

    while remaining > 1 && n < max_len {
        let window = reader.window_at(bit);
        let max_val = (2 * threshold - 1) - remaining;
        let lower = window as i32 & (threshold - 1);
        let full = window as i32 & (2 * threshold - 1);
        let long = lower >= max_val;
        let count = if !long {
            lower
        } else if full >= threshold {
            full - max_val
        } else {
            full
        };
        let used = nb_bits - 1 + usize::from(long);
        bit += used;
        if bit > end {
            return Err(DecompressError::InputExhausted);
        }

        let prob = count - 1;
        out[n & 255] = prob as i16;
        n += 1;
        remaining -= prob.abs();
        if remaining < 0 {
            return Err(DecompressError::BadFseTable);
        }

        if prob == 0 {
            let mut run = window >> used;
            loop {
                let threes = (!run).trailing_zeros() / 2;
                if threes < 16 {
                    let last = ((run >> (2 * threes)) & 3) as usize;
                    bit += 2 * threes as usize + 2;
                    if bit > end {
                        return Err(DecompressError::InputExhausted);
                    }
                    n = (n + 3 * threes as usize + last).min(max_len);
                    break;
                }
                bit += 32;
                if bit > end {
                    return Err(DecompressError::InputExhausted);
                }
                n = (n + 48).min(max_len);
                run = reader.window_at(bit);
            }
        }

        if remaining < threshold && remaining > 1 {
            let high = 31 - (remaining as u32).leading_zeros();
            nb_bits = high as usize + 1;
            threshold = 1 << high;
        }
    }

    if remaining != 1 {
        return Err(DecompressError::BadFseTable);
    }

    reader.seek(bit);
    reader.align_to_byte();
    distribution.clear();
    distribution.extend_from_slice(&out[..n]);
    Ok(accuracy_log)
}

pub fn parse_fse_table_description(
    reader: &mut BitReader,
    max_symbol: u8,
) -> Result<(Vec<i16>, u8), DecompressError> {
    let mut distribution = Vec::new();
    let accuracy_log = parse_fse_table_description_into(reader, max_symbol, &mut distribution)?;
    Ok((distribution, accuracy_log))
}

pub fn serialize_fse_table_description(distribution: &[i16], accuracy_log: u8) -> Vec<u8> {
    use crate::bitstream::writer::BitWriter;

    let mut writer = BitWriter::new();
    write_fse_table_description(distribution, accuracy_log, |v, n| writer.write_bits(v, n));
    writer.flush_remaining();
    writer.as_bytes().to_vec()
}

pub fn write_fse_table_description(
    distribution: &[i16],
    accuracy_log: u8,
    mut put: impl FnMut(u32, u8),
) {
    put((accuracy_log - 5) as u32, 4);

    let table_size = 1i32 << accuracy_log;
    let mut remaining = table_size + 1;
    let mut threshold = table_size;
    let mut nb_bits = accuracy_log + 1;

    let mut i = 0;
    while i < distribution.len() && remaining > 1 {
        let prob = distribution[i];
        let count = (prob + 1) as i32;
        let max_val = (2 * threshold - 1) - remaining;

        if count < max_val {
            put(count as u32, nb_bits - 1);
        } else if count < threshold {
            put(count as u32, nb_bits);
        } else {
            put((count + max_val) as u32, nb_bits);
        }

        if prob == -1 {
            remaining -= 1;
        } else if prob > 0 {
            remaining -= prob as i32;
        }

        if prob == 0 {
            let mut zeros = 0;
            let start = i + 1;
            while start + zeros < distribution.len() && distribution[start + zeros] == 0 {
                zeros += 1;
            }
            let mut z = zeros;
            loop {
                if z >= 3 {
                    put(3, 2);
                    z -= 3;
                } else {
                    put(z as u32, 2);
                    break;
                }
            }
            i += 1 + zeros;
        } else {
            i += 1;
        }

        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }
}

pub fn normalize_counts(freqs: &[u32], accuracy_log: u8) -> Vec<i16> {
    let mut dist = vec![0i16; freqs.len()];
    normalize_counts_into(freqs, accuracy_log, &mut dist);
    dist
}

pub fn normalize_counts_into(freqs: &[u32], accuracy_log: u8, dist: &mut [i16]) {
    let table_size = 1i32 << accuracy_log;
    let total: u64 = freqs.iter().map(|&f| f as u64).sum();

    if total == 0 {
        return;
    }
    let mut largest_idx = 0;
    let mut largest_freq = 0u32;
    for (i, &freq) in freqs.iter().enumerate() {
        if freq > largest_freq {
            largest_freq = freq;
            largest_idx = i;
        }
    }

    let budget = table_size - 1;
    let mut distributed = 0i32;

    for (i, &freq) in freqs.iter().enumerate() {
        if freq == 0 || i == largest_idx {
            continue;
        }
        if distributed >= budget {
            break;
        }
        let prob = ((freq as u64) * (table_size as u64) / total) as i32;
        if prob < 1 {
            dist[i] = -1;
            distributed += 1;
        } else {
            let capped = prob.min(budget - distributed);
            dist[i] = capped as i16;
            distributed += capped;
        }
    }

    dist[largest_idx] = (table_size - distributed) as i16;
}

pub fn build_decode_table(
    distribution: &[i16],
    accuracy_log: u8,
) -> Result<Vec<FseDecodeEntry>, DecompressError> {
    let mut table = Vec::new();
    build_decode_table_into(distribution, accuracy_log, &mut table)?;
    Ok(table)
}

#[cfg_attr(
    all(target_arch = "x86_64", not(target_feature = "avx2")),
    inline(always)
)]
pub fn build_decode_table_into(
    distribution: &[i16],
    accuracy_log: u8,
    table: &mut Vec<FseDecodeEntry>,
) -> Result<(), DecompressError> {
    let table_size = 1usize << accuracy_log;
    if table.len() != table_size {
        table.clear();
        table.resize(
            table_size,
            FseDecodeEntry {
                base_line: 0,
                num_bits: 0,
                symbol: 0,
            },
        );
    }
    let table = &mut table[..table_size];
    let mask = table_size - 1;
    let mut emit = |cell: usize, symbol: u8, base_line: u16, num_bits: u8| {
        table[cell & mask] = FseDecodeEntry {
            base_line,
            num_bits,
            symbol,
        };
    };
    match accuracy_log {
        0..=6 => build_decode_rows(distribution, accuracy_log, &mut [0u8; 1 << 6], &mut emit),
        7..=9 => build_decode_rows(distribution, accuracy_log, &mut [0u8; 1 << 9], &mut emit),
        _ => build_decode_rows(
            distribution,
            accuracy_log,
            &mut [0u8; 1 << MAX_TABLE_LOG],
            &mut emit,
        ),
    }
}

#[inline(always)]
pub fn build_decode_rows(
    distribution: &[i16],
    accuracy_log: u8,
    cells: &mut [u8],
    mut emit: impl FnMut(usize, u8, u16, u8),
) -> Result<(), DecompressError> {
    let table_size = 1usize << accuracy_log;
    if distribution.len() > 256 || cells.len() < table_size {
        return Err(DecompressError::BadFseTable);
    }
    let cells = &mut cells[..table_size];
    let mask = cells.len() - 1;
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mut next = [0u16; 256];

    let mut high_threshold = mask;
    let mut total = 0i32;
    for (s, &prob) in distribution.iter().enumerate() {
        next[s & 255] = prob.max(0) as u16 + u16::from(prob == -1);
        total += i32::from(prob.max(0));
        if unlikely(prob == -1) {
            if unlikely(high_threshold == 0) {
                return Err(DecompressError::BadFseTable);
            }
            cells[high_threshold & mask] = s as u8;
            high_threshold -= 1;
        }
    }

    let mut position = 0;
    if high_threshold == mask
        && (32..=SPREAD_MAX).contains(&table_size)
        && total == table_size as i32
    {
        let mut spread = [0u8; SPREAD_MAX + 8];
        let mut pos = 0usize;
        for (s, &prob) in distribution.iter().enumerate() {
            let bytes = [s as u8; 8];
            let n = prob.max(0) as usize;
            spread[pos..pos + 8].copy_from_slice(&bytes);
            let mut i = 8;
            while i < n {
                spread[pos + i..pos + i + 8].copy_from_slice(&bytes);
                i += 8;
            }
            pos += n;
        }
        for &[a, b] in spread[..table_size].as_chunks::<2>().0 {
            cells[position & mask] = a;
            cells[(position + step) & mask] = b;
            position = (position + 2 * step) & mask;
        }
    } else if high_threshold == mask {
        for (s, &prob) in distribution.iter().enumerate() {
            let sym = s as u8;
            for _ in 0..prob.max(0) {
                cells[position & mask] = sym;
                position = (position + step) & mask;
            }
        }
    } else {
        for (s, &prob) in distribution.iter().enumerate() {
            for _ in 0..prob.max(0) {
                cells[position & mask] = s as u8;
                position = (position + step) & mask;
                while position > high_threshold {
                    position = (position + step) & mask;
                }
            }
        }
    }

    if position != 0 {
        return Err(DecompressError::BadFseTable);
    }

    for (cell, &symbol) in cells.iter().enumerate() {
        let s = symbol as usize;
        let next_state = next[s] as u32;
        next[s] += 1;

        let nb = accuracy_log as u32 - high_bit(next_state);
        let new_state = (next_state << nb) - table_size as u32;
        emit(cell, symbol, new_state as u16, nb as u8);
    }

    Ok(())
}

pub fn build_decode_table_from_default(
    default_dist: &[i16],
    accuracy_log: u8,
) -> Vec<FseDecodeEntry> {
    build_decode_table(default_dist, accuracy_log)
        .expect("predefined FSE table distributions are always valid")
}

fn high_bit(val: u32) -> u32 {
    debug_assert!(val > 0);
    31 - val.leading_zeros()
}
