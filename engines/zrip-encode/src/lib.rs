//! zstd encoder of [zrip](https://crates.io/crates/zrip): levels -7 to 22,
//! Fast, DFast, Lazy, and Optimal match finders, block encoder, and push API.
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(feature = "nightly", feature(optimize_attribute))]
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::disallowed_methods))]

#[cfg(feature = "alloc")]
extern crate alloc;

macro_rules! simd_body {
    ($body:expr) => {
        $body
    };
}

pub(crate) mod block_encoder;
#[cfg(feature = "alloc")]
pub(crate) mod chain;
#[cfg(feature = "alloc")]
pub(crate) mod context;
pub(crate) mod dfast;
pub(crate) mod fast;
#[cfg(feature = "alloc")]
pub(crate) mod frame_state;
mod output;
pub(crate) mod primitives;
#[cfg(feature = "alloc")]
pub mod push;
pub(crate) mod rebase;
pub mod strategy;
#[cfg(feature = "alloc")]
pub(crate) mod table;

use crate::output::OutputSink;
use zrip_core::error::CompressError;
use zrip_core::frame::{MAX_WINDOW_SIZE, ZSTD_MAGIC};

pub(crate) fn write_frame_header_with_checksum(
    output: &mut impl OutputSink,
    content_size: usize,
    dict_id: Option<u32>,
    window_log: u32,
    content_checksum: bool,
) -> Result<(), CompressError> {
    write_frame_header_inner(
        output,
        Some(content_size),
        dict_id,
        window_log,
        content_checksum,
    )
}

pub(crate) fn write_frame_header_without_content_size(
    output: &mut impl OutputSink,
    dict_id: Option<u32>,
    window_log: u32,
    content_checksum: bool,
) -> Result<(), CompressError> {
    write_frame_header_inner(output, None, dict_id, window_log, content_checksum)
}

fn write_frame_header_inner(
    output: &mut impl OutputSink,
    content_size: Option<usize>,
    dict_id: Option<u32>,
    window_log: u32,
    content_checksum: bool,
) -> Result<(), CompressError> {
    output.extend_from_slice(&ZSTD_MAGIC.to_le_bytes())?;

    let single_segment = content_size.is_some_and(|size| {
        fits_single_segment(size) && (dict_id.is_none() || size <= 1usize << window_log)
    });
    let fcs_size = content_size.map_or(0, |size| {
        frame_content_size_field_size(size, single_segment)
    });
    let fcs_flag: u8 = match fcs_size {
        0 | 1 => 0,
        2 => 1,
        4 => 2,
        _ => 3,
    };

    let dict_id_flag: u8 = match dict_id {
        None => 0,
        Some(id) if id <= 0xFF => 1,
        Some(id) if id <= 0xFFFF => 2,
        Some(_) => 3,
    };

    let descriptor = if single_segment { 0x20 } else { 0 }
        | if content_checksum { 0x04 } else { 0 }
        | (fcs_flag << 6)
        | dict_id_flag;
    output.push(descriptor)?;

    if !single_segment {
        output.push(window_descriptor_for_log(window_log))?;
    }

    if let Some(id) = dict_id {
        match dict_id_flag {
            1 => output.push(id as u8)?,
            2 => output.extend_from_slice(&(id as u16).to_le_bytes())?,
            _ => output.extend_from_slice(&id.to_le_bytes())?,
        }
    }

    if let Some(content_size) = content_size {
        match fcs_size {
            0 => {}
            1 => output.push(content_size as u8)?,
            2 => {
                let v = (content_size - 256) as u16;
                output.extend_from_slice(&v.to_le_bytes())?;
            }
            4 => output.extend_from_slice(&(content_size as u32).to_le_bytes())?,
            _ => output.extend_from_slice(&(content_size as u64).to_le_bytes())?,
        }
    }
    Ok(())
}

fn fits_single_segment(content_size: usize) -> bool {
    content_size as u64 <= MAX_WINDOW_SIZE
}

fn frame_content_size_field_size(content_size: usize, single_segment: bool) -> usize {
    if single_segment && content_size <= 255 {
        1
    } else if (256..=0xFFFF + 256).contains(&content_size) {
        2
    } else if content_size <= 0xFFFF_FFFF {
        4
    } else {
        8
    }
}

fn window_descriptor_for_log(window_log: u32) -> u8 {
    let window_log = window_log.clamp(strategy::WINDOW_LOG_MIN, strategy::WINDOW_LOG_MAX);
    ((window_log - 10) as u8) << 3
}

pub(crate) const MIN_SEARCH_BLOCK: usize = 7;
pub(crate) const OUTPUT_RESERVE_LIMIT: usize = 1 << 20;

pub(crate) fn skip_match_search(
    params: &strategy::LevelParams,
    input_len: usize,
    data: &[u8],
) -> bool {
    data.len() < MIN_SEARCH_BLOCK
        || (!strategy::keeps_raw_literals(params, input_len) && block_looks_incompressible(data))
}

fn block_looks_incompressible(data: &[u8]) -> bool {
    const WINDOWS: usize = 8;
    const WINDOW: usize = 512;
    if data.len() < WINDOWS * WINDOW {
        return false;
    }
    let mut counts = [[0u16; 256]; 4];
    let bound = ((WINDOWS * WINDOW) >> 7) + 4;
    let largest = |counts: &[[u16; 256]; 4]| {
        (0..256)
            .map(|i| usize::from(counts[0][i] + counts[1][i] + counts[2][i] + counts[3][i]))
            .max()
            .unwrap()
    };
    for w in 0..WINDOWS {
        let start = data.len() * w / WINDOWS;
        let (chunks, _) = data[start..start + WINDOW].as_chunks::<4>();
        for c in chunks {
            counts[0][c[0] as usize] += 1;
            counts[1][c[1] as usize] += 1;
            counts[2][c[2] as usize] += 1;
            counts[3][c[3] as usize] += 1;
        }
        if largest(&counts) > bound {
            return false;
        }
    }
    true
}

pub(crate) fn clamp_params_to_src_size(params: &mut strategy::LevelParams, src_len: usize) {
    params.hash_log = params
        .hash_log
        .clamp(strategy::HASH_LOG_MIN, strategy::HASH_LOG_MAX);
    params.chain_log = params
        .chain_log
        .clamp(strategy::HASH_LOG_MIN, strategy::HASH_LOG_MAX);
    params.window_log = params
        .window_log
        .clamp(strategy::WINDOW_LOG_MIN, strategy::WINDOW_LOG_MAX);
    let src_log = strategy::src_log(src_len);
    params.hash_log = params.hash_log.min(src_log).max(strategy::HASH_LOG_MIN);
    params.chain_log = params.chain_log.min(src_log).max(strategy::HASH_LOG_MIN);
    params.window_log = params.window_log.min(src_log);
}

pub(crate) fn params_with_options(
    level: i32,
    input_len: usize,
    opts: &strategy::Options,
) -> Result<strategy::LevelParams, CompressError> {
    let mut params = strategy::level_params_for_size(level, input_len)
        .ok_or(CompressError::InvalidLevel(level))?;
    strategy::apply_options(&mut params, opts);
    clamp_params_to_src_size(&mut params, input_len);
    Ok(params)
}
