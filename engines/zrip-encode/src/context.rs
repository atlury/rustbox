//! One-pass frame compression (`compress_core`) shared with [`EncodeState`](crate::frame_state::EncodeState).
#![forbid(unsafe_code)]

use alloc::vec::Vec;

use crate::block_encoder::{self, BlockEncodeWorkspace};
use crate::output::OutputSink;
use crate::rebase::{self, PositionBase};
use crate::strategy::{self, LevelParams, Strategy};
use crate::table::MatchTable;
use crate::{chain, dfast, fast, skip_match_search, write_frame_header_with_checksum};
use zrip_core::Sequence;
use zrip_core::error::CompressError;
use zrip_core::frame::MAX_BLOCK_SIZE;
use zrip_core::xxhash::{Xxh64State, xxh64};

/// Largest input that matches against the dictionary's content by concatenating
/// the dictionary prefix in front of the input.
pub(crate) const PREFIX_MATCH_LIMIT: usize = 1 << 20;

#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_core<S: OutputSink>(
    input: &[u8],
    params: LevelParams,
    dict_id: Option<u32>,
    prefix: &[u8],
    init_rep_offsets: [u32; 3],
    hash_table: &mut MatchTable,
    hash_long: &mut MatchTable,
    dict_hash: &mut MatchTable,
    sequences: &mut Vec<Sequence>,
    output: &mut S,
    workspace: &mut BlockEncodeWorkspace,
    combined: &mut Vec<u8>,
    content_checksum: bool,
) -> Result<(), CompressError> {
    let hash_size = match params.strategy {
        Strategy::Fast | Strategy::Lazy | Strategy::Optimal => 1usize << params.hash_log,
        Strategy::DFast => 1usize << params.chain_log,
    };
    let long_size = match params.strategy {
        Strategy::DFast => 1usize << params.hash_log,
        _ => 1usize << params.chain_log,
    };

    if prefix.is_empty() {
        workspace.start_frame(None, false);
    }

    output.reserve(input.len().min(crate::OUTPUT_RESERVE_LIMIT) + 32);
    write_frame_header_with_checksum(
        output,
        input.len(),
        dict_id,
        params.window_log,
        content_checksum,
    )?;

    let mut checksum = content_checksum.then(|| Xxh64State::new(0));
    let mut hashed_blocks = false;

    if input.is_empty() {
        block_encoder::encode_raw_block(&[], true, output)?;
    } else {
        let has_prefix = !prefix.is_empty() && input.len() <= PREFIX_MATCH_LIMIT;
        let mut rep_offsets = init_rep_offsets;
        let mut offset = 0;
        let mut positions = PositionBase::new(params.window_log);

        match params.strategy {
            Strategy::Fast => {
                if has_prefix && input.len() <= MAX_BLOCK_SIZE {
                    fast::compress_fast_with_prefix_reuse(
                        input,
                        &params,
                        &rep_offsets,
                        prefix,
                        dict_hash,
                        hash_table,
                        sequences,
                        combined,
                    );
                    if params.force_raw_literals {
                        block_encoder::encode_compressed_block_raw(
                            input,
                            sequences,
                            &mut rep_offsets,
                            true,
                            output,
                            workspace,
                        )?;
                    } else {
                        block_encoder::encode_compressed_block(
                            input,
                            sequences,
                            &mut rep_offsets,
                            true,
                            output,
                            workspace,
                            strategy::block_policy(&params, input.len()),
                        )?;
                    }
                } else if has_prefix {
                    combined.clear();
                    combined.reserve(prefix.len() + input.len());
                    combined.extend_from_slice(prefix);
                    combined.extend_from_slice(input);
                    let plen = prefix.len();
                    fast::prefill_hash_table(
                        combined,
                        plen,
                        params.hash_log,
                        params.min_match,
                        hash_table,
                    );

                    while offset < input.len() {
                        let chunk_size = (input.len() - offset).min(MAX_BLOCK_SIZE);
                        let is_last = offset + chunk_size >= input.len();
                        let (start, end) = (plen + offset, plen + offset + chunk_size);
                        if let Some(shift) = positions.advance(start, end) {
                            rebase::reduce_hash_table(hash_table, shift);
                        }
                        let base = positions.base();
                        fast::compress_fast_block(
                            &combined[base..],
                            start - base,
                            end - base,
                            &params,
                            &rep_offsets,
                            hash_table,
                            sequences,
                        );
                        if params.force_raw_literals {
                            block_encoder::encode_compressed_block_raw(
                                &input[offset..offset + chunk_size],
                                sequences,
                                &mut rep_offsets,
                                is_last,
                                output,
                                workspace,
                            )?;
                        } else {
                            block_encoder::encode_compressed_block(
                                &input[offset..offset + chunk_size],
                                sequences,
                                &mut rep_offsets,
                                is_last,
                                output,
                                workspace,
                                strategy::block_policy(&params, input.len()),
                            )?;
                        }
                        offset += chunk_size;
                    }
                } else {
                    hash_table.clear(hash_size);
                    while offset < input.len() {
                        let chunk_size = (input.len() - offset).min(MAX_BLOCK_SIZE);
                        let block_end = offset + chunk_size;
                        let is_last = block_end >= input.len();
                        let block = &input[offset..block_end];

                        if let Some(shift) = positions.advance(offset, block_end) {
                            rebase::reduce_hash_table(hash_table, shift);
                        }
                        if skip_match_search(&params, input.len(), block) {
                            block_encoder::encode_raw_block(block, is_last, output)?;
                        } else {
                            let base = positions.base();
                            fast::compress_fast_block(
                                &input[base..],
                                offset - base,
                                block_end - base,
                                &params,
                                &rep_offsets,
                                hash_table,
                                sequences,
                            );
                            if params.force_raw_literals {
                                block_encoder::encode_compressed_block_raw(
                                    block,
                                    sequences,
                                    &mut rep_offsets,
                                    is_last,
                                    output,
                                    workspace,
                                )?;
                            } else {
                                block_encoder::encode_compressed_block(
                                    block,
                                    sequences,
                                    &mut rep_offsets,
                                    is_last,
                                    output,
                                    workspace,
                                    strategy::block_policy(&params, input.len()),
                                )?;
                            }
                        }
                        if let Some(c) = checksum.as_mut() {
                            c.update(block);
                        }
                        offset = block_end;
                    }
                    hashed_blocks = true;
                }
            }
            Strategy::DFast => {
                if has_prefix && input.len() <= MAX_BLOCK_SIZE {
                    dfast::compress_dfast_with_prefix_reuse(
                        input,
                        &params,
                        &rep_offsets,
                        prefix,
                        hash_table,
                        hash_long,
                        sequences,
                        combined,
                    );
                    block_encoder::encode_compressed_block(
                        input,
                        sequences,
                        &mut rep_offsets,
                        true,
                        output,
                        workspace,
                        strategy::block_policy(&params, input.len()),
                    )?;
                } else if has_prefix {
                    combined.clear();
                    combined.reserve(prefix.len() + input.len());
                    combined.extend_from_slice(prefix);
                    combined.extend_from_slice(input);
                    let plen = prefix.len();
                    dfast::prefill_hash_tables(
                        combined,
                        plen,
                        params.hash_log,
                        params.chain_log,
                        params.min_match,
                        hash_table,
                        hash_long,
                    );

                    let mut skip = strategy::DfastSkip::for_input(input.len());
                    while offset < input.len() {
                        let chunk_size = (input.len() - offset).min(MAX_BLOCK_SIZE);
                        let is_last = offset + chunk_size >= input.len();
                        let (start, end) = (plen + offset, plen + offset + chunk_size);
                        if let Some(shift) = positions.advance(start, end) {
                            rebase::reduce_hash_table(hash_table, shift);
                            rebase::reduce_hash_table(hash_long, shift);
                        }
                        let base = positions.base();
                        let written = output.written();
                        dfast::compress_dfast_block(
                            &combined[base..],
                            start - base,
                            end - base,
                            &skip.params(&params),
                            &rep_offsets,
                            hash_table,
                            hash_long,
                            sequences,
                        );
                        block_encoder::encode_compressed_block(
                            &input[offset..offset + chunk_size],
                            sequences,
                            &mut rep_offsets,
                            is_last,
                            output,
                            workspace,
                            strategy::block_policy(&params, input.len()),
                        )?;
                        skip.record(chunk_size, output.written() - written);
                        offset += chunk_size;
                    }
                } else {
                    hash_table.clear(hash_size);
                    hash_long.clear(long_size);
                    let mut skip = strategy::DfastSkip::for_input(input.len());
                    while offset < input.len() {
                        let chunk_size = (input.len() - offset).min(MAX_BLOCK_SIZE);
                        let block_end = offset + chunk_size;
                        let is_last = block_end >= input.len();
                        let block = &input[offset..block_end];

                        if let Some(shift) = positions.advance(offset, block_end) {
                            rebase::reduce_hash_table(hash_table, shift);
                            rebase::reduce_hash_table(hash_long, shift);
                        }
                        let written = output.written();
                        if skip_match_search(&params, input.len(), block) {
                            block_encoder::encode_raw_block(block, is_last, output)?;
                        } else {
                            let base = positions.base();
                            dfast::compress_dfast_block(
                                &input[base..],
                                offset - base,
                                block_end - base,
                                &skip.params(&params),
                                &rep_offsets,
                                hash_table,
                                hash_long,
                                sequences,
                            );
                            block_encoder::encode_compressed_block(
                                block,
                                sequences,
                                &mut rep_offsets,
                                is_last,
                                output,
                                workspace,
                                strategy::block_policy(&params, input.len()),
                            )?;
                        }
                        skip.record(chunk_size, output.written() - written);
                        if let Some(c) = checksum.as_mut() {
                            c.update(block);
                        }
                        offset = block_end;
                    }
                    hashed_blocks = true;
                }
            }
            Strategy::Lazy | Strategy::Optimal => {
                hash_table.clear(hash_size);
                hash_long.clear(long_size);
                let (buf_slice, plen) = if has_prefix {
                    combined.clear();
                    combined.reserve(prefix.len() + input.len());
                    combined.extend_from_slice(prefix);
                    combined.extend_from_slice(input);
                    chain::prefill_chain_tables(
                        combined,
                        prefix.len(),
                        params.hash_log,
                        hash_table,
                        hash_long,
                    );
                    (combined.as_slice(), prefix.len())
                } else {
                    (input, 0usize)
                };
                while offset < input.len() {
                    let chunk_size = (input.len() - offset).min(MAX_BLOCK_SIZE);
                    let block_end = offset + chunk_size;
                    let is_last = block_end >= input.len();
                    let block = &input[offset..block_end];
                    let (start, end) = (plen + offset, plen + block_end);
                    if let Some(shift) = positions.advance(start, end) {
                        chain::reduce_tables(hash_table, hash_long, shift as usize);
                    }
                    let base = positions.base();
                    if !has_prefix && skip_match_search(&params, input.len(), block) {
                        block_encoder::encode_raw_block(block, is_last, output)?;
                    } else {
                        match params.strategy {
                            Strategy::Lazy => chain::compress_lazy_block(
                                &buf_slice[base..],
                                start - base,
                                end - base,
                                &params,
                                &rep_offsets,
                                hash_table,
                                hash_long,
                                sequences,
                            ),
                            _ => chain::compress_optimal_block(
                                &buf_slice[base..],
                                start - base,
                                end - base,
                                &params,
                                &rep_offsets,
                                hash_table,
                                hash_long,
                                sequences,
                            ),
                        }
                        block_encoder::encode_compressed_block(
                            block,
                            sequences,
                            &mut rep_offsets,
                            is_last,
                            output,
                            workspace,
                            strategy::block_policy(&params, input.len()),
                        )?;
                    }
                    if !has_prefix && let Some(c) = checksum.as_mut() {
                        c.update(block);
                    }
                    offset = block_end;
                }
                if !has_prefix {
                    hashed_blocks = true;
                }
            }
        }
    }

    if let Some(c) = checksum {
        let hash = if hashed_blocks {
            c.finish()
        } else {
            xxh64(input, 0)
        };
        output.extend_from_slice(&((hash & 0xFFFF_FFFF) as u32).to_le_bytes())?;
    }

    Ok(())
}
