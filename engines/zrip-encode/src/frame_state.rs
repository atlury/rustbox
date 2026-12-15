#![forbid(unsafe_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::block_encoder::{self, BlockEncodeWorkspace, DictEntropy};
use crate::chain;
use crate::dfast;
use crate::fast;
use crate::rebase::reduce_hash_table;
use crate::strategy::{self, LevelParams, Strategy};
use crate::table::MatchTable;
use crate::{write_frame_header_with_checksum, write_frame_header_without_content_size};
use zrip_core::Sequence;
use zrip_core::dict::Dictionary;
use zrip_core::error::CompressError;
use zrip_core::frame::MAX_BLOCK_SIZE;
use zrip_core::xxhash::Xxh64State;

const GROW_STEP: usize = 8 << 20;

const SLOT_CLEAR_RATIO: usize = 24;

pub(crate) fn slot_clear_pays(window: usize, tables: usize, entries: usize) -> bool {
    window.saturating_mul(tables * SLOT_CLEAR_RATIO) <= entries
}

pub(crate) struct EncodeState {
    base_params: LevelParams,
    params: LevelParams,
    stale_params: LevelParams,
    rep_offsets: [u32; 3],
    checksum: bool,
    hasher: Xxh64State,
    workspace: BlockEncodeWorkspace,
    dict: Option<Dictionary>,
    dict_entropy: Option<Arc<DictEntropy>>,
    first_block: bool,
    hash_table: MatchTable,
    hash_long: MatchTable,
    sequences: Vec<Sequence>,
    window_buf: Vec<u8>,
    block_start: usize,
    tables_ready: bool,
    skip: strategy::DfastSkip,
    stale_window: Vec<u8>,
}

impl EncodeState {
    pub(crate) fn new(params: LevelParams, dict: Option<Dictionary>) -> Self {
        let (rep_offsets, first_block) = match &dict {
            Some(d) => (*d.rep_offsets(), true),
            None => ([1, 4, 8], false),
        };
        let mut window_buf = Vec::new();
        if let Some(ref d) = dict {
            window_buf.extend_from_slice(d.content());
        }
        let block_start = window_buf.len();
        let dict_entropy = dict.as_ref().map(DictEntropy::new);
        let mut workspace = BlockEncodeWorkspace::new();
        workspace.start_frame(dict_entropy.clone(), dict.is_some());
        Self {
            base_params: params,
            params,
            stale_params: params,
            rep_offsets,
            checksum: true,
            hasher: Xxh64State::new(0),
            workspace,
            dict,
            dict_entropy,
            first_block,
            hash_table: MatchTable::new(),
            hash_long: MatchTable::new(),
            sequences: Vec::new(),
            window_buf,
            block_start,
            tables_ready: false,
            skip: strategy::DfastSkip::for_input(usize::MAX),
            stale_window: Vec::new(),
        }
    }

    pub(crate) fn encode_one_pass(
        &mut self,
        input: Option<&[u8]>,
        params: &LevelParams,
        out: &mut Vec<u8>,
    ) -> Result<(), CompressError> {
        self.params = *params;
        let total_len = input.map_or_else(|| self.buffered(), <[u8]>::len);
        self.skip = strategy::DfastSkip::for_input(total_len);
        out.reserve(total_len.min(crate::OUTPUT_RESERVE_LIMIT) + 32);
        write_frame_header_with_checksum(
            out,
            total_len,
            self.dict.as_ref().map(Dictionary::id),
            self.params.window_log,
            self.checksum,
        )?;
        match input {
            None => self.encode_block_inner(true, Some(total_len), out)?,
            Some([]) => self.encode_block_inner(true, Some(0), out)?,
            Some(src) => {
                let mut pos = 0;
                while pos < src.len() {
                    pos += self.take_input(&src[pos..]);
                    self.encode_block_inner(pos == src.len(), Some(total_len), out)?;
                }
            }
        }
        self.write_checksum(out);
        Ok(())
    }

    pub(crate) fn reset(&mut self) {
        if self.tables_ready {
            self.stale_window.clear();
            if self.slot_clear_pays() {
                self.stale_window.extend_from_slice(&self.window_buf);
                self.stale_params = self.params;
            }
            self.tables_ready = false;
        }
        self.params = self.base_params;
        self.first_block = self.dict.is_some();
        self.skip = strategy::DfastSkip::for_input(usize::MAX);
        self.rep_offsets = match &self.dict {
            Some(d) => *d.rep_offsets(),
            None => [1, 4, 8],
        };
        self.hasher = Xxh64State::new(0);
        self.workspace
            .start_frame(self.dict_entropy.clone(), self.dict.is_some());
        self.window_buf.clear();
        if let Some(ref d) = self.dict {
            self.window_buf.extend_from_slice(d.content());
        }
        self.block_start = self.window_buf.len();
    }

    fn slot_clear_pays(&self) -> bool {
        let tables = if self.hash_long.is_empty() { 1 } else { 2 };
        slot_clear_pays(
            self.window_buf.len(),
            tables,
            self.hash_table.len() + self.hash_long.len(),
        )
    }

    fn ready_tables(&mut self) {
        if !self.stale_window.is_empty() {
            let sp = &self.stale_params;
            let window = &self.stale_window;
            match sp.strategy {
                Strategy::Fast => self.hash_table.clear_slots(|t| {
                    fast::zero_position_slots(window, sp.hash_log, sp.min_match, t)
                }),
                Strategy::DFast => {
                    self.hash_table.clear_slots(|t| {
                        dfast::zero_short_slots(window, sp.chain_log, sp.min_match, t)
                    });
                    self.hash_long
                        .clear_slots(|t| dfast::zero_long_slots(window, sp.hash_log, t));
                }
                Strategy::Lazy | Strategy::Optimal => {
                    chain::zero_chain_slots(
                        window,
                        sp.hash_log,
                        &mut self.hash_table,
                        &mut self.hash_long,
                    );
                }
            }
            self.stale_window.clear();
        }
        let p = &self.params;
        match p.strategy {
            Strategy::Fast => self.hash_table.clear(1usize << p.hash_log),
            Strategy::DFast => {
                self.hash_table.clear(1usize << p.chain_log);
                self.hash_long.clear(1usize << p.hash_log);
            }
            Strategy::Lazy | Strategy::Optimal => {
                self.hash_table.clear(1usize << p.hash_log);
                self.hash_long.clear(1usize << p.chain_log);
            }
        }
        self.tables_ready = true;
    }

    pub(crate) fn block_size(&self) -> usize {
        MAX_BLOCK_SIZE.min(1usize << self.params.window_log)
    }

    pub(crate) fn buffered(&self) -> usize {
        self.window_buf.len() - self.block_start
    }

    pub(crate) fn dict(&self) -> Option<&Dictionary> {
        self.dict.as_ref()
    }

    pub(crate) fn take_input(&mut self, input: &[u8]) -> usize {
        let n = (self.block_size() - self.buffered()).min(input.len());
        let needed = self.window_buf.len() + n;
        if needed > self.window_buf.capacity() {
            let window = 1usize << self.params.window_log;
            let dict_len = self.dict.as_ref().map_or(0, |d| d.content().len());
            let most = (2 * window).max(dict_len + window) + self.block_size();
            let first = dict_len + self.block_size();
            let target = if needed <= first {
                (2 * self.window_buf.capacity()).min(first)
            } else {
                (2 * self.window_buf.capacity()).max(GROW_STEP).min(most)
            }
            .max(needed);
            self.window_buf
                .reserve_exact(target - self.window_buf.len());
        }
        self.window_buf.extend_from_slice(&input[..n]);
        if self.checksum {
            self.hasher.update(&input[..n]);
        }
        n
    }

    pub(crate) fn write_header(&self, out: &mut Vec<u8>) -> Result<(), CompressError> {
        write_frame_header_without_content_size(
            out,
            self.dict.as_ref().map(Dictionary::id),
            self.params.window_log,
            self.checksum,
        )
    }

    pub(crate) fn set_content_checksum(&mut self, enabled: bool) {
        self.checksum = enabled;
    }

    pub(crate) fn write_checksum(&self, out: &mut Vec<u8>) {
        if !self.checksum {
            return;
        }
        let checksum = (self.hasher.finish() & 0xFFFF_FFFF) as u32;
        out.extend_from_slice(&checksum.to_le_bytes());
    }

    pub(crate) fn encode_block(
        &mut self,
        last: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), CompressError> {
        self.encode_block_inner(last, None, out)
    }

    fn encode_block_inner(
        &mut self,
        last: bool,
        known_total_len: Option<usize>,
        out: &mut Vec<u8>,
    ) -> Result<(), CompressError> {
        if self.buffered() == 0 {
            if last {
                block_encoder::encode_raw_block(&[], true, out)?;
            }
            return Ok(());
        }

        let seed_dict = self.first_block && self.dict.is_some();
        let plen = self.block_start;
        let policy_len = known_total_len.unwrap_or(self.buffered());
        out.reserve(self.buffered() + 32);
        let written = out.len();
        let raw = {
            let chunk = &self.window_buf[plen..];
            !seed_dict && crate::skip_match_search(&self.params, policy_len, chunk)
        };
        if !raw && !self.tables_ready {
            self.ready_tables();
        }
        let chunk = &self.window_buf[plen..];

        if raw {
            block_encoder::encode_raw_block(chunk, last, out)?;
        } else {
            if seed_dict {
                match self.params.strategy {
                    Strategy::Fast => {
                        fast::prefill_hash_table(
                            &self.window_buf,
                            plen,
                            self.params.hash_log,
                            self.params.min_match,
                            &mut self.hash_table,
                        );
                    }
                    Strategy::DFast => {
                        dfast::prefill_hash_tables(
                            &self.window_buf,
                            plen,
                            self.params.hash_log,
                            self.params.chain_log,
                            self.params.min_match,
                            &mut self.hash_table,
                            &mut self.hash_long,
                        );
                    }
                    Strategy::Lazy | Strategy::Optimal => {
                        chain::prefill_chain_tables(
                            &self.window_buf,
                            plen,
                            self.params.hash_log,
                            &mut self.hash_table,
                            &mut self.hash_long,
                        );
                    }
                }
            }

            let block_params = self.skip.params(&self.params);
            match self.params.strategy {
                Strategy::Fast => {
                    fast::compress_fast_block(
                        &self.window_buf,
                        plen,
                        self.window_buf.len(),
                        &self.params,
                        &self.rep_offsets,
                        &mut self.hash_table,
                        &mut self.sequences,
                    );
                }
                Strategy::DFast => {
                    dfast::compress_dfast_block(
                        &self.window_buf,
                        plen,
                        self.window_buf.len(),
                        &block_params,
                        &self.rep_offsets,
                        &mut self.hash_table,
                        &mut self.hash_long,
                        &mut self.sequences,
                    );
                }
                Strategy::Lazy => {
                    chain::compress_lazy_block(
                        &self.window_buf,
                        plen,
                        self.window_buf.len(),
                        &self.params,
                        &self.rep_offsets,
                        &mut self.hash_table,
                        &mut self.hash_long,
                        &mut self.sequences,
                    );
                }
                Strategy::Optimal => {
                    chain::compress_optimal_block(
                        &self.window_buf,
                        plen,
                        self.window_buf.len(),
                        &self.params,
                        &self.rep_offsets,
                        &mut self.hash_table,
                        &mut self.hash_long,
                        &mut self.sequences,
                    );
                }
            }

            if self.params.force_raw_literals {
                block_encoder::encode_compressed_block_raw(
                    chunk,
                    &self.sequences,
                    &mut self.rep_offsets,
                    last,
                    out,
                    &mut self.workspace,
                )?;
            } else {
                block_encoder::encode_compressed_block(
                    chunk,
                    &self.sequences,
                    &mut self.rep_offsets,
                    last,
                    out,
                    &mut self.workspace,
                    strategy::block_policy(&self.params, policy_len),
                )?;
            }
        }

        self.skip.record(chunk.len(), out.len() - written);

        let window_size = 1usize << self.params.window_log;
        if self.window_buf.len() > window_size * 2 {
            let shift = self.window_buf.len() - window_size;
            if matches!(self.params.strategy, Strategy::Lazy | Strategy::Optimal) {
                chain::reduce_tables(&mut self.hash_table, &mut self.hash_long, shift);
            } else {
                reduce_hash_table(&mut self.hash_table, shift as u32);
                if !self.hash_long.is_empty() {
                    reduce_hash_table(&mut self.hash_long, shift as u32);
                }
            }
            self.window_buf.copy_within(shift.., 0);
            self.window_buf.truncate(window_size);
        }

        self.block_start = self.window_buf.len();
        self.first_block = false;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn has_dict_entropy(&self) -> bool {
        self.workspace.has_dict_entropy()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::{EndOp, PushEncoder};

    #[test]
    fn streaming_multi_block_with_dict_preserves_dict_entropy_across_frames() {
        let dict_bytes: Vec<u8> = (0..16_384).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let dict = Dictionary::raw(dict_bytes.clone());
        let mut enc = PushEncoder::with_dict(3, dict).unwrap();
        assert!(enc.has_dict_entropy());

        // Stream 300 KiB in small chunks (exceeding 128 KiB block_size -> multi-block streaming path)
        let payload: Vec<u8> = (0..300_000)
            .map(|i| dict_bytes[i % dict_bytes.len()] ^ ((i >> 15) as u8))
            .collect();
        let mut out = Vec::new();
        for chunk in payload.chunks(19_997) {
            enc.encode_to_vec(chunk, &mut out, EndOp::Continue).unwrap();
        }
        enc.encode_to_vec(&[], &mut out, EndOp::End).unwrap();
        assert!(!out.is_empty());
        // After end_frame -> reset(), dictionary entropy must still be armed for the next frame!
        assert!(enc.has_dict_entropy());

        // Follow immediately with a small one-pass frame and another streaming frame to test stale_params slot clearing.
        let mut out2 = Vec::new();
        enc.encode_to_vec(&payload[..512], &mut out2, EndOp::End)
            .unwrap();
        assert!(!out2.is_empty());
        assert!(enc.has_dict_entropy());
    }
}
