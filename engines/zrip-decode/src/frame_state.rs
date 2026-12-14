#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::BlockDecodeWorkspace;
use crate::decode_sequences_dispatch_room;
use crate::exec::SequenceOutputScope;
use crate::fast_vec::WILDCOPY_OVERLENGTH;
use crate::literals::decode_literals_ws;
use crate::sequences::{SequenceDecodeTables, parse_sequence_count, parse_sequence_tables_ws};
use zrip_core::block::{BlockHeader, BlockType};
use zrip_core::dict::Dictionary;
use zrip_core::error::DecompressError;
use zrip_core::frame::header::parse_frame_header;
use zrip_core::frame::{MAX_BLOCK_SIZE, MAX_WINDOW_SIZE};
use zrip_core::xxhash::Xxh64State;

pub(crate) const FRAME_PREFIX_SIZE: usize = 5;
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) const MAX_FRAME_HEADER_SIZE: usize = 18;
pub(crate) const BLOCK_HEADER_SIZE: usize = 3;
pub(crate) const CHECKSUM_SIZE: usize = 4;
pub(crate) const SKIPPABLE_HEADER_SIZE: usize = 8;
const HEADER_RESERVE: usize = 8 << 20;

pub(crate) fn is_skippable_magic(magic: u32) -> bool {
    (magic & 0xFFFF_FFF0) == 0x184D_2A50
}

pub(crate) fn frame_header_size(prefix: &[u8]) -> usize {
    let descriptor = prefix[4];
    let single_segment = (descriptor & 0x20) != 0;
    let dict_id_size = [0, 1, 2, 4][usize::from(descriptor & 0x03)];
    let fcs_size = match descriptor >> 6 {
        0 if single_segment => 1,
        0 => 0,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    FRAME_PREFIX_SIZE + usize::from(!single_segment) + dict_id_size + fcs_size
}

fn append(history: &mut Vec<u8>, len: &mut usize, data: &[u8]) {
    let start = *len;
    let (over, past) = data.split_at(data.len().min(history.len() - start));
    history[start..start + over.len()].copy_from_slice(over);
    history.extend_from_slice(past);
    *len += data.len();
}

pub(crate) enum AfterBlock {
    Block,
    Checksum,
    FrameEnd,
}

pub(crate) struct FrameState {
    ws: BlockDecodeWorkspace,
    seq_tables: Box<SequenceDecodeTables>,
    rep_offsets: [u32; 3],
    hasher: Option<Xxh64State>,
    max_output: usize,
    max_window: Option<u64>,
    bytes_output: u64,
    frame_content_size: Option<u64>,
    frame_bytes: u64,
    dict: Option<Dictionary>,
    dict_frame_started: bool,
    history: Vec<u8>,
    history_len: usize,
    block_start: usize,
    window_size: usize,
    full_room: bool,
}

impl FrameState {
    pub(crate) fn new(dict: Option<Dictionary>, max_output: usize) -> Box<Self> {
        Box::new(Self {
            ws: BlockDecodeWorkspace::new(),
            seq_tables: Box::new(SequenceDecodeTables::new_default()),
            rep_offsets: [1, 4, 8],
            hasher: None,
            max_output,
            max_window: None,
            bytes_output: 0,
            frame_content_size: None,
            frame_bytes: 0,
            dict,
            dict_frame_started: false,
            history: Vec::new(),
            history_len: 0,
            block_start: 0,
            window_size: 0,
            full_room: false,
        })
    }

    pub(crate) fn set_max_window(&mut self, bytes: u64) {
        self.max_window = Some(bytes);
    }

    pub(crate) fn reset(&mut self) {
        self.rep_offsets = [1, 4, 8];
        self.seq_tables.clear_repeat_flags();
        self.ws.reset_huffman_state();
        self.hasher = None;
        self.bytes_output = 0;
        self.frame_content_size = None;
        self.frame_bytes = 0;
        self.history_len = 0;
        self.block_start = 0;
        self.window_size = 0;
        self.full_room = false;
    }

    pub(crate) fn block(&self) -> &[u8] {
        &self.history[self.block_start..self.history_len]
    }

    pub(crate) fn begin_frame(&mut self, header: &[u8]) -> Result<(), DecompressError> {
        let header = parse_frame_header(header)?;

        if let Some(frame_dict_id) = header.dict_id {
            match &self.dict {
                Some(d) if d.id() == frame_dict_id => {}
                Some(d) => {
                    return Err(DecompressError::DictMismatch {
                        expected: frame_dict_id,
                        got: d.id(),
                    });
                }
                None => return Err(DecompressError::DictRequired),
            }
        }

        let too_large = |max| DecompressError::WindowTooLarge {
            requested: header.window_size,
            max,
        };
        let window_size = match self.max_window {
            Some(max) if header.window_size > max => return Err(too_large(max)),
            Some(_) => {
                usize::try_from(header.window_size).map_err(|_| too_large(usize::MAX as u64))?
            }
            None if header.window_size > MAX_WINDOW_SIZE => {
                return Err(too_large(MAX_WINDOW_SIZE));
            }
            None => header.window_size as usize,
        };

        self.window_size = window_size;
        self.history_len = 0;
        self.frame_content_size = header.frame_content_size;
        self.frame_bytes = 0;
        self.hasher = header.content_checksum.then(|| Xxh64State::new(0));

        if let Some(ref d) = self.dict {
            append(&mut self.history, &mut self.history_len, d.content());
            if self.ws.cached_dict_tables.is_none() {
                if self.dict_frame_started {
                    self.ws.cache_dict(d);
                }
                self.dict_frame_started = true;
            }
        }
        self.rep_offsets =
            crate::initial_sequence_state(&mut self.seq_tables, &mut self.ws, self.dict.as_ref());
        crate::initial_huffman_state(&mut self.ws, self.dict.as_ref());
        self.block_start = self.history_len;

        if let Some(fcs) = self.frame_content_size {
            let left = (self.max_output as u64).saturating_sub(self.bytes_output);
            let fcs = usize::try_from(fcs.min(left)).unwrap_or(usize::MAX);
            let room = fcs
                .min(HEADER_RESERVE)
                .min(self.most_history() - self.history_len)
                + WILDCOPY_OVERLENGTH;
            let target = self.history_len + room;
            self.history
                .reserve_exact(target.saturating_sub(self.history.len()));
        }
        Ok(())
    }

    pub(crate) fn check_block_header(&self, header: BlockHeader) -> Result<(), DecompressError> {
        let size = header.block_size as usize;
        let rle = header.block_type == BlockType::Rle;
        let max = self.block_size_max();
        if size.max(usize::from(rle)) > max {
            return Err(DecompressError::BlockTooLarge);
        }
        Ok(())
    }

    fn block_size_max(&self) -> usize {
        self.window_size.min(MAX_BLOCK_SIZE)
    }

    fn max_block(&self) -> usize {
        let max = self.block_size_max();
        match self.frame_content_size {
            Some(fcs) => fcs.saturating_sub(self.frame_bytes).min(max as u64) as usize,
            None => max,
        }
    }

    fn most_history(&self) -> usize {
        let dict_len = self.dict.as_ref().map_or(0, |d| d.content().len());
        (2 * self.window_size).max(dict_len + self.window_size)
            + self.block_size_max()
            + WILDCOPY_OVERLENGTH
    }

    pub(crate) fn start_block(&mut self, room: usize) {
        let window = self.window_size;
        if self.frame_bytes >= window as u64 && self.history_len > 2 * window {
            let start = self.history_len - window;
            self.history.copy_within(start..self.history_len, 0);
            self.history_len = window;
        }
        self.block_start = self.history_len;
        self.reserve_block(room);
    }

    fn reserve_block(&mut self, room: usize) {
        let needed = self.block_start + room + WILDCOPY_OVERLENGTH;
        if needed > self.history.capacity() {
            let doubled = 2 * self.history.capacity();
            let target = match self.frame_content_size {
                Some(fcs) => {
                    let left = (self.max_output as u64).saturating_sub(self.bytes_output);
                    let rest = fcs.saturating_sub(self.frame_bytes).min(left);
                    let rest = usize::try_from(rest).unwrap_or(usize::MAX);
                    let most = self.most_history().min(
                        self.block_start
                            .saturating_add(rest)
                            .saturating_add(WILDCOPY_OVERLENGTH),
                    );
                    if self.history.capacity() >= HEADER_RESERVE {
                        most
                    } else {
                        doubled.min(most)
                    }
                }
                None => doubled.min(self.most_history()),
            };
            self.history
                .reserve_exact(target.max(needed).saturating_sub(self.history.len()));
        }
    }

    pub(crate) fn extend_block(&mut self, data: &[u8]) {
        append(&mut self.history, &mut self.history_len, data);
    }

    fn grow(&mut self, size: usize) -> &mut [u8] {
        let start = self.history_len;
        let end = start + size;
        if self.history.len() < end {
            self.history.resize(end, 0);
        }
        self.history_len = end;
        &mut self.history[start..end]
    }

    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    pub(crate) fn raw_block(&mut self, size: usize) -> &mut [u8] {
        self.grow(size)
    }

    pub(crate) fn rle_block(&mut self, byte: u8, size: usize) {
        self.grow(size).fill(byte);
    }

    pub(crate) fn discard_block(&mut self) {
        self.history_len = self.block_start;
    }

    pub(crate) fn decode_compressed(&mut self, block_data: &[u8]) -> Result<(), DecompressError> {
        let result = self.decode_compressed_inner(block_data);
        if result.is_err() {
            self.discard_block();
        }
        result
    }

    fn decode_compressed_inner(&mut self, block_data: &[u8]) -> Result<(), DecompressError> {
        let output_base = if self.frame_bytes >= self.window_size as u64 {
            self.block_start.saturating_sub(self.window_size)
        } else {
            0
        };
        let max_block = self.max_block();

        let block_size_max = self.block_size_max();
        let (lit_consumed, lits_at) = decode_literals_ws(block_data, &mut self.ws, block_size_max)?;
        let remaining = &block_data[lit_consumed..];

        let (num_sequences, seq_count_size) = parse_sequence_count(remaining)?;
        if num_sequences == 0 {
            if remaining.len() != seq_count_size {
                return Err(DecompressError::CorruptSequences);
            }
            self.reserve_block(lits_at.len());
            let lits = lits_at.resolve(block_data, &self.ws.literal_buf);
            append(&mut self.history, &mut self.history_len, lits.as_slice());
            return Ok(());
        }

        let table_data = &remaining[seq_count_size..];
        let tables_consumed =
            parse_sequence_tables_ws(table_data, &mut self.seq_tables, &mut self.ws)?;
        let seq_data = &table_data[tables_consumed..];

        let left = self
            .history
            .len()
            .saturating_sub(self.block_start + WILDCOPY_OVERLENGTH);
        let first_rep_offsets = self.rep_offsets;
        let mut max_block_output = if self.full_room {
            max_block
        } else {
            seq_data
                .len()
                .saturating_mul(crate::ROOM_PER_SEQUENCE_BYTE)
                .saturating_add(lits_at.len())
                .max(left)
                .min(max_block)
        };
        loop {
            self.reserve_block(max_block_output);
            let scope = SequenceOutputScope {
                output_base,
                max_block_output,
            };
            let result = decode_sequences_dispatch_room(
                seq_data,
                num_sequences,
                self.seq_tables
                    .for_block(self.ws.cached_dict_tables.as_deref()),
                &mut self.rep_offsets,
                lits_at.resolve(block_data, &self.ws.literal_buf),
                &mut self.history,
                &mut self.history_len,
                scope,
            );
            match result {
                Err(DecompressError::BlockTooLarge) if max_block_output < max_block => {
                    self.history_len = self.block_start;
                    self.rep_offsets = first_rep_offsets;
                    self.full_room = true;
                    max_block_output = max_block;
                }
                result => break result?,
            }
        }
        if self.history_len - self.block_start > self.block_size_max() {
            return Err(DecompressError::BlockTooLarge);
        }
        Ok(())
    }

    pub(crate) fn end_block(&mut self, last: bool) -> Result<AfterBlock, DecompressError> {
        let result = self.account_block(last);
        if result.is_err() {
            self.discard_block();
        }
        result
    }

    fn account_block(&mut self, last: bool) -> Result<AfterBlock, DecompressError> {
        let block = &self.history[self.block_start..self.history_len];
        if block.len() > self.block_size_max() {
            return Err(DecompressError::BlockTooLarge);
        }
        if let Some(ref mut hasher) = self.hasher {
            hasher.update(block);
        }
        self.bytes_output += block.len() as u64;
        self.frame_bytes += block.len() as u64;
        if self.bytes_output > self.max_output as u64 {
            return Err(DecompressError::OutputTooSmall);
        }
        if let Some(fcs) = self.frame_content_size {
            let written = self.frame_bytes;
            if written > fcs || last && written != fcs {
                return Err(DecompressError::FrameSizeMismatch);
            }
        }
        if !last {
            return Ok(AfterBlock::Block);
        }
        Ok(if self.hasher.is_some() {
            AfterBlock::Checksum
        } else {
            AfterBlock::FrameEnd
        })
    }

    pub(crate) fn verify_checksum(&self, stored: &[u8]) -> Result<(), DecompressError> {
        let stored = u32::from_le_bytes([stored[0], stored[1], stored[2], stored[3]]);
        if let Some(ref hasher) = self.hasher {
            let got = (hasher.finish() & 0xFFFF_FFFF) as u32;
            if got != stored {
                return Err(DecompressError::ChecksumMismatch {
                    expected: stored,
                    got,
                });
            }
        }
        Ok(())
    }
}
