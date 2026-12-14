//! zstd (RFC 8878) push (sans-io) decoder for zrip.
#![allow(dead_code)]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(feature = "nightly", feature(optimize_attribute))]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

macro_rules! simd_body {
    ($body:expr) => {
        $body
    };
}

pub(crate) mod exec;
pub(crate) mod fast_vec;
#[cfg(feature = "alloc")]
pub(crate) mod frame_state;
pub(crate) mod literals;
#[cfg(feature = "alloc")]
pub mod push;
pub(crate) mod seq_table;
pub(crate) mod sequences;

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::exec::{
    SequenceOutputScope, decode_execute_sequences_room, decode_execute_single_sequence,
};
use crate::fast_vec::Literals;
use crate::sequences::SequenceDecodeTables;
use zrip_core::error::DecompressError;
use zrip_core::huffman::HuffmanDecodeEntry;

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct BlockDecodeWorkspace {
    pub literal_buf: Vec<u8>,
    pub huf_table: Vec<HuffmanDecodeEntry>,
    pub huf_table_log: u8,
    pub huf_pairs: Vec<u32>,
    pub huf_pairs_valid: bool,
    pub huf_rows: Vec<u16>,
    pub huf_rows_valid: bool,
    pub huf_valid: bool,
    pub huf_all_weights: Vec<u8>,
    pub huf_weights: Vec<u8>,
    pub huf_last_weights: Vec<u8>,
    pub huf_last_weights_valid: bool,
    pub huf_last_header: Vec<u8>,
    pub huf_last_header_valid: bool,
    pub fse_dist: Vec<i16>,
    pub fse_build_buf: Vec<zrip_core::fse::FseDecodeEntry>,
    pub seq_tables: Option<Box<SequenceDecodeTables>>,
    pub seq_table_header: Vec<u8>,
    pub seq_table_cache: Option<Box<SequenceDecodeTables>>,
    pub seq_table_cache_tables_current: bool,
    pub seq_table_cache_wanted: bool,
    pub cached_dict_tables: Option<Box<SequenceDecodeTables>>,
    pub cached_dict_rep: [u32; 3],
    pub cached_dict_huf: Option<(Vec<HuffmanDecodeEntry>, u8)>,
    pub huf_is_dict: bool,
}

impl BlockDecodeWorkspace {
    pub(crate) fn new() -> Self {
        Self {
            literal_buf: Vec::new(),
            huf_table: Vec::new(),
            huf_table_log: 0,
            huf_pairs: Vec::new(),
            huf_pairs_valid: false,
            huf_rows: Vec::new(),
            huf_rows_valid: false,
            huf_valid: false,
            huf_all_weights: Vec::new(),
            huf_weights: Vec::new(),
            huf_last_weights: Vec::new(),
            huf_last_weights_valid: false,
            huf_last_header: Vec::new(),
            huf_last_header_valid: false,
            fse_dist: Vec::new(),
            fse_build_buf: Vec::new(),
            seq_tables: None,
            seq_table_header: Vec::new(),
            seq_table_cache: None,
            seq_table_cache_tables_current: false,
            seq_table_cache_wanted: false,
            cached_dict_tables: None,
            cached_dict_rep: [1, 4, 8],
            cached_dict_huf: None,
            huf_is_dict: false,
        }
    }

    pub(crate) fn reset_huffman_state(&mut self) {
        self.huf_valid = false;
    }

    pub(crate) fn huffman_table_replaced(&mut self) {
        self.huf_is_dict = false;
        self.huf_pairs_valid = false;
        self.huf_rows_valid = false;
        self.huf_last_weights_valid = false;
        self.huf_last_header_valid = false;
    }

    pub(crate) fn seq_tables_replaced(&mut self) {
        self.seq_table_cache_tables_current = false;
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn cache_dict(&mut self, dict: &zrip_core::dict::Dictionary) {
        let mut st = Box::new(SequenceDecodeTables::new_default());
        st.load_dict(dict);
        self.cached_dict_tables = Some(st);
        self.cached_dict_rep = *dict.rep_offsets();
        if let Some((t, l)) = dict.huf_table() {
            self.cached_dict_huf = Some((t.to_vec(), l));
        }
    }
}

#[inline]
pub(crate) fn initial_huffman_state(
    ws: &mut BlockDecodeWorkspace,
    dict: Option<&zrip_core::dict::Dictionary>,
) {
    ws.reset_huffman_state();
    if let Some((ref t, l)) = ws.cached_dict_huf {
        if !ws.huf_is_dict {
            ws.huf_table.clear();
            ws.huf_table.extend_from_slice(t);
            ws.huffman_table_replaced();
            ws.huf_is_dict = true;
        }
        ws.huf_table_log = l;
        ws.huf_valid = true;
    } else if let Some(d) = dict
        && let Some((t, l)) = d.huf_table()
    {
        ws.huf_table.clear();
        ws.huf_table.extend_from_slice(t);
        ws.huf_table_log = l;
        ws.huf_valid = true;
        ws.huffman_table_replaced();
    }
}

pub(crate) fn initial_sequence_state(
    tables: &mut SequenceDecodeTables,
    ws: &mut BlockDecodeWorkspace,
    dict: Option<&zrip_core::dict::Dictionary>,
) -> [u32; 3] {
    if let Some(ref cached) = ws.cached_dict_tables {
        tables.start_dict_frame(cached);
        ws.cached_dict_rep
    } else if let Some(d) = dict {
        tables.reset_default();
        ws.seq_tables_replaced();
        tables.load_dict(d);
        *d.rep_offsets()
    } else {
        tables.clear_repeat_flags();
        [1u32, 4, 8]
    }
}

pub(crate) const ROOM_PER_SEQUENCE_BYTE: usize = 64;

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_sequences_dispatch_room(
    seq_data: &[u8],
    num_sequences: u32,
    seq_tables: &SequenceDecodeTables,
    rep_offsets: &mut [u32; 3],
    literals: Literals<'_>,
    output: &mut Vec<u8>,
    len: &mut usize,
    scope: SequenceOutputScope<'_>,
) -> Result<(), DecompressError> {
    if num_sequences == 1 && *len == output.len() {
        let result = if scope.history.is_empty() {
            decode_execute_single_sequence::<false>(
                seq_data,
                seq_tables,
                rep_offsets,
                literals.as_slice(),
                output,
                scope,
            )
        } else {
            decode_execute_single_sequence::<true>(
                seq_data,
                seq_tables,
                rep_offsets,
                literals.as_slice(),
                output,
                scope,
            )
        };
        *len = output.len();
        return result;
    }
    if scope.history.is_empty() {
        decode_execute_sequences_room::<false>(
            seq_data,
            num_sequences,
            seq_tables,
            rep_offsets,
            literals,
            output,
            len,
            scope,
        )
    } else {
        decode_execute_sequences_room::<true>(
            seq_data,
            num_sequences,
            seq_tables,
            rep_offsets,
            literals,
            output,
            len,
            scope,
        )
    }
}
