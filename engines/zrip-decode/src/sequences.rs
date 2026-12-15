#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
use alloc::boxed::Box;

use crate::BlockDecodeWorkspace;
use crate::seq_table::SeqTable;
use zrip_core::bitstream::reader::BitReader;
use zrip_core::error::DecompressError;
use zrip_core::fse::table_builder::parse_fse_table_description_into;
use zrip_core::fse::{
    FseSeqDecodeEntry, LL_BASELINE_TABLE, LL_BITS_TABLE, LL_DEFAULT_ACCURACY, LL_MAX_ACCURACY_LOG,
    ML_BASELINE_TABLE, ML_BITS_TABLE, ML_DEFAULT_ACCURACY, ML_MAX_ACCURACY_LOG,
    OF_DEFAULT_ACCURACY, OF_MAX_ACCURACY_LOG,
};
use zrip_core::hint::likely;

pub(crate) struct SequenceDecodeTables {
    pub(crate) ll_table: SeqTable,
    pub(crate) ll_accuracy: u8,
    pub(crate) ll_source: TableSource,
    pub(crate) ll_rows: OwnRows,
    pub(crate) of_table: SeqTable,
    pub(crate) of_accuracy: u8,
    pub(crate) of_source: TableSource,
    pub(crate) of_rows: OwnRows,
    pub(crate) ml_table: SeqTable,
    pub(crate) ml_accuracy: u8,
    pub(crate) ml_source: TableSource,
    pub(crate) ml_rows: OwnRows,
    pub(crate) ll_set: bool,
    pub(crate) of_set: bool,
    pub(crate) ml_set: bool,
}

impl Clone for SequenceDecodeTables {
    fn clone(&self) -> Self {
        let mut tables = Self::new_default();
        tables.clone_from(self);
        tables
    }

    fn clone_from(&mut self, source: &Self) {
        if source.ll_source == TableSource::Own {
            self.ll_rows = OwnRows::Other;
            self.ll_table.clone_from(&source.ll_table);
        }
        if source.of_source == TableSource::Own {
            self.of_rows = OwnRows::Other;
            self.of_table.clone_from(&source.of_table);
        }
        if source.ml_source == TableSource::Own {
            self.ml_rows = OwnRows::Other;
            self.ml_table.clone_from(&source.ml_table);
        }
        self.copy_modes(source);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TableSource {
    Predefined,
    Dict,
    Own,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnRows {
    Other,
    Predefined,
    Dict,
}

pub(crate) static PREDEFINED: SequenceDecodeTables = SequenceDecodeTables {
    ll_table: SeqTable::predefined_ll(),
    ll_accuracy: LL_DEFAULT_ACCURACY,
    ll_source: TableSource::Own,
    ll_rows: OwnRows::Other,
    of_table: SeqTable::predefined_of(),
    of_accuracy: OF_DEFAULT_ACCURACY,
    of_source: TableSource::Own,
    of_rows: OwnRows::Other,
    ml_table: SeqTable::predefined_ml(),
    ml_accuracy: ML_DEFAULT_ACCURACY,
    ml_source: TableSource::Own,
    ml_rows: OwnRows::Other,
    ll_set: true,
    of_set: true,
    ml_set: true,
};

impl SequenceDecodeTables {
    pub(crate) const fn new_default() -> Self {
        Self {
            ll_table: SeqTable::empty(0),
            ll_accuracy: LL_DEFAULT_ACCURACY,
            ll_source: TableSource::Predefined,
            ll_rows: OwnRows::Other,
            of_table: SeqTable::empty(0),
            of_accuracy: OF_DEFAULT_ACCURACY,
            of_source: TableSource::Predefined,
            of_rows: OwnRows::Other,
            ml_table: SeqTable::empty(0),
            ml_accuracy: ML_DEFAULT_ACCURACY,
            ml_source: TableSource::Predefined,
            ml_rows: OwnRows::Other,
            ll_set: false,
            of_set: false,
            ml_set: false,
        }
    }

    pub(crate) fn reset_default(&mut self) {
        self.ll_source = TableSource::Predefined;
        self.ll_accuracy = LL_DEFAULT_ACCURACY;
        self.ll_set = false;
        self.of_source = TableSource::Predefined;
        self.of_accuracy = OF_DEFAULT_ACCURACY;
        self.of_set = false;
        self.ml_source = TableSource::Predefined;
        self.ml_accuracy = ML_DEFAULT_ACCURACY;
        self.ml_set = false;
    }

    pub(crate) fn clear_repeat_flags(&mut self) {
        self.ll_set = false;
        self.of_set = false;
        self.ml_set = false;
    }

    pub(crate) fn copy_modes(&mut self, source: &Self) {
        self.ll_source = source.ll_source;
        self.ll_accuracy = source.ll_accuracy;
        self.ll_set = source.ll_set;
        self.of_source = source.of_source;
        self.of_accuracy = source.of_accuracy;
        self.of_set = source.of_set;
        self.ml_source = source.ml_source;
        self.ml_accuracy = source.ml_accuracy;
        self.ml_set = source.ml_set;
    }

    pub(crate) fn load_dict(&mut self, dict: &zrip_core::dict::Dictionary) {
        if let Some((t, l)) = dict.of_table() {
            self.of_rows = OwnRows::Other;
            self.of_table.load_of(t);
            self.of_accuracy = l;
            self.of_source = TableSource::Own;
            self.of_set = true;
        }
        if let Some((t, l)) = dict.ml_table() {
            self.ml_rows = OwnRows::Other;
            self.ml_table.load_ml(t);
            self.ml_accuracy = l;
            self.ml_source = TableSource::Own;
            self.ml_set = true;
        }
        if let Some((t, l)) = dict.ll_table() {
            self.ll_rows = OwnRows::Other;
            self.ll_table.load_ll(t);
            self.ll_accuracy = l;
            self.ll_source = TableSource::Own;
            self.ll_set = true;
        }
    }

    pub(crate) fn start_dict_frame(&mut self, dict: &Self) {
        let source = |own| {
            if own {
                TableSource::Dict
            } else {
                TableSource::Predefined
            }
        };
        self.ll_set = dict.ll_source == TableSource::Own;
        self.ll_source = source(self.ll_set);
        self.ll_accuracy = dict.ll_accuracy;
        self.of_set = dict.of_source == TableSource::Own;
        self.of_source = source(self.of_set);
        self.of_accuracy = dict.of_accuracy;
        self.ml_set = dict.ml_source == TableSource::Own;
        self.ml_source = source(self.ml_set);
        self.ml_accuracy = dict.ml_accuracy;
    }

    #[inline]
    pub(crate) fn for_block<'a>(&'a mut self, dict: Option<&'a Self>) -> &'a Self {
        use TableSource::{Dict, Predefined};
        let sources = [self.ll_source, self.of_source, self.ml_source];
        if sources == [Predefined; 3] {
            return &PREDEFINED;
        }
        if let Some(dict) = dict
            && sources == [Dict; 3]
        {
            return dict;
        }
        let dict = dict.map(|d| [&d.ll_table, &d.of_table, &d.ml_table]);
        fill_rows(
            &mut self.ll_table,
            &mut self.ll_rows,
            self.ll_source,
            &PREDEFINED.ll_table,
            dict.map(|d| d[0]),
        );
        fill_rows(
            &mut self.of_table,
            &mut self.of_rows,
            self.of_source,
            &PREDEFINED.of_table,
            dict.map(|d| d[1]),
        );
        fill_rows(
            &mut self.ml_table,
            &mut self.ml_rows,
            self.ml_source,
            &PREDEFINED.ml_table,
            dict.map(|d| d[2]),
        );
        self
    }
}

#[inline]
fn fill_rows(
    table: &mut SeqTable,
    rows: &mut OwnRows,
    source: TableSource,
    predefined: &SeqTable,
    dict: Option<&SeqTable>,
) {
    let (wanted, from) = match source {
        TableSource::Own => return,
        TableSource::Predefined => (OwnRows::Predefined, predefined),
        TableSource::Dict => (
            OwnRows::Dict,
            dict.expect("only a context with a dictionary reads its tables"),
        ),
    };
    if *rows != wanted {
        table.clone_from(from);
        *rows = wanted;
    }
}

pub(crate) fn parse_sequence_count(data: &[u8]) -> Result<(u32, usize), DecompressError> {
    if data.is_empty() {
        return Err(DecompressError::CorruptSequences);
    }

    let byte0 = data[0] as u32;
    if byte0 < 128 {
        Ok((byte0, 1))
    } else if byte0 < 255 {
        if data.len() < 2 {
            return Err(DecompressError::CorruptSequences);
        }
        let count = ((byte0 - 128) << 8) + data[1] as u32;
        Ok((count, 2))
    } else {
        if data.len() < 3 {
            return Err(DecompressError::CorruptSequences);
        }
        let count = (data[1] as u32) + ((data[2] as u32) << 8) + 0x7F00;
        Ok((count, 3))
    }
}

#[inline(always)]
pub(crate) fn compute_offset(
    offset_value: u32,
    literal_length: u32,
    offsets: &mut [u32; 3],
) -> u32 {
    if likely(offset_value > 3) {
        let offset = offset_value - 3;
        offsets[2] = offsets[1];
        offsets[1] = offsets[0];
        offsets[0] = offset;
        offset
    } else {
        let o0 = offsets[0];
        let o1 = offsets[1];
        let o2 = offsets[2];
        let ll0 = (literal_length == 0) as u32;
        let rep_idx = offset_value - 1 + ll0;
        let offset = if rep_idx < 3 {
            offsets[rep_idx as usize]
        } else {
            o0.wrapping_sub(1)
        };
        offsets[2] = if rep_idx >= 2 { o1 } else { o2 };
        offsets[1] = if rep_idx >= 1 { o0 } else { o1 };
        offsets[0] = offset;
        offset
    }
}

#[cfg_attr(
    all(
        feature = "std",
        feature = "simd",
        not(feature = "paranoid"),
        target_arch = "x86_64",
        not(target_feature = "avx2")
    ),
    inline(never)
)]
pub(crate) fn parse_sequence_tables_ws(
    data: &[u8],
    prev: &mut SequenceDecodeTables,
    ws: &mut BlockDecodeWorkspace,
) -> Result<usize, DecompressError> {
    simd_body!(parse_sequence_tables_ws_impl(data, prev, ws))
}

#[inline(always)]
fn parse_sequence_tables_ws_impl(
    data: &[u8],
    prev: &mut SequenceDecodeTables,
    ws: &mut BlockDecodeWorkspace,
) -> Result<usize, DecompressError> {
    if data.is_empty() {
        return Err(DecompressError::CorruptSequences);
    }

    let mode_byte = data[0];
    if mode_byte & 0x03 != 0 {
        return Err(DecompressError::CorruptSequences);
    }
    let ll_mode = (mode_byte >> 6) & 0x03;
    let of_mode = (mode_byte >> 4) & 0x03;
    let ml_mode = (mode_byte >> 2) & 0x03;
    let cacheable = ll_mode != 3 && of_mode != 3 && ml_mode != 3;
    if cacheable
        && let Some(cached) = &ws.seq_table_cache
        && data.len() >= ws.seq_table_header.len()
        && data[..ws.seq_table_header.len()] == ws.seq_table_header
    {
        if ws.seq_table_cache_tables_current {
            prev.copy_modes(cached);
        } else {
            prev.clone_from(cached.as_ref());
            ws.seq_table_cache_tables_current = true;
        }
        return Ok(ws.seq_table_header.len());
    }

    ws.seq_table_cache_tables_current = false;

    let mut reader = BitReader::new(&data[1..]);

    match ll_mode {
        0 => {
            prev.ll_source = TableSource::Predefined;
            prev.ll_accuracy = LL_DEFAULT_ACCURACY;
            prev.ll_set = true;
        }
        1 => {
            let sym = reader.read_bits(8)? as usize;
            if sym >= LL_BITS_TABLE.len() {
                return Err(DecompressError::CorruptSequences);
            }
            prev.ll_rows = OwnRows::Other;
            prev.ll_table.set_single(FseSeqDecodeEntry {
                base_line: 0,
                num_bits: 0,
                extra_bits: LL_BITS_TABLE[sym],
                baseline_value: LL_BASELINE_TABLE[sym],
            });
            prev.ll_accuracy = 0;
            prev.ll_source = TableSource::Own;
            prev.ll_set = true;
        }
        2 => {
            let acc = parse_fse_table_description_into(&mut reader, 35, &mut ws.fse_dist)?;
            if acc > LL_MAX_ACCURACY_LOG {
                return Err(DecompressError::BadFseTable);
            }
            prev.ll_rows = OwnRows::Other;
            prev.ll_table.build_ll(&ws.fse_dist, acc)?;
            prev.ll_accuracy = acc;
            prev.ll_source = TableSource::Own;
            prev.ll_set = true;
        }
        _ => {
            if !prev.ll_set {
                return Err(DecompressError::CorruptSequences);
            }
        }
    }

    match of_mode {
        0 => {
            prev.of_source = TableSource::Predefined;
            prev.of_accuracy = OF_DEFAULT_ACCURACY;
            prev.of_set = true;
        }
        1 => {
            let sym = reader.read_bits(8)? as u8;
            if sym > 31 {
                return Err(DecompressError::CorruptSequences);
            }
            prev.of_rows = OwnRows::Other;
            prev.of_table.set_single(FseSeqDecodeEntry {
                base_line: 0,
                num_bits: 0,
                extra_bits: sym,
                baseline_value: 1u32 << sym,
            });
            prev.of_accuracy = 0;
            prev.of_source = TableSource::Own;
            prev.of_set = true;
        }
        2 => {
            let acc = parse_fse_table_description_into(&mut reader, 31, &mut ws.fse_dist)?;
            if acc > OF_MAX_ACCURACY_LOG {
                return Err(DecompressError::BadFseTable);
            }
            prev.of_rows = OwnRows::Other;
            prev.of_table.build_of(&ws.fse_dist, acc)?;
            prev.of_accuracy = acc;
            prev.of_source = TableSource::Own;
            prev.of_set = true;
        }
        _ => {
            if !prev.of_set {
                return Err(DecompressError::CorruptSequences);
            }
        }
    }

    match ml_mode {
        0 => {
            prev.ml_source = TableSource::Predefined;
            prev.ml_accuracy = ML_DEFAULT_ACCURACY;
            prev.ml_set = true;
        }
        1 => {
            let sym = reader.read_bits(8)? as usize;
            if sym >= ML_BITS_TABLE.len() {
                return Err(DecompressError::CorruptSequences);
            }
            prev.ml_rows = OwnRows::Other;
            prev.ml_table.set_single(FseSeqDecodeEntry {
                base_line: 0,
                num_bits: 0,
                extra_bits: ML_BITS_TABLE[sym],
                baseline_value: ML_BASELINE_TABLE[sym],
            });
            prev.ml_accuracy = 0;
            prev.ml_source = TableSource::Own;
            prev.ml_set = true;
        }
        2 => {
            let acc = parse_fse_table_description_into(&mut reader, 52, &mut ws.fse_dist)?;
            if acc > ML_MAX_ACCURACY_LOG {
                return Err(DecompressError::BadFseTable);
            }
            prev.ml_rows = OwnRows::Other;
            prev.ml_table.build_ml(&ws.fse_dist, acc)?;
            prev.ml_accuracy = acc;
            prev.ml_source = TableSource::Own;
            prev.ml_set = true;
        }
        _ => {
            if !prev.ml_set {
                return Err(DecompressError::CorruptSequences);
            }
        }
    }

    let consumed = 1 + reader.bytes_consumed();
    if cacheable {
        ws.seq_table_header.clear();
        ws.seq_table_header.extend_from_slice(&data[..consumed]);
        match &mut ws.seq_table_cache {
            Some(cache) => cache.as_mut().clone_from(prev),
            None => new_table_cache(
                &mut ws.seq_table_cache,
                &mut ws.seq_table_cache_wanted,
                prev,
            ),
        }
        ws.seq_table_cache_tables_current = true;
    }

    Ok(consumed)
}

#[cold]
#[inline(never)]
fn new_table_cache(
    cache: &mut Option<Box<SequenceDecodeTables>>,
    wanted: &mut bool,
    tables: &SequenceDecodeTables,
) {
    if *wanted {
        *cache = Some(Box::new(tables.clone()));
    } else {
        *wanted = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_cache_is_allocated_from_the_second_description() {
        let mut ws = BlockDecodeWorkspace::new();
        let mut tables = SequenceDecodeTables::new_default();
        // RLE literal lengths (code 3), predefined offsets and match lengths.
        let description = [0x40, 3];

        assert_eq!(
            parse_sequence_tables_ws(&description, &mut tables, &mut ws),
            Ok(2)
        );
        assert!(ws.seq_table_cache.is_none());
        assert_eq!(tables.ll_accuracy, 0);

        tables = SequenceDecodeTables::new_default();
        assert_eq!(
            parse_sequence_tables_ws(&description, &mut tables, &mut ws),
            Ok(2)
        );
        assert!(ws.seq_table_cache.is_some());
        assert_eq!(ws.seq_table_header, description);

        // A hit restores the cached tables into replaced ones.
        tables = SequenceDecodeTables::new_default();
        ws.seq_tables_replaced();
        assert_eq!(
            parse_sequence_tables_ws(&description, &mut tables, &mut ws),
            Ok(2)
        );
        assert_eq!(tables.ll_accuracy, 0);
        assert_eq!(tables.ll_table.get(0).baseline_value, LL_BASELINE_TABLE[3]);
        assert!(tables.ll_set && tables.of_set && tables.ml_set);
    }
}
