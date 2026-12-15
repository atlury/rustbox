#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::fast_vec::{Literals, SeqOut, open_block_at};
use crate::seq_table::SeqEntry;
use crate::sequences::ActiveSeqTables;
use zrip_core::error::DecompressError;

#[derive(Clone, Copy)]
pub(crate) struct SequenceOutputScope {
    pub(crate) output_base: usize,
    pub(crate) max_block_output: usize,
}

const MID_RELOAD_THRESHOLD: u32 = 64 - 7 - (9 + 9 + 8);
const WORD_BITS: usize = 57;

#[derive(Clone, Copy)]
struct SeqBits {
    left: usize,
}

#[derive(Clone, Copy)]
struct Word {
    container: u64,
    avail: usize,
    pos: usize,
}

impl SeqBits {
    #[inline]
    fn new(src: &[u8]) -> Option<Self> {
        let &last = src.last()?;
        if last == 0 {
            return None;
        }
        Some(Self {
            left: src.len() * 8 - (last.leading_zeros() as usize + 1),
        })
    }

    #[inline(always)]
    fn word(self, src: &[u8]) -> Word {
        let pos = if self.left < WORD_BITS {
            0
        } else {
            (self.left - WORD_BITS) >> 3
        };
        let pos = pos.min(src.len() - 8);
        let word = src[pos..pos + 8].try_into().unwrap_or([0; 8]);
        Word {
            container: u64::from_le_bytes(word),
            avail: self.left.wrapping_sub(pos * 8),
            pos,
        }
    }

    #[inline]
    fn is_exhausted(self) -> bool {
        self.left == 0
    }
}

impl Word {
    #[inline(always)]
    fn read(&mut self, count: u32) -> u32 {
        let start = self.avail.wrapping_sub(count as usize);
        self.avail = start;
        ((self.container >> (start & 63)) & ((1u64 << count) - 1)) as u32
    }

    #[inline(always)]
    fn bits(&self) -> SeqBits {
        SeqBits {
            left: (self.pos * 8).wrapping_add(self.avail),
        }
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_execute_sequences_room(
    data: &[u8],
    num_sequences: u32,
    tables: ActiveSeqTables<'_>,
    offsets: &mut [u32; 3],
    literals: Literals<'_>,
    output: &mut Vec<u8>,
    len: &mut usize,
    scope: SequenceOutputScope,
) -> Result<(), DecompressError> {
    if num_sequences == 0 {
        return Ok(());
    }
    let bits = SeqBits::new(data).ok_or(DecompressError::CorruptSequences)?;
    let state_bits = u32::from(tables.ll_accuracy)
        + u32::from(tables.of_accuracy)
        + u32::from(tables.ml_accuracy);
    if bits.left < state_bits as usize {
        return Err(DecompressError::InputExhausted);
    }
    let mut padded = [0u8; 8];
    let data = if data.len() < 8 {
        padded[..data.len()].copy_from_slice(data);
        &padded[..]
    } else {
        data
    };
    let mut vec = core::mem::take(output);
    let (base, op, end) = open_block_at(&mut vec, *len, scope.max_block_output, scope.output_base);
    let mut out = SeqOut::new(&mut vec[base..end], op);
    let result = run_sequences(bits, data, num_sequences, tables, offsets, literals, &mut out);
    let final_op = out.op();
    *len = base + final_op;
    *output = vec;
    result
}

struct SeqDecoder {
    ll_state: u32,
    of_state: u32,
    ml_state: u32,
    rep: [u32; 3],
}

impl SeqDecoder {
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn decode(
        &mut self,
        b: &mut SeqBits,
        data: &[u8],
        ll_tab: &[SeqEntry],
        ll_mask: usize,
        of_tab: &[SeqEntry],
        of_mask: usize,
        ml_tab: &[SeqEntry],
        ml_mask: usize,
        update: bool,
    ) -> (usize, usize, usize) {
        let mut w = b.word(data);
        let of_e = of_tab[(self.of_state as usize) & of_mask];
        let ml_e = ml_tab[(self.ml_state as usize) & ml_mask];
        let ll_e = ll_tab[(self.ll_state as usize) & ll_mask];
        let of_bits = of_e.extra_bits.get();
        let offset_value = of_e.baseline_value + w.read(of_bits);
        let ml_bits = ml_e.extra_bits.get();
        let match_length = ml_e.baseline_value + w.read(ml_bits);
        let ll_bits = ll_e.extra_bits.get();
        if ll_bits + ml_bits + of_bits > MID_RELOAD_THRESHOLD {
            w = w.bits().word(data);
        }
        let literal_length = ll_e.baseline_value + w.read(ll_bits);

        let [rep0, rep1, rep2] = self.rep;
        let offset = if offset_value > 3 {
            let offset = offset_value - 3;
            self.rep = [offset, rep0, rep1];
            offset
        } else {
            let rep_idx = offset_value - 1 + u32::from(literal_length == 0);
            let offset = match rep_idx {
                0 => rep0,
                1 => rep1,
                2 => rep2,
                _ => rep0.wrapping_sub(1),
            };
            self.rep = [
                offset,
                if rep_idx >= 1 { rep0 } else { rep1 },
                if rep_idx >= 2 { rep1 } else { rep2 },
            ];
            offset
        };

        if update {
            self.ll_state = u32::from(ll_e.base_line) + w.read(ll_e.num_bits.get());
            self.ml_state = u32::from(ml_e.base_line) + w.read(ml_e.num_bits.get());
            self.of_state = u32::from(of_e.base_line) + w.read(of_e.num_bits.get());
        }
        *b = w.bits();
        (literal_length as usize, match_length as usize, offset as usize)
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn run_sequences(
    bits: SeqBits,
    data: &[u8],
    num_sequences: u32,
    tables: ActiveSeqTables<'_>,
    offsets: &mut [u32; 3],
    literals: Literals<'_>,
    out: &mut SeqOut<'_>,
) -> Result<(), DecompressError> {
    if data.len() < 8 {
        return Err(DecompressError::CorruptSequences);
    }
    let (Some(ll_mask), Some(of_mask), Some(ml_mask)) = (
        tables.ll.len().checked_sub(1),
        tables.of.len().checked_sub(1),
        tables.ml.len().checked_sub(1),
    ) else {
        return Err(DecompressError::BadFseTable);
    };
    let ll_tab = &tables.ll[..=ll_mask];
    let of_tab = &tables.of[..=of_mask];
    let ml_tab = &tables.ml[..=ml_mask];

    let mut w = bits.word(data);
    let mut dec = SeqDecoder {
        ll_state: w.read(u32::from(tables.ll_accuracy)),
        of_state: w.read(u32::from(tables.of_accuracy)),
        ml_state: w.read(u32::from(tables.ml_accuracy)),
        rep: *offsets,
    };
    let mut b = w.bits();
    let mut lp = 0usize;
    for left in (0..num_sequences).rev() {
        let (ll, ml, offset) = dec.decode(
            &mut b,
            data,
            ll_tab,
            ll_mask,
            of_tab,
            of_mask,
            ml_tab,
            ml_mask,
            left != 0,
        );
        out.execute(literals, lp, ll, ml, offset)?;
        lp += ll;
    }

    if !b.is_exhausted() {
        return Err(DecompressError::CorruptSequences);
    }
    if lp < literals.len() {
        out.extend_literals(literals, lp, literals.len() - lp)?;
    }
    *offsets = dec.rep;
    Ok(())
}
