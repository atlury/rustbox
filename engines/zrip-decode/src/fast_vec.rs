#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use zrip_core::error::DecompressError;
use zrip_core::hint::{likely, unlikely};

pub(crate) const WILDCOPY_OVERLENGTH: usize = 64;
pub(crate) const LITERAL_OVERREAD: usize = 32;

const SPREAD_ADD: [usize; 8] = [0, 1, 2, 1, 4, 4, 4, 4];
const SPREAD_SUB: [usize; 8] = [8, 8, 8, 7, 8, 9, 10, 11];

#[derive(Clone, Copy, Debug)]
pub(crate) struct Literals<'a> {
    fast: &'a [u8],
    len: usize,
}

impl<'a> Literals<'a> {
    pub(crate) fn new(bytes: &'a [u8], len: usize) -> Self {
        let len = len.min(bytes.len());
        Self {
            fast: &bytes[..(len + LITERAL_OVERREAD).min(bytes.len())],
            len,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn as_slice(&self) -> &'a [u8] {
        &self.fast[..self.len]
    }
}

pub(crate) struct SeqOut<'a> {
    buf: &'a mut [u8],
    op: usize,
}

#[inline(always)]
pub(crate) fn open_block_at(
    vec: &mut Vec<u8>,
    start: usize,
    max_block: usize,
    frame_start: usize,
) -> (usize, usize, usize) {
    let frame_start = frame_start.min(start);
    let end = start + max_block + WILDCOPY_OVERLENGTH;
    if vec.len() < end {
        vec.resize(end, 0);
    }
    (frame_start, start - frame_start, end)
}

impl<'a> SeqOut<'a> {
    #[inline(always)]
    pub(crate) fn new(buf: &'a mut [u8], op: usize) -> Self {
        Self { buf, op }
    }

    #[inline(always)]
    pub(crate) fn op(&self) -> usize {
        self.op
    }

    #[inline(always)]
    pub(crate) fn execute(
        &mut self,
        lits: Literals<'_>,
        lp: usize,
        ll: usize,
        ml: usize,
        offset: usize,
    ) -> Result<(), DecompressError> {
        let op = self.op;
        let lit_end = op.saturating_add(ll);
        let match_end = lit_end.saturating_add(ml);
        if unlikely(match_end.saturating_add(WILDCOPY_OVERLENGTH) > self.buf.len()) {
            return Err(DecompressError::BlockTooLarge);
        }
        match lit_end.checked_sub(offset) {
            Some(src) if likely(lp + ll + LITERAL_OVERREAD <= lits.fast.len() && offset != 0) => {
                wild_literals(self.buf, op, lits.fast, lp, ll);
                wild_match(self.buf, lit_end, src, offset, ml);
                self.op = match_end;
                Ok(())
            }
            _ => {
                self.op = execute_cold(self.buf, op, lits.as_slice(), lp, ll, ml, offset)?;
                Ok(())
            }
        }
    }

    #[inline(always)]
    pub(crate) fn extend_literals(
        &mut self,
        lits: Literals<'_>,
        lp: usize,
        len: usize,
    ) -> Result<(), DecompressError> {
        let lits = lits.as_slice();
        if unlikely(lp > lits.len() || len > lits.len() - lp) {
            return Err(DecompressError::CorruptLiterals);
        }
        let limit = self.buf.len() - WILDCOPY_OVERLENGTH;
        if unlikely(len > limit - self.op) {
            return Err(DecompressError::BlockTooLarge);
        }
        self.buf[self.op..self.op + len].copy_from_slice(&lits[lp..lp + len]);
        self.op += len;
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn execute_cold(
    buf: &mut [u8],
    op: usize,
    lits: &[u8],
    lp: usize,
    ll: usize,
    ml: usize,
    offset: usize,
) -> Result<usize, DecompressError> {
    if lp > lits.len() || ll > lits.len() - lp {
        return Err(DecompressError::CorruptLiterals);
    }
    buf[op..op + ll].copy_from_slice(&lits[lp..lp + ll]);
    let lit_end = op + ll;
    if offset == 0 || offset > lit_end {
        return Err(DecompressError::InvalidOffset);
    }
    if ml > 0 {
        wild_match(buf, lit_end, lit_end - offset, offset, ml);
    }
    Ok(lit_end + ml)
}

#[inline(always)]
fn wild_literals(out: &mut [u8], at: usize, lits: &[u8], lp: usize, len: usize) {
    out[at..at + 32].copy_from_slice(&lits[lp..lp + 32]);
    let mut i = 32;
    while i < len {
        out[at + i..at + i + 32].copy_from_slice(&lits[lp + i..lp + i + 32]);
        i += 32;
    }
}

#[inline(always)]
fn chunk<const N: usize>(out: &mut [u8], src: usize, dst: usize) {
    let mut value = [0u8; N];
    value.copy_from_slice(&out[src..src + N]);
    out[dst..dst + N].copy_from_slice(&value);
}

#[inline(always)]
fn wild_match(out: &mut [u8], at: usize, mut src: usize, offset: usize, len: usize) {
    if offset >= 32 {
        chunk::<32>(out, src, at);
        let mut i = 32;
        while i < len {
            chunk::<32>(out, src + i, at + i);
            i += 32;
        }
    } else if offset >= 16 {
        chunk::<16>(out, src, at);
        let mut i = 16;
        while i < len {
            chunk::<16>(out, src + i, at + i);
            i += 16;
        }
    } else {
        if offset < 8 {
            for k in 0..4 {
                out[at + k] = out[src + k];
            }
            src += SPREAD_ADD[offset];
            chunk::<4>(out, src, at + 4);
            src = src + 8 - SPREAD_SUB[offset];
        } else {
            chunk::<8>(out, src, at);
            src += 8;
        }
        let mut i = 8;
        while i < len {
            chunk::<8>(out, src, at + i);
            src += 8;
            i += 8;
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use super::*;

    #[test]
    fn open_block_at_zeroes_only_new_room() {
        let mut v = vec![7u8; 100];
        let (base, op, end) = open_block_at(&mut v, 40, 80, 10);
        assert_eq!((base, op, end), (10, 30, 120 + WILDCOPY_OVERLENGTH));
        assert_eq!(v.len(), end);
        assert!(v[..100].iter().all(|&b| b == 7));
        assert!(v[100..].iter().all(|&b| b == 0));

        // Room that already reaches past the block is kept as it is.
        v.fill(9);
        let (base, op, end) = open_block_at(&mut v, 4, 16, 8);
        assert_eq!((base, op, end), (4, 0, 20 + WILDCOPY_OVERLENGTH));
        assert_eq!(v.len(), 120 + WILDCOPY_OVERLENGTH);
        assert!(v.iter().all(|&b| b == 9));
    }

    fn expected_match(seed: &[u8], offset: usize, len: usize) -> Vec<u8> {
        let mut expected = seed.to_vec();
        let start = expected.len() - offset;
        for i in 0..len {
            expected.push(expected[start + i % offset]);
        }
        expected
    }

    #[test]
    fn overlapping_sequences_match_periodic_copy() {
        let mut data = vec![0u8; 128 + 256 + WILDCOPY_OVERLENGTH];
        for offset in 1..=128 {
            let seed: Vec<_> = (0..offset).map(|i| (i * 37) as u8).collect();
            let expected = expected_match(&seed, offset, 256);
            for len in 1..=256 {
                for tail in [0, LITERAL_OVERREAD] {
                    let mut source = seed.clone();
                    source.resize(offset + tail, 0);
                    data.fill(0);
                    let mut out = SeqOut::new(&mut data, 0);
                    out.execute(Literals::new(&source, offset), 0, offset, len, offset).unwrap();
                    assert_eq!(out.op(), offset + len);
                    assert_eq!(&data[..offset + len], &expected[..offset + len]);
                }
            }
        }
    }

    #[test]
    fn sequence_and_literal_limits() {
        let mut data = [0u8; 8 + WILDCOPY_OVERLENGTH];
        let mut out = SeqOut::new(&mut data, 0);
        let src = Literals::new(b"abcdef", 6);
        assert_eq!(out.extend_literals(src, 3, 4), Err(DecompressError::CorruptLiterals));
        out.extend_literals(src, 2, 4).unwrap();
        for offset in [0, 5, 100] {
            assert_eq!(out.execute(src, 0, 0, 4, offset), Err(DecompressError::InvalidOffset));
        }
        assert_eq!(out.execute(src, 0, 1, 4, 2), Err(DecompressError::BlockTooLarge));
        out.execute(src, 0, 0, 4, 2).unwrap();
        assert_eq!(out.extend_literals(src, 0, 1), Err(DecompressError::BlockTooLarge));
        assert_eq!(&data[..8], b"cdefefef");
    }
}
