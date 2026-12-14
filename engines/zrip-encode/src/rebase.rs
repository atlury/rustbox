#![forbid(unsafe_code)]

//! Keeps `u32` table positions in range on inputs past 4 GiB.

use zrip_core::frame::MAX_BLOCK_SIZE;

/// Longest stretch of input the `u32` positions in the match finder tables
/// can address.
///
/// Unit tests use a short one, so they reach a rebase with small inputs.
const MAX_SPAN: usize = if cfg!(test) {
    1 << 20
} else {
    u32::MAX as usize
};

/// Where table positions count from.
///
/// One-shot encoders search the whole input, so its positions can outgrow the
/// tables. A wrapped position looks out of the window, and the finders would
/// stop matching. When a block would pass `MAX_SPAN`, `advance` moves the base
/// up to one window behind the block, and the caller moves the table entries
/// down by the same amount. The finders then search from the base.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PositionBase {
    base: usize,
    window: usize,
}

impl PositionBase {
    pub(crate) fn new(window_log: u32) -> Self {
        Self {
            base: 0,
            window: 1usize << window_log,
        }
    }

    /// Prepares for the block at `block_start..block_end` of the input, and
    /// returns how far to move table entries down, if at all.
    ///
    /// Call it for every block, including those that skip the search, so the
    /// shift always fits a `u32`.
    #[inline]
    pub(crate) fn advance(&mut self, block_start: usize, block_end: usize) -> Option<u32> {
        if block_end - self.base <= MAX_SPAN {
            return None;
        }
        let shift = (block_start - self.base).saturating_sub(self.window);
        if shift == 0 {
            return None;
        }
        self.base += shift;
        Some(shift as u32)
    }

    /// Returns the input position that table positions count from.
    #[inline]
    pub(crate) fn base(&self) -> usize {
        self.base
    }
}

/// Moves table entries down by `shift` and clears those that fall off.
pub(crate) fn reduce_hash_table(table: &mut [u32], shift: u32) {
    for entry in table.iter_mut() {
        if *entry < shift {
            *entry = 0;
        } else {
            *entry -= shift;
        }
    }
}

/// Asserts that a search up to `block_end` stores positions the tables can
/// hold. `FrameEncoder` keeps up to two windows and a block behind its own
/// compaction, so the bound allows that much.
#[inline(always)]
pub(crate) fn debug_assert_fits(block_end: usize, window_log: u32) {
    debug_assert!(
        block_end <= MAX_SPAN.max((2usize << window_log) + MAX_BLOCK_SIZE),
        "block end {block_end} past the table span at window_log {window_log}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: usize = MAX_BLOCK_SIZE;

    #[test]
    fn advance_keeps_one_window_behind_the_block() {
        let window = 1usize << 19;
        let mut positions = PositionBase::new(19);
        assert_eq!(positions.advance(0, BLOCK), None);
        assert_eq!(positions.base(), 0);

        let start = MAX_SPAN - BLOCK / 2;
        let end = start + BLOCK;
        let shift = positions.advance(start, end).unwrap() as usize;
        assert_eq!(shift, start - window);
        assert_eq!(start - positions.base(), window);

        assert_eq!(positions.advance(end, end + BLOCK), None);
    }

    #[test]
    fn advance_waits_while_the_window_covers_the_span() {
        let mut positions = PositionBase::new(27);
        assert_eq!(positions.advance(MAX_SPAN, MAX_SPAN + BLOCK), None);
        assert_eq!(positions.base(), 0);
    }

    #[test]
    fn reduce_hash_table_moves_entries_and_clears_the_rest() {
        let mut table = [0, 99, 100, 101, 500];
        reduce_hash_table(&mut table, 100);
        assert_eq!(table, [0, 0, 0, 1, 400]);
    }
}
