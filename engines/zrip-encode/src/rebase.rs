#![forbid(unsafe_code)]

use zrip_core::frame::MAX_BLOCK_SIZE;

const MAX_SPAN: usize = if cfg!(test) {
    1 << 20
} else {
    u32::MAX as usize
};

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

    #[inline]
    pub(crate) fn base(&self) -> usize {
        self.base
    }
}

pub(crate) fn reduce_hash_table(table: &mut [u32], shift: u32) {
    for entry in table.iter_mut() {
        if *entry < shift {
            *entry = 0;
        } else {
            *entry -= shift;
        }
    }
}

#[inline(always)]
pub(crate) fn debug_assert_fits(block_end: usize, window_log: u32) {
    debug_assert!(
        block_end <= MAX_SPAN.max((2usize << window_log) + MAX_BLOCK_SIZE),
        "block end {block_end} past the table span at window_log {window_log}"
    );
}
