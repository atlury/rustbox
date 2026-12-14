#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

pub(crate) struct MatchTable {
    entries: Vec<u32>,
    zeroed: bool,
}

impl MatchTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
            zeroed: true,
        }
    }

    pub(crate) fn clear(&mut self, len: usize) {
        let old = self.entries.len();
        let zeroed = if len > self.entries.capacity() {
            self.entries = Vec::new();
            #[allow(
                clippy::disallowed_methods,
                reason = "the one place tables are allocated zeroed"
            )]
            {
                self.entries = alloc::vec![0; len];
            }
            len
        } else {
            let dirty = if self.zeroed { 0 } else { old.min(len) };
            self.entries.truncate(len);
            #[allow(clippy::disallowed_methods, reason = "the one place tables are zeroed")]
            self.entries[..dirty].fill(0);
            self.entries.resize(len, 0);
            dirty + len.saturating_sub(old)
        };
        self.zeroed = true;
        let _ = zeroed;
    }

    pub(crate) fn clear_slots(&mut self, zero_slots: impl FnOnce(&mut [u32]) -> usize) {
        if self.zeroed {
            return;
        }
        let written = zero_slots(&mut self.entries);
        let _ = written;
        self.zeroed = true;
    }

    pub(crate) fn cleared(&mut self, len: usize) -> &mut [u32] {
        self.clear(len);
        self
    }
}

impl Deref for MatchTable {
    type Target = [u32];

    #[inline(always)]
    fn deref(&self) -> &[u32] {
        &self.entries
    }
}

impl DerefMut for MatchTable {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [u32] {
        self.zeroed = false;
        &mut self.entries
    }
}
