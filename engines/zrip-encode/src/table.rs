//! Match-finder hash tables that know when they hold only zeros.
//!
//! Every frame starts its tables zeroed. A table fresh from the allocator,
//! or cleared and not borrowed mutably since, is zeroed already, so
//! [`MatchTable::clear`] skips it. Callers and the prefills they call can
//! each ask for a clean table, and no path zeroes one twice.
//!
//! Raw `fill` and `vec![x; n]` are banned in this crate (`clippy.toml`), so
//! tables go through this type.
#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

/// A table of `u32` positions, derefs to `[u32]`. Any mutable borrow marks
/// it dirty.
pub(crate) struct MatchTable {
    entries: Vec<u32>,
    /// Every entry is zero.
    zeroed: bool,
    #[cfg(test)]
    id: usize,
}

impl MatchTable {
    /// An empty table. It allocates on the first [`clear`](Self::clear).
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
            zeroed: true,
            #[cfg(test)]
            id: audit::next_id(),
        }
    }

    /// Makes the table `len` entries, all zero. Zeroes only entries that may
    /// hold positions; a table that outgrows its allocation gets a fresh
    /// zeroed one.
    pub(crate) fn clear(&mut self, len: usize) {
        let old = self.entries.len();
        let zeroed = if len > self.entries.capacity() {
            // Free first, so the allocator can reuse the memory. A fresh
            // zeroed allocation often maps zero pages without writing them.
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
        #[cfg(test)]
        audit::zeroed(self.id, len, zeroed, false);
        #[cfg(not(test))]
        let _ = zeroed;
    }

    /// Zeroes a dirty table through `zero_slots`, which must zero every
    /// entry a position was stored in and return how many entries it wrote.
    /// For tables that took few positions, this beats a whole clear. Tests
    /// check that no entry escaped.
    pub(crate) fn clear_slots(&mut self, zero_slots: impl FnOnce(&mut [u32]) -> usize) {
        if self.zeroed {
            return;
        }
        let written = zero_slots(&mut self.entries);
        #[cfg(test)]
        {
            assert!(
                self.entries.iter().all(|&e| e == 0),
                "a stored position escaped the slot clear"
            );
            audit::zeroed(self.id, self.entries.len(), written, true);
        }
        #[cfg(not(test))]
        let _ = written;
        self.zeroed = true;
    }

    /// [`clear`](Self::clear), then the entries for writing.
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

/// Records what tables zero, per thread, for the zeroing tests.
#[cfg(test)]
pub(crate) mod audit {
    extern crate std;

    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::cell::RefCell;
    use std::vec::Vec;

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    std::thread_local! {
        static LOG: RefCell<Option<Vec<Zeroing>>> = const { RefCell::new(None) };
    }

    /// One clear that wrote zeros.
    #[allow(dead_code)]
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Zeroing {
        pub table: usize,
        /// The table's length after the clear.
        pub len: usize,
        /// Entries zeroed, by the allocator or by writes.
        pub entries: usize,
        /// A [`clear_slots`](super::MatchTable::clear_slots) instead of a
        /// whole [`clear`](super::MatchTable::clear).
        pub slots: bool,
    }

    pub(super) fn next_id() -> usize {
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn zeroed(table: usize, len: usize, entries: usize, slots: bool) {
        if entries == 0 {
            return;
        }
        LOG.with_borrow_mut(|log| {
            if let Some(log) = log {
                log.push(Zeroing {
                    table,
                    len,
                    entries,
                    slots,
                });
            }
        });
    }

    /// Runs `f` and returns every zeroing it did on this thread.
    pub(crate) fn record<R>(f: impl FnOnce() -> R) -> (R, Vec<Zeroing>) {
        LOG.with_borrow_mut(|log| *log = Some(Vec::new()));
        let result = f();
        let log = LOG.with_borrow_mut(Option::take).expect("recording");
        (result, log)
    }
}

#[cfg(test)]
mod tests {
    use super::{MatchTable, audit};

    fn zeroed_entries(f: impl FnOnce()) -> usize {
        audit::record(f).1.iter().map(|z| z.entries).sum()
    }

    #[test]
    fn clear_skips_a_zeroed_table() {
        let mut t = MatchTable::new();
        assert_eq!(zeroed_entries(|| t.clear(1024)), 1024);
        assert_eq!(zeroed_entries(|| t.clear(1024)), 0);
        assert_eq!(zeroed_entries(|| t.clear(512)), 0);
        assert_eq!(zeroed_entries(|| t.clear(1024)), 512);
        assert!(t.iter().all(|&e| e == 0));
    }

    #[test]
    fn clear_zeroes_a_written_table_once() {
        let mut t = MatchTable::new();
        t.clear(1024);
        t[7] = 9;
        assert_eq!(zeroed_entries(|| t.clear(1024)), 1024);
        assert!(t.iter().all(|&e| e == 0));
        t[7] = 9;
        assert_eq!(zeroed_entries(|| t.clear(256)), 256);
        assert_eq!(t.len(), 256);
        assert!(t.iter().all(|&e| e == 0));
    }
}
