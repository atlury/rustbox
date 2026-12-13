// SPDX-License-Identifier: GPL-3.0-or-later
//! Central parser and resource-limit framework (rustbox-security-plan Section 12 / Phase 6).
//!
//! Provides audited upper bounds, checked allocation arithmetic, decompression-ratio
//! enforcement, nesting/entry trackers, and secret redaction for diagnostics.

use alloc::vec::Vec;

pub const MAX_ARCHIVE_ENTRIES: u64 = 1_000_000;
pub const MAX_ARCHIVE_ITEM_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_DECOMP_RATIO: u32 = 1_000;
pub const DECOMP_RATIO_SMALL_SLACK_BYTES: u64 = 1024 * 1024;
pub const MAX_NESTING_DEPTH: u32 = 256;
pub const MAX_MAGIC_RECURSION: u32 = 64;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_PART_ENTRIES: u64 = 4096;
pub const MAX_SCRIPT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_OPTION_TOKENS: usize = 65_536;

/// Error returned when a hostile or malformed input breaches an audited resource ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitError {
    ItemTooLarge,
    TooManyEntries,
    NestingTooDeep,
    ExpansionRatioExceeded,
    ArithmeticOverflow,
    AllocationRejected,
    PathTooLong,
}

impl LimitError {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::ItemTooLarge => b"input item exceeds maximum size limit",
            Self::TooManyEntries => b"input exceeds maximum entry count limit",
            Self::NestingTooDeep => b"input exceeds maximum nesting depth",
            Self::ExpansionRatioExceeded => b"decompression expansion ratio exceeds safety limit",
            Self::ArithmeticOverflow => b"integer overflow in input size calculation",
            Self::AllocationRejected => b"allocation rejected by resource ceiling",
            Self::PathTooLong => b"path exceeds maximum length",
        }
    }
}

/// Checked byte-size computation (`count * elem_size <= max_bytes`).
pub fn checked_alloc_bytes(
    count: usize,
    elem_size: usize,
    max_bytes: usize,
) -> Result<usize, LimitError> {
    let total = count
        .checked_mul(elem_size)
        .ok_or(LimitError::ArithmeticOverflow)?;
    if total > max_bytes {
        return Err(LimitError::AllocationRejected);
    }
    Ok(total)
}

/// Fallible bounded zeroed byte allocation (never panics on OOM or oversized untrusted header).
pub fn try_alloc_zeroed(len: usize, max_bytes: usize) -> Result<Vec<u8>, LimitError> {
    if len > max_bytes {
        return Err(LimitError::AllocationRejected);
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(len)
        .map_err(|_| LimitError::AllocationRejected)?;
    buf.resize(len, 0);
    Ok(buf)
}

/// Validate a raw Unix path length against `MAX_PATH_BYTES` and embedded NUL bytes.
pub fn check_path_bounds(path: &[u8]) -> Result<(), LimitError> {
    if path.len() > MAX_PATH_BYTES || path.contains(&0) {
        return Err(LimitError::PathTooLong);
    }
    Ok(())
}

/// Stateful resource budget tracker driven by manifest `InputLimitsPolicy` parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceBudget {
    pub max_item_bytes: u64,
    pub max_nesting: u32,
    pub max_entries: u64,
    pub max_expansion_ratio: u32,
    pub cur_entries: u64,
    pub cur_nesting: u32,
    pub total_in_bytes: u64,
    pub total_out_bytes: u64,
}

impl ResourceBudget {
    pub const fn new(
        max_item_bytes: u64,
        max_nesting: u32,
        max_entries: u64,
        max_expansion_ratio: u32,
    ) -> Self {
        Self {
            max_item_bytes,
            max_nesting,
            max_entries,
            max_expansion_ratio,
            cur_entries: 0,
            cur_nesting: 0,
            total_in_bytes: 0,
            total_out_bytes: 0,
        }
    }

    pub const fn archive_default() -> Self {
        Self::new(
            MAX_ARCHIVE_ITEM_BYTES,
            MAX_NESTING_DEPTH,
            MAX_ARCHIVE_ENTRIES,
            MAX_DECOMP_RATIO,
        )
    }

    pub fn check_item_size(&self, size: u64) -> Result<(), LimitError> {
        if size > self.max_item_bytes {
            return Err(LimitError::ItemTooLarge);
        }
        Ok(())
    }

    pub fn record_entry(&mut self) -> Result<(), LimitError> {
        let next = self
            .cur_entries
            .checked_add(1)
            .ok_or(LimitError::ArithmeticOverflow)?;
        if next > self.max_entries {
            return Err(LimitError::TooManyEntries);
        }
        self.cur_entries = next;
        Ok(())
    }

    pub fn enter_nesting(&mut self) -> Result<(), LimitError> {
        let next = self
            .cur_nesting
            .checked_add(1)
            .ok_or(LimitError::ArithmeticOverflow)?;
        if next > self.max_nesting {
            return Err(LimitError::NestingTooDeep);
        }
        self.cur_nesting = next;
        Ok(())
    }

    pub fn leave_nesting(&mut self) {
        self.cur_nesting = self.cur_nesting.saturating_sub(1);
    }

    pub fn record_io_and_check_ratio(
        &mut self,
        in_delta: u64,
        out_delta: u64,
    ) -> Result<(), LimitError> {
        self.total_in_bytes = self
            .total_in_bytes
            .checked_add(in_delta)
            .ok_or(LimitError::ArithmeticOverflow)?;
        self.total_out_bytes = self
            .total_out_bytes
            .checked_add(out_delta)
            .ok_or(LimitError::ArithmeticOverflow)?;
        if self.max_expansion_ratio > 0
            && self.total_out_bytes > DECOMP_RATIO_SMALL_SLACK_BYTES
        {
            let allowed = self
                .total_in_bytes
                .max(1)
                .saturating_mul(self.max_expansion_ratio as u64);
            if self.total_out_bytes > allowed {
                return Err(LimitError::ExpansionRatioExceeded);
            }
        }
        Ok(())
    }
}

/// Redact secret material (passwords, keys, tokens) before emitting diagnostics.
pub fn redact_secret_for_diag(input: &[u8]) -> &'static [u8] {
    if input.is_empty() {
        b"<empty>"
    } else {
        b"<redacted>"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_alloc_and_try_alloc_reject_overflow_and_oversize() {
        assert_eq!(checked_alloc_bytes(1024, 4, 4096), Ok(4096));
        assert_eq!(
            checked_alloc_bytes(usize::MAX, 2, usize::MAX),
            Err(LimitError::ArithmeticOverflow)
        );
        assert_eq!(
            checked_alloc_bytes(2048, 4, 4096),
            Err(LimitError::AllocationRejected)
        );
        assert_eq!(try_alloc_zeroed(128, 256).unwrap().len(), 128);
        assert_eq!(try_alloc_zeroed(512, 256), Err(LimitError::AllocationRejected));
        assert_eq!(check_path_bounds(b"/valid/path"), Ok(()));
        assert_eq!(check_path_bounds(b"/bad\0path"), Err(LimitError::PathTooLong));
        assert_eq!(
            check_path_bounds(&alloc::vec![b'a'; MAX_PATH_BYTES + 1]),
            Err(LimitError::PathTooLong)
        );
    }

    #[test]
    fn resource_budget_enforces_entries_nesting_item_size_and_bomb_ratio() {
        let mut b = ResourceBudget::new(4096, 2, 3, 100);
        assert_eq!(b.check_item_size(4096), Ok(()));
        assert_eq!(b.check_item_size(4097), Err(LimitError::ItemTooLarge));

        assert_eq!(b.record_entry(), Ok(()));
        assert_eq!(b.record_entry(), Ok(()));
        assert_eq!(b.record_entry(), Ok(()));
        assert_eq!(b.record_entry(), Err(LimitError::TooManyEntries));

        assert_eq!(b.enter_nesting(), Ok(()));
        assert_eq!(b.enter_nesting(), Ok(()));
        assert_eq!(b.enter_nesting(), Err(LimitError::NestingTooDeep));
        b.leave_nesting();
        assert_eq!(b.enter_nesting(), Ok(()));

        // Below 1 MiB slack: allowed
        assert_eq!(b.record_io_and_check_ratio(100, 500_000), Ok(()));
        // 100 bytes -> 2 MiB output (> 100x ratio and > 1 MiB slack): rejected!
        assert_eq!(
            b.record_io_and_check_ratio(0, 1_600_000),
            Err(LimitError::ExpansionRatioExceeded)
        );

        assert_eq!(redact_secret_for_diag(b"s3cr3t"), b"<redacted>");
        assert_eq!(redact_secret_for_diag(b""), b"<empty>");
    }
}
