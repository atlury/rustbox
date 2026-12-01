/// Return the ext2/3/4 block size (`1024 * 2^min(log_blk, 6)`) clamped to `[1024, 65536]`.
pub const fn ext2_block_size(log_blk: usize) -> usize {
    let shift = if log_blk > 6 { 6 } else { log_blk };
    1024usize << shift
}

/// Return the number of ext2/3/4 block groups covering `[first_data_block, blocks_count)`.
pub const fn ext2_group_count(
    blocks_count: usize,
    first_data_block: usize,
    blocks_per_group: usize,
) -> usize {
    if blocks_per_group == 0 || blocks_count <= first_data_block {
        0
    } else {
        (blocks_count - first_data_block + blocks_per_group - 1) / blocks_per_group
    }
}

/// Return the safe byte length readable at `off` capped by `max_len` within `data_len`.
pub const fn magic_prefix_len(off: usize, max_len: usize, data_len: usize) -> usize {
    if off + max_len <= data_len {
        max_len
    } else if off <= data_len {
        data_len - off
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ext2_geometry_and_magic_span() {
        assert_eq!(ext2_block_size(0), 1024);
        assert_eq!(ext2_block_size(2), 4096);
        assert_eq!(ext2_block_size(99), 65536);
        assert_eq!(ext2_group_count(16386, 1, 8192), 3);
        assert_eq!(magic_prefix_len(12, 8, 16), 4);
    }
}
