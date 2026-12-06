// SPDX-License-Identifier: GPL-3.0-or-later

//! Safe `#![no_std]` ext2/ext3/ext4 on-disk filesystem image engine.
//!
//! Operates exclusively over raw byte slices (`&[u8]`) and `&mut dyn Sys` file descriptors
//! (`pread_fd` / `pwrite_fd` / `fstat_fd` / `ftruncate_fd` / `blkdev_get_size_bytes`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use rustbox_core::e2fs_magic::{ext2_block_size, ext2_group_count};
use rustbox_sys::{FileKind, Sys};

pub const EXT2_SUPER_MAGIC: u16 = 0xEF53;
pub const EXT3_EXT_MAGIC: u16 = 0xF30A;
pub const JBD2_MAGIC_NUMBER: u32 = 0xC03B_3998;
pub const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
pub const JBD2_COMMIT_BLOCK: u32 = 2;
pub const JBD2_SUPERBLOCK_V1: u32 = 3;
pub const JBD2_SUPERBLOCK_V2: u32 = 4;
pub const JBD2_REVOKE_BLOCK: u32 = 5;
pub const JBD2_FEATURE_COMPAT_CHECKSUM: u32 = 0x0000_0001;
pub const JBD2_FEATURE_INCOMPAT_REVOKE: u32 = 0x0000_0001;
pub const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x0000_0002;
pub const JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT: u32 = 0x0000_0004;
pub const JBD2_FEATURE_INCOMPAT_CSUM_V2: u32 = 0x0000_0008;
pub const JBD2_FEATURE_INCOMPAT_CSUM_V3: u32 = 0x0000_0010;
pub const JBD2_FEATURE_INCOMPAT_FAST_COMMIT: u32 = 0x0000_0020;
pub const JBD2_KNOWN_INCOMPAT_FEATURES: u32 = JBD2_FEATURE_INCOMPAT_REVOKE
    | JBD2_FEATURE_INCOMPAT_64BIT
    | JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT
    | JBD2_FEATURE_INCOMPAT_CSUM_V2
    | JBD2_FEATURE_INCOMPAT_CSUM_V3
    | JBD2_FEATURE_INCOMPAT_FAST_COMMIT;
pub const JBD2_CRC32_CHKSUM: u8 = 1;
pub const JBD2_CRC32C_CHKSUM: u8 = 4;
pub const JBD2_CRC32_CHKSUM_SIZE: u8 = 4;
pub const JBD2_DEFAULT_FAST_COMMIT_BLOCKS: u32 = 256;
pub const JBD2_MIN_JOURNAL_BLOCKS: usize = 1024;
pub const JBD2_FLAG_ESCAPE: u32 = 1;
pub const JBD2_FLAG_SAME_UUID: u32 = 2;
pub const JBD2_FLAG_DELETED: u32 = 4;
pub const JBD2_FLAG_LAST_TAG: u32 = 8;

pub const EXT4_FC_TAG_ADD_RANGE: u16 = 0x0001;
pub const EXT4_FC_TAG_DEL_RANGE: u16 = 0x0002;
pub const EXT4_FC_TAG_CREAT: u16 = 0x0003;
pub const EXT4_FC_TAG_LINK: u16 = 0x0004;
pub const EXT4_FC_TAG_UNLINK: u16 = 0x0005;
pub const EXT4_FC_TAG_INODE: u16 = 0x0006;
pub const EXT4_FC_TAG_PAD: u16 = 0x0007;
pub const EXT4_FC_TAG_TAIL: u16 = 0x0008;
pub const EXT4_FC_TAG_HEAD: u16 = 0x0009;
pub const EXT4_FC_SUPPORTED_FEATURES: u32 = 0;

pub const EXT4_MMP_MAGIC: u32 = 0x004D_4D50;
pub const EXT4_MMP_SEQ_CLEAN: u32 = 0xFF4D_4D50;
pub const EXT4_MMP_SEQ_FSCK: u32 = 0xE24D_4D50;
pub const EXT4_MMP_SEQ_MAX: u32 = 0xE24D_4D4F;

pub const EXT2_VALID_FS: u16 = 0x0001;
pub const EXT2_ERROR_FS: u16 = 0x0002;

pub const EXT2_ERRORS_CONTINUE: u16 = 1;
pub const EXT2_ERRORS_RO: u16 = 2;
pub const EXT2_ERRORS_PANIC: u16 = 3;

pub const EXT2_GOOD_OLD_REV: u32 = 0;
pub const EXT2_DYNAMIC_REV: u32 = 1;

pub const EXT2_ROOT_INO: u32 = 2;
pub const EXT2_BAD_INO: u32 = 1;
pub const EXT2_USR_QUOTA_INO: u32 = 3;
pub const EXT2_GRP_QUOTA_INO: u32 = 4;
pub const EXT2_RESIZE_INO: u32 = 7;
pub const EXT2_JOURNAL_INO: u32 = 8;
pub const EXT2_GOOD_OLD_FIRST_INO: u32 = 11;
pub const EXT2_ET_MAGIC_E2IMAGE: u32 = 0x7F2B_B710;

pub const S_IFMT: u16 = 0o170000;
pub const S_IFSOCK: u16 = 0o140000;
pub const S_IFLNK: u16 = 0o120000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFBLK: u16 = 0o060000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFCHR: u16 = 0o020000;
pub const S_IFIFO: u16 = 0o010000;

pub const EXT2_FT_UNKNOWN: u8 = 0;
pub const EXT2_FT_REG_FILE: u8 = 1;
pub const EXT2_FT_DIR: u8 = 2;
pub const EXT2_FT_CHRDEV: u8 = 3;
pub const EXT2_FT_BLKDEV: u8 = 4;
pub const EXT2_FT_FIFO: u8 = 5;
pub const EXT2_FT_SOCK: u8 = 6;
pub const EXT2_FT_SYMLINK: u8 = 7;

// Feature flags
pub const COMPAT_DIR_PREALLOC: u32 = 0x0001;
pub const COMPAT_IMAGIC_INODES: u32 = 0x0002;
pub const COMPAT_HAS_JOURNAL: u32 = 0x0004;
pub const COMPAT_EXT_ATTR: u32 = 0x0008;
pub const COMPAT_RESIZE_INODE: u32 = 0x0010;
pub const COMPAT_DIR_INDEX: u32 = 0x0020;
pub const COMPAT_SPARSE_SUPER2: u32 = 0x0200;
pub const COMPAT_FAST_COMMIT: u32 = 0x0400;
pub const COMPAT_ORPHAN_FILE: u32 = 0x1000;

pub const RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub const RO_COMPAT_LARGE_FILE: u32 = 0x0002;
pub const RO_COMPAT_HUGE_FILE: u32 = 0x0008;
pub const RO_COMPAT_GDT_CSUM: u32 = 0x0010;
pub const RO_COMPAT_DIR_NLINK: u32 = 0x0020;
pub const RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
pub const RO_COMPAT_QUOTA: u32 = 0x0100;
pub const RO_COMPAT_BIGALLOC: u32 = 0x0200;
pub const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
pub const RO_COMPAT_PROJECT: u32 = 0x2000;
pub const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x10000;

pub const EXT4_ORPHAN_BLOCK_MAGIC: u32 = 0x0b10_ca04;
pub const EXT4_DEFAULT_ORPHAN_FILE_SIZE: usize = 2 << 20;
pub const EXT4_MAX_ORPHAN_FILE_SIZE: usize = 8 << 20;

pub const INCOMPAT_COMPRESSION: u32 = 0x0001;
pub const INCOMPAT_FILETYPE: u32 = 0x0002;
pub const INCOMPAT_RECOVER: u32 = 0x0004;
pub const INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
pub const INCOMPAT_META_BG: u32 = 0x0010;
pub const INCOMPAT_EXTENTS: u32 = 0x0040;
pub const INCOMPAT_64BIT: u32 = 0x0080;
pub const INCOMPAT_MMP: u32 = 0x0100;
pub const INCOMPAT_FLEX_BG: u32 = 0x0200;
pub const INCOMPAT_CSUM_SEED: u32 = 0x2000;
pub const INCOMPAT_LARGEDIR: u32 = 0x4000;
pub const INCOMPAT_INLINE_DATA: u32 = 0x8000;
pub const INCOMPAT_CASEFOLD: u32 = 0x2_0000;

pub const EXT2_EXT_ATTR_MAGIC: u32 = 0xEA02_0000;
pub const EXT2_FLAGS_SIGNED_HASH: u32 = 0x0001;
pub const EXT2_FLAGS_UNSIGNED_HASH: u32 = 0x0002;
pub const EXT2_FLAGS_TEST_FILESYS: u32 = 0x0004;
pub const EXT2_IMMUTABLE_FL: u32 = 0x0000_0010;
pub const EXT2_APPEND_FL: u32 = 0x0000_0020;
pub const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
pub const EXT4_HUGE_FILE_FL: u32 = 0x0004_0000;
pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
pub const EXT4_VERITY_FL: u32 = 0x0010_0000;
pub const EXT4_EA_INODE_FL: u32 = 0x0020_0000;
pub const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
pub const EXT4_INDEX_FL: u32 = 0x0000_1000;
pub const EXT4_CASEFOLD_FL: u32 = 0x4000_0000;

pub const EXT2_OS_LINUX: u32 = 0;
pub const EXT2_OS_HURD: u32 = 1;

pub const EXT2_ET_BAD_MAGIC: i32 = 1001;
pub const EXT2_ET_SB_CSUM_INVALID: i32 = 1002;
pub const EXT2_ET_CORRUPT_SUPERBLOCK: i32 = 1003;
pub const EXT2_ET_BAD_DESC_SIZE: i32 = 1004;
pub const EXT2_ET_UNSUPP_FEATURE: i32 = 1005;
pub const EXT2_ET_RO_UNSUPP_FEATURE: i32 = 1006;
pub const EXT2_ET_REV_TOO_HIGH: i32 = 1007;
pub const EXT2_ET_GDESC_BAD_BLOCK_MAP: i32 = 1008;
pub const EXT2_ET_GDESC_BAD_INODE_MAP: i32 = 1009;
pub const EXT2_ET_GDESC_BAD_INODE_TABLE: i32 = 1010;
pub const EXT2_ET_UNEXPECTED_BLOCK_SIZE: i32 = 1011;

pub fn ext2_err_msg(code: i32) -> &'static str {
    match code {
        EXT2_ET_BAD_MAGIC => "Bad magic number in super-block",
        EXT2_ET_SB_CSUM_INVALID => "Superblock checksum does not match superblock",
        EXT2_ET_CORRUPT_SUPERBLOCK => "The ext2 superblock is corrupt",
        EXT2_ET_BAD_DESC_SIZE => "Block group descriptor size incorrect",
        EXT2_ET_UNSUPP_FEATURE => "Filesystem has unsupported feature(s)",
        EXT2_ET_RO_UNSUPP_FEATURE => "Filesystem has unsupported read-only feature(s)",
        EXT2_ET_REV_TOO_HIGH => "Filesystem revision too high",
        EXT2_ET_GDESC_BAD_BLOCK_MAP => "Corrupt group descriptor: bad block for block bitmap",
        EXT2_ET_GDESC_BAD_INODE_MAP => "Corrupt group descriptor: bad block for inode bitmap",
        EXT2_ET_GDESC_BAD_INODE_TABLE => "Corrupt group descriptor: bad block for inode table",
        EXT2_ET_UNEXPECTED_BLOCK_SIZE => "Attempt to read block from filesystem resulted in short read",
        28 => "Could not allocate block in ext2 filesystem",
        30 => "Attempt to write to filesystem opened read-only",
        5 => "Input/output error",
        22 => "Invalid argument",
        _ => "Unknown filesystem error",
    }
}

pub const EXT2_HASH_LEGACY: u8 = 0;
pub const EXT2_HASH_HALF_MD4: u8 = 1;
pub const EXT2_HASH_TEA: u8 = 2;
pub const EXT2_HASH_LEGACY_UNSIGNED: u8 = 3;
pub const EXT2_HASH_HALF_MD4_UNSIGNED: u8 = 4;
pub const EXT2_HASH_TEA_UNSIGNED: u8 = 5;

pub const BG_INODE_UNINIT: u16 = 0x0001;
pub const BG_BLOCK_UNINIT: u16 = 0x0002;
pub const BG_INODE_ZEROED: u16 = 0x0004;

// Little-endian & big-endian integer helpers
#[inline]
pub fn r16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
pub fn r32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
pub fn r64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
#[inline]
pub fn w16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn w32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn w64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn r32be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
pub fn w32be(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

const CRC16_POLY_IBM: u16 = 0xA001;
const CRC32C_POLY_LE: u32 = 0x82F6_3B78;
const CRC32_POLY_BE: u32 = 0x04C1_1DB7;

pub fn crc16(mut crc: u16, data: &[u8]) -> u16 {
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC16_POLY_IBM;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

pub fn crc32c_le(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_LE;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

pub fn crc32_be(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= (byte as u32) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ CRC32_POLY_BE;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Canonical `journal_tag_bytes` (`lib/ext2fs/kernel-jbd.h:386-402`).
pub fn journal_tag_bytes(incompat: u32) -> usize {
    let is_v3 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0;
    if is_v3 {
        return 16;
    }
    let is_v2 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2) != 0;
    let is_64bit = (incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0;
    let mut sz = 12usize;
    if is_v2 {
        sz += 2;
    }
    if is_64bit {
        sz
    } else {
        sz - 4
    }
}

pub fn pread_exact(sys: &mut dyn Sys, fd: i32, buf: &mut [u8], offset: u64) -> Result<(), i32> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = sys.pread_fd(fd, &mut buf[done..], (offset + done as u64) as i64)?;
        if n == 0 {
            return Err(5); // EIO
        }
        done += n;
    }
    Ok(())
}

/// Reads up to `buf.len()` bytes starting at `offset`, stopping cleanly on EOF.
pub fn pread_upto(sys: &mut dyn Sys, fd: i32, buf: &mut [u8], offset: u64) -> Result<usize, i32> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = sys.pread_fd(fd, &mut buf[done..], (offset + done as u64) as i64)?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

pub fn pwrite_exact(sys: &mut dyn Sys, fd: i32, data: &[u8], offset: u64) -> Result<(), i32> {
    let mut done = 0usize;
    while done < data.len() {
        let n = sys.pwrite_fd(fd, &data[done..], (offset + done as u64) as i64)?;
        if n == 0 {
            return Err(5);
        }
        done += n;
    }
    Ok(())
}

pub const E2UNDO_MAGIC: &[u8; 8] = b"E2UNDO02";
pub const KEYBLOCK_MAGIC: u32 = 0xCADE_CADE;
pub const E2UNDO_STATE_FINISHED: u32 = 0x1;
pub const E2UNDO_FEATURE_COMPAT_FS_OFFSET: u32 = 0x1;
pub const E2UNDO_MIN_BLOCK_SIZE: usize = 1024;
pub const E2UNDO_MAX_BLOCK_SIZE: usize = 1_048_576;
pub const E2UNDO_MAX_EXTENT_BLOCKS: usize = 512;

/// Clean-room undo I/O recorder matching libext2fs `undo_io.c` (`E2UNDO02` format).
pub struct UndoRecorder {
    pub undo_fd: i32,
    pub dev_offset: u64,
    pub tdb_data_size: usize,
    pub fs_block_size: usize,
    pub super_blk_num: u64,
    pub first_key_blk: u64,
    pub key_blk_num: u64,
    pub undo_blk_num: u64,
    pub num_keys: usize,
    pub keys_in_block: usize,
    pub keyb: Vec<u8>,
    pub tdb_written: bool,
    pub written_blocks: BTreeSet<u64>,
    pub state: u32,
    pub f_compat: u32,
}

impl UndoRecorder {
    /// Open or create an `E2UNDO02` log file, validating and reopening existing logs on conflict check.
    pub fn open(
        sys: &mut dyn Sys,
        undo_fd: i32,
        dev_fd: i32,
        dev_offset: u64,
        fs_block_size: usize,
        default_tdb_size: usize,
    ) -> Result<Self, i32> {
        let undo_size = sys.fstat_fd(undo_fd)?.size.max(0) as u64;
        let tdb_sz = default_tdb_size.clamp(E2UNDO_MIN_BLOCK_SIZE, E2UNDO_MAX_BLOCK_SIZE);
        let mut rec = Self {
            undo_fd,
            dev_offset,
            tdb_data_size: tdb_sz,
            fs_block_size: fs_block_size.max(E2UNDO_MIN_BLOCK_SIZE),
            super_blk_num: 1,
            first_key_blk: 2,
            key_blk_num: 2,
            undo_blk_num: 3,
            num_keys: 0,
            keys_in_block: 0,
            keyb: vec![0u8; tdb_sz],
            tdb_written: false,
            written_blocks: BTreeSet::new(),
            state: 0,
            f_compat: if dev_offset != 0 {
                E2UNDO_FEATURE_COMPAT_FS_OFFSET
            } else {
                0
            },
        };
        if undo_size == 0 {
            return Ok(rec);
        }

        // Reopen existing undo file (undo_io.c: try_reopen_undo_file)
        let mut hdr = [0u8; 512];
        if pread_exact(sys, undo_fd, &mut hdr, 0).is_err() || &hdr[0..8] != E2UNDO_MAGIC {
            return Err(22);
        }
        let hdr_crc = crc32c_le(!0u32, &hdr[0..508]);
        if r32(&hdr, 508) != hdr_crc {
            return Err(22);
        }
        let blocksize = r32(&hdr, 32) as usize;
        let hdr_fs_bsz = r32(&hdr, 36) as usize;
        if !(E2UNDO_MIN_BLOCK_SIZE..=E2UNDO_MAX_BLOCK_SIZE).contains(&blocksize) || hdr_fs_bsz == 0 {
            return Err(22);
        }
        if r32(&hdr, 52) != 0 || r32(&hdr, 56) != 0 {
            return Err(22);
        }

        let super_blk = r64(&hdr, 16);
        let mut cur_sb = [0u8; 1024];
        let _ = pread_upto(sys, dev_fd, &mut cur_sb, dev_offset + 1024)?;
        let mut undo_sb = [0u8; 1024];
        if pread_exact(sys, undo_fd, &mut undo_sb, super_blk * blocksize as u64).is_err() {
            return Err(22);
        }
        undo_sb[0x38] ^= 0xFF;
        undo_sb[0x39] ^= 0xFF;
        if cur_sb != undo_sb || r32(&hdr, 40) != crc32c_le(!0u32, &undo_sb) {
            return Err(22);
        }

        rec.tdb_data_size = blocksize;
        rec.keyb = vec![0u8; blocksize];
        rec.tdb_written = true;
        rec.num_keys = r64(&hdr, 8) as usize;
        rec.super_blk_num = super_blk;
        rec.first_key_blk = r64(&hdr, 24);
        rec.key_blk_num = rec.first_key_blk;
        rec.undo_blk_num = 3;

        let keys_per_block = (blocksize / 16).saturating_sub(1);
        if keys_per_block == 0 {
            return Err(22);
        }
        let mut lblk = rec.first_key_blk;
        let mut i = 0usize;
        while i < rec.num_keys {
            rec.key_blk_num = lblk;
            if pread_exact(sys, undo_fd, &mut rec.keyb, lblk * blocksize as u64).is_err() {
                return Err(22);
            }
            if r32(&rec.keyb, 0) != KEYBLOCK_MAGIC {
                return Err(22);
            }
            let saved_crc = r32(&rec.keyb, 4);
            w32(&mut rec.keyb, 4, 0);
            let calc_crc = crc32c_le(!0u32, &rec.keyb);
            w32(&mut rec.keyb, 4, saved_crc);
            if saved_crc != calc_crc {
                return Err(22);
            }
            lblk += 1;
            let max_j = (rec.num_keys - i).min(keys_per_block);
            for j in 0..max_j {
                let off = 16 + j * 16;
                let fsblk = r64(&rec.keyb, off);
                let sz = r32(&rec.keyb, off + 12) as usize;
                let undo_blk = (fsblk * hdr_fs_bsz as u64) / (blocksize as u64);
                let n_blks = sz.div_ceil(blocksize) as u64;
                for b in 0..n_blks {
                    rec.written_blocks.insert(undo_blk + b);
                }
                lblk += n_blks;
                rec.undo_blk_num = lblk;
                rec.keys_in_block = j + 1;
            }
            i += keys_per_block;
        }
        if rec.num_keys > 0 && rec.keys_in_block == keys_per_block {
            rec.keyb.fill(0);
            rec.keys_in_block = 0;
            rec.key_blk_num = rec.undo_blk_num;
            rec.undo_blk_num += 1;
        }
        rec.state = r32(&hdr, 44) & !E2UNDO_STATE_FINISHED;
        rec.f_compat = r32(&hdr, 48);
        Ok(rec)
    }

    pub fn set_fs_block_size(&mut self, fs_block_size: usize) {
        if fs_block_size >= E2UNDO_MIN_BLOCK_SIZE {
            self.fs_block_size = fs_block_size;
        }
    }

    fn ensure_header_blocks(&mut self, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.tdb_written {
            return Ok(());
        }
        self.tdb_written = true;
        self.key_blk_num = self.first_key_blk;
        self.keyb = vec![0u8; self.tdb_data_size];
        let bsz = self.tdb_data_size;
        let mut blk = vec![0u8; bsz];
        for i in 0..=2u64 {
            blk.fill(0);
            let _ = pread_upto(sys, self.undo_fd, &mut blk, i * bsz as u64)?;
            pwrite_exact(sys, self.undo_fd, &blk, i * bsz as u64)?;
        }
        Ok(())
    }

    fn write_undo_indexes(&mut self, sys: &mut dyn Sys, dev_fd: i32) -> Result<(), i32> {
        let tdb_sz = self.tdb_data_size;
        let keys_per_block = (tdb_sz / 16).saturating_sub(1);
        if self.keys_in_block > 0 {
            w32(&mut self.keyb, 0, KEYBLOCK_MAGIC);
            w32(&mut self.keyb, 4, 0);
            w64(&mut self.keyb, 8, 0);
            let kcrc = crc32c_le(!0u32, &self.keyb);
            w32(&mut self.keyb, 4, kcrc);
            pwrite_exact(
                sys,
                self.undo_fd,
                &self.keyb,
                self.key_blk_num * tdb_sz as u64,
            )?;
            if self.keys_in_block == keys_per_block {
                self.keyb.fill(0);
                self.keys_in_block = 0;
                self.key_blk_num = self.undo_blk_num;
                self.undo_blk_num += 1;
            }
        }

        let mut super_buf = [0u8; 1024];
        let _ = pread_upto(sys, dev_fd, &mut super_buf, self.dev_offset + 1024)?;
        let sb_crc = crc32c_le(!0u32, &super_buf);
        super_buf[0x38] ^= 0xFF;
        super_buf[0x39] ^= 0xFF;

        if self.dev_offset != 0 {
            self.f_compat |= E2UNDO_FEATURE_COMPAT_FS_OFFSET;
        } else {
            self.f_compat &= !E2UNDO_FEATURE_COMPAT_FS_OFFSET;
        }

        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(E2UNDO_MAGIC);
        w64(&mut hdr, 8, self.num_keys as u64);
        w64(&mut hdr, 16, self.super_blk_num);
        w64(&mut hdr, 24, self.first_key_blk);
        w32(&mut hdr, 32, tdb_sz as u32);
        w32(&mut hdr, 36, self.fs_block_size as u32);
        w32(&mut hdr, 40, sb_crc);
        w32(&mut hdr, 44, self.state);
        w32(&mut hdr, 48, self.f_compat);
        w32(&mut hdr, 52, 0);
        w32(&mut hdr, 56, 0);
        w32(&mut hdr, 60, 0);
        w64(&mut hdr, 64, self.dev_offset);
        let hcrc = crc32c_le(!0u32, &hdr[0..508]);
        w32(&mut hdr, 508, hcrc);

        pwrite_exact(sys, self.undo_fd, &hdr, 0)?;
        pwrite_exact(
            sys,
            self.undo_fd,
            &super_buf,
            self.super_blk_num * tdb_sz as u64,
        )?;
        Ok(())
    }

    /// Record pre-overwrite blocks covering `[rel_byte_off .. rel_byte_off + write_len)` on `dev_fd`.
    pub fn record_write(
        &mut self,
        sys: &mut dyn Sys,
        dev_fd: i32,
        rel_byte_off: u64,
        write_len: usize,
    ) -> Result<(), i32> {
        if write_len == 0 {
            return Ok(());
        }
        self.ensure_header_blocks(sys)?;
        let fs_bsize = self.fs_block_size as u64;
        let first_fs_blk = rel_byte_off / fs_bsize;
        let end_fs_blk = (rel_byte_off + write_len as u64 - 1) / fs_bsize;
        let aligned_off = first_fs_blk * fs_bsize;
        let aligned_sz = (end_fs_blk - first_fs_blk + 1) * fs_bsize;

        let tdb_sz = self.tdb_data_size as u64;
        let abs_off = aligned_off + self.dev_offset;
        let mut block_num = abs_off / tdb_sz;
        let end_block = (abs_off + aligned_sz - 1) / tdb_sz;
        let mut read_buf = vec![0u8; self.tdb_data_size];

        while block_num <= end_block {
            if !self.written_blocks.insert(block_num) {
                block_num += 1;
                continue;
            }
            let read_abs_off = block_num * tdb_sz + (self.dev_offset % tdb_sz);
            let backing_blk_num = (read_abs_off - self.dev_offset) / fs_bsize;
            read_buf.fill(0);
            let data_size = pread_upto(sys, dev_fd, &mut read_buf, read_abs_off)?;
            if data_size == 0 {
                block_num += 1;
                continue;
            }

            let mut extended = false;
            if self.keys_in_block > 0 {
                let last_off = 16 + (self.keys_in_block - 1) * 16;
                let last_fsblk = r64(&self.keyb, last_off);
                let last_crc = r32(&self.keyb, last_off + 8);
                let keysz = r32(&self.keyb, last_off + 12) as u64;
                if (last_fsblk * fs_bsize + fs_bsize - 1 + keysz) / fs_bsize == backing_blk_num
                    && (E2UNDO_MAX_EXTENT_BLOCKS as u64) * tdb_sz > keysz + data_size as u64
                {
                    let new_crc = crc32c_le(last_crc, &read_buf[..data_size]);
                    w32(&mut self.keyb, last_off + 8, new_crc);
                    w32(&mut self.keyb, last_off + 12, (keysz + data_size as u64) as u32);
                    extended = true;
                }
            }
            if !extended {
                let off = 16 + self.keys_in_block * 16;
                let crc = crc32c_le(!0u32, &read_buf[..data_size]);
                w64(&mut self.keyb, off, backing_blk_num);
                w32(&mut self.keyb, off + 8, crc);
                w32(&mut self.keyb, off + 12, data_size as u32);
                self.keys_in_block += 1;
                self.num_keys += 1;
            }

            pwrite_exact(
                sys,
                self.undo_fd,
                &read_buf[..data_size],
                self.undo_blk_num * tdb_sz,
            )?;
            self.undo_blk_num += 1;
            self.write_undo_indexes(sys, dev_fd)?;
            block_num += 1;
        }
        Ok(())
    }

    /// Flush final undo header/superblock metadata, mark finished unless simulated, and close `undo_fd`.
    pub fn finish(&mut self, sys: &mut dyn Sys, dev_fd: i32, completed_cleanly: bool) -> Result<(), i32> {
        if completed_cleanly
            && sys
                .env_var(b"UNDO_IO_SIMULATE_UNFINISHED")
                .is_none_or(|v| v.is_empty())
        {
            self.state |= E2UNDO_STATE_FINISHED;
        }
        let res = if self.tdb_written || self.num_keys > 0 {
            self.write_undo_indexes(sys, dev_fd)
        } else {
            Ok(())
        };
        let _ = sys.close_fd(self.undo_fd);
        res
    }
}

/// Write `data` at `dev_offset + rel_offset`, recording prior blocks in `undo` first if present.
pub fn pwrite_exact_undo(
    sys: &mut dyn Sys,
    fd: i32,
    dev_offset: u64,
    rel_offset: u64,
    data: &[u8],
    undo: Option<&mut UndoRecorder>,
) -> Result<(), i32> {
    if let Some(u) = undo {
        u.record_write(sys, fd, rel_offset, data.len())?;
    }
    pwrite_exact(sys, fd, data, dev_offset + rel_offset)
}

pub fn device_size_bytes(sys: &dyn Sys, fd: i32) -> Result<u64, i32> {
    if let Ok(sz) = sys.blkdev_get_size_bytes(fd) {
        if sz > 0 {
            return Ok(sz);
        }
    }
    let st = sys.fstat_fd(fd)?;
    if st.size >= 0 {
        Ok(st.size as u64)
    } else {
        Err(22)
    }
}

pub fn format_uuid(u: &[u8; 16]) -> Vec<u8> {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
    .into_bytes()
}

pub fn parse_uuid(s: &[u8]) -> Option<[u8; 16]> {
    let mut hex = Vec::with_capacity(32);
    for &b in s {
        if b == b'-' {
            continue;
        }
        if !b.is_ascii_hexdigit() {
            return None;
        }
        hex.push(b);
    }
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = hex_val(hex[i * 2])?;
        let lo = hex_val(hex[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_power_of(mut n: usize, base: usize) -> bool {
    if n < 1 {
        return false;
    }
    while n > 1 {
        if !n.is_multiple_of(base) {
            return false;
        }
        n /= base;
    }
    true
}

pub fn has_super_backup(group: usize, sparse_super: bool) -> bool {
    if !sparse_super {
        return true;
    }
    group == 0 || group == 1 || is_power_of(group, 3) || is_power_of(group, 5) || is_power_of(group, 7)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsType {
    Ext2,
    Ext3,
    Ext4,
}

#[derive(Clone)]
pub struct SuperBlock {
    pub raw: [u8; 1024],
}

impl Default for SuperBlock {
    fn default() -> Self {
        Self { raw: [0u8; 1024] }
    }
}

impl SuperBlock {
    pub fn magic(&self) -> u16 {
        r16(&self.raw, 0x38)
    }
    pub fn set_magic(&mut self, v: u16) {
        w16(&mut self.raw, 0x38, v);
    }
    pub fn inodes_count(&self) -> u32 {
        r32(&self.raw, 0x00)
    }
    pub fn set_inodes_count(&mut self, v: u32) {
        w32(&mut self.raw, 0x00, v);
    }
    pub fn blocks_count(&self) -> u64 {
        let lo = r32(&self.raw, 0x04) as u64;
        if self.has_incompat(INCOMPAT_64BIT) {
            lo | ((r32(&self.raw, 0x150) as u64) << 32)
        } else {
            lo
        }
    }
    pub fn set_blocks_count(&mut self, v: u64) {
        w32(&mut self.raw, 0x04, v as u32);
        if self.has_incompat(INCOMPAT_64BIT) {
            w32(&mut self.raw, 0x150, (v >> 32) as u32);
        }
    }
    pub fn r_blocks_count(&self) -> u64 {
        let lo = r32(&self.raw, 0x08) as u64;
        if self.has_incompat(INCOMPAT_64BIT) {
            lo | ((r32(&self.raw, 0x154) as u64) << 32)
        } else {
            lo
        }
    }
    pub fn set_r_blocks_count(&mut self, v: u64) {
        w32(&mut self.raw, 0x08, v as u32);
        if self.has_incompat(INCOMPAT_64BIT) {
            w32(&mut self.raw, 0x154, (v >> 32) as u32);
        }
    }
    pub fn free_blocks_count(&self) -> u64 {
        let lo = r32(&self.raw, 0x0C) as u64;
        if self.has_incompat(INCOMPAT_64BIT) {
            lo | ((r32(&self.raw, 0x158) as u64) << 32)
        } else {
            lo
        }
    }
    pub fn set_free_blocks_count(&mut self, v: u64) {
        w32(&mut self.raw, 0x0C, v as u32);
        if self.has_incompat(INCOMPAT_64BIT) {
            w32(&mut self.raw, 0x158, (v >> 32) as u32);
        }
    }
    pub fn free_inodes_count(&self) -> u32 {
        r32(&self.raw, 0x10)
    }
    pub fn set_free_inodes_count(&mut self, v: u32) {
        w32(&mut self.raw, 0x10, v);
    }
    pub fn first_data_block(&self) -> u32 {
        r32(&self.raw, 0x14)
    }
    pub fn set_first_data_block(&mut self, v: u32) {
        w32(&mut self.raw, 0x14, v);
    }
    pub fn log_block_size(&self) -> u32 {
        r32(&self.raw, 0x18)
    }
    pub fn set_log_block_size(&mut self, v: u32) {
        w32(&mut self.raw, 0x18, v);
    }
    pub fn log_cluster_size(&self) -> u32 {
        r32(&self.raw, 0x1C)
    }
    pub fn set_log_cluster_size(&mut self, v: u32) {
        w32(&mut self.raw, 0x1C, v);
    }
    pub fn block_size(&self) -> usize {
        ext2_block_size(self.log_block_size() as usize)
    }
    pub fn blocks_per_group(&self) -> u32 {
        r32(&self.raw, 0x20)
    }
    pub fn set_blocks_per_group(&mut self, v: u32) {
        w32(&mut self.raw, 0x20, v);
    }
    pub fn clusters_per_group(&self) -> u32 {
        r32(&self.raw, 0x24)
    }
    pub fn set_clusters_per_group(&mut self, v: u32) {
        w32(&mut self.raw, 0x24, v);
    }
    pub fn inodes_per_group(&self) -> u32 {
        r32(&self.raw, 0x28)
    }
    pub fn set_inodes_per_group(&mut self, v: u32) {
        w32(&mut self.raw, 0x28, v);
    }
    pub fn mtime(&self) -> u32 {
        r32(&self.raw, 0x2C)
    }
    pub fn set_mtime(&mut self, v: u32) {
        w32(&mut self.raw, 0x2C, v);
    }
    pub fn wtime(&self) -> u32 {
        r32(&self.raw, 0x30)
    }
    pub fn set_wtime(&mut self, v: u32) {
        w32(&mut self.raw, 0x30, v);
    }
    pub fn mnt_count(&self) -> u16 {
        r16(&self.raw, 0x34)
    }
    pub fn set_mnt_count(&mut self, v: u16) {
        w16(&mut self.raw, 0x34, v);
    }
    pub fn max_mnt_count(&self) -> i16 {
        r16(&self.raw, 0x36) as i16
    }
    pub fn set_max_mnt_count(&mut self, v: i16) {
        w16(&mut self.raw, 0x36, v as u16);
    }
    pub fn state(&self) -> u16 {
        r16(&self.raw, 0x3A)
    }
    pub fn set_state(&mut self, v: u16) {
        w16(&mut self.raw, 0x3A, v);
    }
    pub fn errors(&self) -> u16 {
        r16(&self.raw, 0x3C)
    }
    pub fn set_errors(&mut self, v: u16) {
        w16(&mut self.raw, 0x3C, v);
    }
    pub fn lastcheck(&self) -> u32 {
        r32(&self.raw, 0x40)
    }
    pub fn set_lastcheck(&mut self, v: u32) {
        w32(&mut self.raw, 0x40, v);
    }
    pub fn checkinterval(&self) -> u32 {
        r32(&self.raw, 0x44)
    }
    pub fn set_checkinterval(&mut self, v: u32) {
        w32(&mut self.raw, 0x44, v);
    }
    pub fn creator_os(&self) -> u32 {
        r32(&self.raw, 0x48)
    }
    pub fn set_creator_os(&mut self, v: u32) {
        w32(&mut self.raw, 0x48, v);
    }
    pub fn rev_level(&self) -> u32 {
        r32(&self.raw, 0x4C)
    }
    pub fn set_rev_level(&mut self, v: u32) {
        w32(&mut self.raw, 0x4C, v);
    }
    pub fn def_resuid(&self) -> u16 {
        r16(&self.raw, 0x50)
    }
    pub fn set_def_resuid(&mut self, v: u16) {
        w16(&mut self.raw, 0x50, v);
    }
    pub fn def_resgid(&self) -> u16 {
        r16(&self.raw, 0x52)
    }
    pub fn set_def_resgid(&mut self, v: u16) {
        w16(&mut self.raw, 0x52, v);
    }
    pub fn first_ino(&self) -> u32 {
        if self.rev_level() == EXT2_GOOD_OLD_REV {
            EXT2_GOOD_OLD_FIRST_INO
        } else {
            let v = r32(&self.raw, 0x54);
            if v == 0 { EXT2_GOOD_OLD_FIRST_INO } else { v }
        }
    }
    pub fn set_first_ino(&mut self, v: u32) {
        w32(&mut self.raw, 0x54, v);
    }
    pub fn raw_inode_size(&self) -> usize {
        if self.rev_level() == EXT2_GOOD_OLD_REV {
            128
        } else {
            r16(&self.raw, 0x58) as usize
        }
    }
    pub fn inode_size(&self) -> usize {
        if self.rev_level() == EXT2_GOOD_OLD_REV {
            128
        } else {
            let v = r16(&self.raw, 0x58) as usize;
            if v < 128 { 128 } else { v }
        }
    }
    pub fn set_inode_size(&mut self, v: u16) {
        w16(&mut self.raw, 0x58, v);
    }
    pub fn block_group_nr(&self) -> u16 {
        r16(&self.raw, 0x5A)
    }
    pub fn set_block_group_nr(&mut self, v: u16) {
        w16(&mut self.raw, 0x5A, v);
    }
    pub fn feature_compat(&self) -> u32 {
        r32(&self.raw, 0x5C)
    }
    pub fn set_feature_compat(&mut self, v: u32) {
        w32(&mut self.raw, 0x5C, v);
    }
    pub fn feature_incompat(&self) -> u32 {
        r32(&self.raw, 0x60)
    }
    pub fn set_feature_incompat(&mut self, v: u32) {
        w32(&mut self.raw, 0x60, v);
    }
    pub fn feature_ro_compat(&self) -> u32 {
        r32(&self.raw, 0x64)
    }
    pub fn set_feature_ro_compat(&mut self, v: u32) {
        w32(&mut self.raw, 0x64, v);
    }
    pub fn has_compat(&self, f: u32) -> bool {
        (self.feature_compat() & f) != 0
    }
    pub fn has_incompat(&self, f: u32) -> bool {
        (self.feature_incompat() & f) != 0
    }
    pub fn has_ro_compat(&self, f: u32) -> bool {
        (self.feature_ro_compat() & f) != 0
    }
    pub fn uuid(&self) -> [u8; 16] {
        let mut u = [0u8; 16];
        u.copy_from_slice(&self.raw[0x68..0x78]);
        u
    }
    pub fn set_uuid(&mut self, u: &[u8; 16]) {
        self.raw[0x68..0x78].copy_from_slice(u);
    }
    pub fn volume_name(&self) -> Vec<u8> {
        let s = &self.raw[0x78..0x88];
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        s[..end].to_vec()
    }
    pub fn set_volume_name(&mut self, label: &[u8]) {
        self.raw[0x78..0x88].fill(0);
        let n = label.len().min(16);
        self.raw[0x78..0x78 + n].copy_from_slice(&label[..n]);
    }
    pub fn last_mounted(&self) -> Vec<u8> {
        let s = &self.raw[0x88..0xC8];
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        s[..end].to_vec()
    }
    pub fn set_last_mounted(&mut self, mp: &[u8]) {
        self.raw[0x88..0xC8].fill(0);
        let n = mp.len().min(64);
        self.raw[0x88..0x88 + n].copy_from_slice(&mp[..n]);
    }
    pub fn reserved_gdt_blocks(&self) -> u16 {
        r16(&self.raw, 0xCE)
    }
    pub fn set_reserved_gdt_blocks(&mut self, v: u16) {
        w16(&mut self.raw, 0xCE, v);
    }
    pub fn journal_uuid(&self) -> [u8; 16] {
        let mut u = [0u8; 16];
        u.copy_from_slice(&self.raw[0xD0..0xE0]);
        u
    }
    pub fn set_journal_uuid(&mut self, u: &[u8; 16]) {
        self.raw[0xD0..0xE0].copy_from_slice(u);
    }
    pub fn journal_inum(&self) -> u32 {
        r32(&self.raw, 0xE0)
    }
    pub fn set_journal_inum(&mut self, v: u32) {
        w32(&mut self.raw, 0xE0, v);
    }
    pub fn journal_dev(&self) -> u32 {
        r32(&self.raw, 0xE4)
    }
    pub fn set_journal_dev(&mut self, v: u32) {
        w32(&mut self.raw, 0xE4, v);
    }
    pub fn last_orphan(&self) -> u32 {
        r32(&self.raw, 0xE8)
    }
    pub fn set_last_orphan(&mut self, v: u32) {
        w32(&mut self.raw, 0xE8, v);
    }
    pub fn raw_desc_size(&self) -> usize {
        if self.has_incompat(INCOMPAT_64BIT) {
            r16(&self.raw, 0xFE) as usize
        } else {
            32
        }
    }
    pub fn desc_size(&self) -> usize {
        if self.has_incompat(INCOMPAT_64BIT) {
            let v = r16(&self.raw, 0xFE) as usize;
            if v >= 64 { v } else { 64 }
        } else {
            32
        }
    }
    pub fn set_desc_size(&mut self, v: u16) {
        w16(&mut self.raw, 0xFE, v);
    }
    pub fn default_mount_opts(&self) -> u32 {
        r32(&self.raw, 0x100)
    }
    pub fn set_default_mount_opts(&mut self, v: u32) {
        w32(&mut self.raw, 0x100, v);
    }
    pub fn first_meta_bg(&self) -> u32 {
        r32(&self.raw, 0x104)
    }
    pub fn set_first_meta_bg(&mut self, v: u32) {
        w32(&mut self.raw, 0x104, v);
    }
    pub fn mkfs_time(&self) -> u32 {
        r32(&self.raw, 0x108)
    }
    pub fn set_mkfs_time(&mut self, v: u32) {
        w32(&mut self.raw, 0x108, v);
    }
    pub fn overhead_clusters(&self) -> u32 {
        r32(&self.raw, 0x248)
    }
    pub fn set_overhead_clusters(&mut self, v: u32) {
        w32(&mut self.raw, 0x248, v);
    }
    pub fn cluster_ratio_bits(&self) -> u32 {
        if self.has_ro_compat(RO_COMPAT_BIGALLOC) {
            r32(&self.raw, 0x1C).saturating_sub(self.log_block_size())
        } else {
            0
        }
    }
    pub fn cluster_ratio(&self) -> u64 {
        1u64 << self.cluster_ratio_bits()
    }
    pub fn bg_has_super(&self, group: usize) -> bool {
        if group == 0 {
            return true;
        }
        if (self.feature_compat() & COMPAT_SPARSE_SUPER2) != 0 {
            let g = group as u32;
            return g == r32(&self.raw, 0x24C) || g == r32(&self.raw, 0x250);
        }
        has_super_backup(group, self.has_ro_compat(RO_COMPAT_SPARSE_SUPER))
    }
    pub fn backup_bgs(&self) -> (u32, u32) {
        (r32(&self.raw, 0x24C), r32(&self.raw, 0x250))
    }
    pub fn set_backup_bgs(&mut self, b0: u32, b1: u32) {
        w32(&mut self.raw, 0x24C, b0);
        w32(&mut self.raw, 0x250, b1);
    }
    pub fn super_and_bgd_loc(
        &self,
        group: usize,
    ) -> (Option<u64>, Option<(u64, u64)>, Option<u64>, usize) {
        let bsize = self.block_size();
        let desc_per_blk = (bsize / self.desc_size()).max(1);
        let mut group_blk = self.first_data_block() as u64
            + (group as u64) * (self.blocks_per_group() as u64);
        if group_blk == 0 && bsize == 1024 {
            group_blk = 1;
        }
        let has_super = self.bg_has_super(group);
        let super_blk = if has_super { Some(group_blk) } else { None };
        let mut numblocks = if has_super { 1usize } else { 0 };
        let has_meta = self.has_incompat(INCOMPAT_META_BG);
        let first_meta = self.first_meta_bg() as usize;
        let meta_bg = group / desc_per_blk;
        let mut old_desc = None;
        let mut new_desc = None;
        if !has_meta || meta_bg < first_meta {
            let old_desc_blocks = if has_meta {
                first_meta.min(self.gdt_blocks())
            } else {
                self.gdt_blocks()
            };
            if has_super && old_desc_blocks > 0 {
                old_desc = Some((group_blk + 1, old_desc_blocks as u64));
                numblocks += old_desc_blocks;
                if !has_meta {
                    numblocks += self.reserved_gdt_blocks() as usize;
                }
            } else if has_super && !has_meta {
                numblocks += self.reserved_gdt_blocks() as usize;
            }
        } else {
            let rem = group % desc_per_blk;
            if rem == 0 || rem == 1 || rem == desc_per_blk - 1 {
                new_desc = Some(group_blk + if has_super { 1 } else { 0 });
                numblocks += 1;
            }
        }
        (super_blk, old_desc, new_desc, numblocks)
    }
    pub fn descriptor_block_loc(&self, group_block: u64, i: usize) -> u64 {
        let bsize = self.block_size();
        let adj = if i == 0 && bsize == 1024 && self.cluster_ratio() > 1 {
            1u64
        } else {
            0
        };
        if !self.has_incompat(INCOMPAT_META_BG) || (i as u32) < self.first_meta_bg() {
            return group_block + i as u64 + 1 + adj;
        }
        let desc_per_blk = (bsize / self.desc_size()).max(1);
        let bg = desc_per_blk * i;
        let mut has_super = if self.bg_has_super(bg) { 1u64 } else { 0 };
        let mut ret_blk = self.first_data_block() as u64
            + (bg as u64) * (self.blocks_per_group() as u64);
        if group_block != self.first_data_block() as u64
            && ret_blk + has_super + (self.blocks_per_group() as u64) < self.blocks_count()
        {
            ret_blk += self.blocks_per_group() as u64;
            has_super = if self.bg_has_super(bg + 1) { 1 } else { 0 };
        }
        ret_blk + has_super + adj
    }
    pub fn min_extra_isize(&self) -> u16 {
        r16(&self.raw, 0x15C)
    }
    pub fn set_min_extra_isize(&mut self, v: u16) {
        w16(&mut self.raw, 0x15C, v);
    }
    pub fn want_extra_isize(&self) -> u16 {
        r16(&self.raw, 0x15E)
    }
    pub fn set_want_extra_isize(&mut self, v: u16) {
        w16(&mut self.raw, 0x15E, v);
    }
    pub fn flags(&self) -> u32 {
        r32(&self.raw, 0x160)
    }
    pub fn set_flags(&mut self, v: u32) {
        w32(&mut self.raw, 0x160, v);
    }
    pub fn raid_stride(&self) -> u16 {
        r16(&self.raw, 0x164)
    }
    pub fn set_raid_stride(&mut self, v: u16) {
        w16(&mut self.raw, 0x164, v);
    }
    pub fn mmp_update_interval(&self) -> u16 {
        r16(&self.raw, 0x166)
    }
    pub fn set_mmp_update_interval(&mut self, v: u16) {
        w16(&mut self.raw, 0x166, v);
    }
    pub fn mmp_block(&self) -> u64 {
        r64(&self.raw, 0x168)
    }
    pub fn set_mmp_block(&mut self, v: u64) {
        w64(&mut self.raw, 0x168, v);
    }
    pub fn raid_stripe_width(&self) -> u32 {
        r32(&self.raw, 0x170)
    }
    pub fn set_raid_stripe_width(&mut self, v: u32) {
        w32(&mut self.raw, 0x170, v);
    }
    pub fn usr_quota_inum(&self) -> u32 {
        r32(&self.raw, 0x240)
    }
    pub fn set_usr_quota_inum(&mut self, v: u32) {
        w32(&mut self.raw, 0x240, v);
    }
    pub fn grp_quota_inum(&self) -> u32 {
        r32(&self.raw, 0x244)
    }
    pub fn set_grp_quota_inum(&mut self, v: u32) {
        w32(&mut self.raw, 0x244, v);
    }
    pub fn prj_quota_inum(&self) -> u32 {
        r32(&self.raw, 0x26C)
    }
    pub fn set_prj_quota_inum(&mut self, v: u32) {
        w32(&mut self.raw, 0x26C, v);
    }
    pub fn log_groups_per_flex(&self) -> u8 {
        self.raw[0x174]
    }
    pub fn set_log_groups_per_flex(&mut self, v: u8) {
        self.raw[0x174] = v;
    }
    pub fn checksum_type(&self) -> u8 {
        self.raw[0x175]
    }
    pub fn set_checksum_type(&mut self, v: u8) {
        self.raw[0x175] = v;
    }
    pub fn lpf_ino(&self) -> u32 {
        r32(&self.raw, 0x268)
    }
    pub fn set_lpf_ino(&mut self, v: u32) {
        w32(&mut self.raw, 0x268, v);
    }
    pub fn orphan_file_inum(&self) -> u32 {
        r32(&self.raw, 0x280)
    }
    pub fn set_orphan_file_inum(&mut self, v: u32) {
        w32(&mut self.raw, 0x280, v);
    }
    pub fn csum_seed(&self) -> u32 {
        if self.has_incompat(INCOMPAT_CSUM_SEED) {
            r32(&self.raw, 0x270)
        } else {
            crc32c_le(!0u32, &self.uuid())
        }
    }
    pub fn raw_csum_seed(&self) -> u32 {
        r32(&self.raw, 0x270)
    }
    pub fn set_csum_seed(&mut self, v: u32) {
        w32(&mut self.raw, 0x270, v);
    }
    pub fn mtime_64(&self) -> u64 {
        (self.mtime() as u64) | ((self.raw[0x275] as u64) << 32)
    }
    pub fn lastcheck_64(&self) -> u64 {
        (self.lastcheck() as u64) | ((self.raw[0x277] as u64) << 32)
    }
    pub fn def_hash_version(&self) -> u8 {
        self.raw[0xFC]
    }
    pub fn set_def_hash_version(&mut self, v: u8) {
        self.raw[0xFC] = v;
    }
    pub fn hash_seed(&self) -> [u32; 4] {
        [
            r32(&self.raw, 0xEC),
            r32(&self.raw, 0xF0),
            r32(&self.raw, 0xF4),
            r32(&self.raw, 0xF8),
        ]
    }
    pub fn set_hash_seed(&mut self, seed: &[u32; 4]) {
        for (i, &w) in seed.iter().enumerate() {
            w32(&mut self.raw, 0xEC + i * 4, w);
        }
    }
    pub fn jnl_backup_type(&self) -> u8 {
        self.raw[0xFD]
    }
    pub fn set_jnl_backup_type(&mut self, v: u8) {
        self.raw[0xFD] = v;
    }
    pub fn jnl_blocks(&self) -> [u32; 17] {
        let mut out = [0u32; 17];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = r32(&self.raw, 0x10C + i * 4);
        }
        out
    }
    pub fn set_jnl_blocks(&mut self, blocks: &[u32; 17]) {
        for (i, &v) in blocks.iter().enumerate() {
            w32(&mut self.raw, 0x10C + i * 4, v);
        }
    }
    pub fn update_checksum(&mut self) {
        if self.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            let csum = crc32c_le(!0u32, &self.raw[..0x3FC]);
            w32(&mut self.raw, 0x3FC, csum);
        } else {
            w32(&mut self.raw, 0x3FC, 0);
        }
    }
    pub fn group_count(&self) -> usize {
        ext2_group_count(
            self.blocks_count() as usize,
            self.first_data_block() as usize,
            self.blocks_per_group() as usize,
        )
    }
    pub fn inodes_per_block(&self) -> usize {
        self.block_size() / self.inode_size()
    }
    pub fn itable_blocks_per_group(&self) -> usize {
        let ipb = self.inodes_per_block().max(1);
        (self.inodes_per_group() as usize).div_ceil(ipb)
    }
    pub fn gdt_blocks(&self) -> usize {
        let bsize = self.block_size();
        let desc_sz = self.desc_size();
        let gdt_bytes = self.group_count() * desc_sz;
        gdt_bytes.div_ceil(bsize)
    }
    pub fn fs_type(&self) -> FsType {
        if (self.feature_incompat() & !0x0012) != 0 || (self.feature_ro_compat() & !0x0007) != 0 {
            FsType::Ext4
        } else if self.has_compat(COMPAT_HAS_JOURNAL) {
            FsType::Ext3
        } else {
            FsType::Ext2
        }
    }
}

#[derive(Clone, Default)]
pub struct GroupDesc {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub free_blocks_count: u32,
    pub free_inodes_count: u32,
    pub used_dirs_count: u32,
    pub flags: u16,
    pub exclude_bitmap: u64,
    pub block_bitmap_csum: u32,
    pub inode_bitmap_csum: u32,
    pub itable_unused: u32,
    pub checksum: u16,
}

impl GroupDesc {
    pub fn decode(buf: &[u8], is_64bit: bool) -> Self {
        let mut gd = Self {
            block_bitmap: r32(buf, 0x00) as u64,
            inode_bitmap: r32(buf, 0x04) as u64,
            inode_table: r32(buf, 0x08) as u64,
            free_blocks_count: r16(buf, 0x0C) as u32,
            free_inodes_count: r16(buf, 0x0E) as u32,
            used_dirs_count: r16(buf, 0x10) as u32,
            flags: r16(buf, 0x12),
            exclude_bitmap: r32(buf, 0x14) as u64,
            block_bitmap_csum: r16(buf, 0x18) as u32,
            inode_bitmap_csum: r16(buf, 0x1A) as u32,
            itable_unused: r16(buf, 0x1C) as u32,
            checksum: r16(buf, 0x1E),
        };
        if is_64bit && buf.len() >= 64 {
            gd.block_bitmap |= (r32(buf, 0x20) as u64) << 32;
            gd.inode_bitmap |= (r32(buf, 0x24) as u64) << 32;
            gd.inode_table |= (r32(buf, 0x28) as u64) << 32;
            gd.free_blocks_count |= (r16(buf, 0x2C) as u32) << 16;
            gd.free_inodes_count |= (r16(buf, 0x2E) as u32) << 16;
            gd.used_dirs_count |= (r16(buf, 0x30) as u32) << 16;
            gd.itable_unused |= (r16(buf, 0x32) as u32) << 16;
            gd.exclude_bitmap |= (r32(buf, 0x34) as u64) << 32;
            gd.block_bitmap_csum |= (r16(buf, 0x38) as u32) << 16;
            gd.inode_bitmap_csum |= (r16(buf, 0x3A) as u32) << 16;
        }
        gd
    }

    pub fn encode(&self, buf: &mut [u8], is_64bit: bool) {
        buf.fill(0);
        w32(buf, 0x00, self.block_bitmap as u32);
        w32(buf, 0x04, self.inode_bitmap as u32);
        w32(buf, 0x08, self.inode_table as u32);
        w16(buf, 0x0C, self.free_blocks_count as u16);
        w16(buf, 0x0E, self.free_inodes_count as u16);
        w16(buf, 0x10, self.used_dirs_count as u16);
        w16(buf, 0x12, self.flags);
        w32(buf, 0x14, self.exclude_bitmap as u32);
        w16(buf, 0x18, self.block_bitmap_csum as u16);
        w16(buf, 0x1A, self.inode_bitmap_csum as u16);
        w16(buf, 0x1C, self.itable_unused as u16);
        w16(buf, 0x1E, self.checksum);
        if is_64bit && buf.len() >= 64 {
            w32(buf, 0x20, (self.block_bitmap >> 32) as u32);
            w32(buf, 0x24, (self.inode_bitmap >> 32) as u32);
            w32(buf, 0x28, (self.inode_table >> 32) as u32);
            w16(buf, 0x2C, (self.free_blocks_count >> 16) as u16);
            w16(buf, 0x2E, (self.free_inodes_count >> 16) as u16);
            w16(buf, 0x30, (self.used_dirs_count >> 16) as u16);
            w16(buf, 0x32, (self.itable_unused >> 16) as u16);
            w32(buf, 0x34, (self.exclude_bitmap >> 32) as u32);
            w16(buf, 0x38, (self.block_bitmap_csum >> 16) as u16);
            w16(buf, 0x3A, (self.inode_bitmap_csum >> 16) as u16);
        }
    }

    pub fn update_checksum(&mut self, sb: &SuperBlock, group: u32) {
        let is_64 = sb.has_incompat(INCOMPAT_64BIT);
        let sz = sb.desc_size().min(128);
        let mut tmp = [0u8; 128];
        if sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            self.checksum = 0;
            self.encode(&mut tmp[..sz], is_64);
            let mut crc = crc32c_le(sb.csum_seed(), &group.to_le_bytes());
            crc = crc32c_le(crc, &tmp[..sz]);
            self.checksum = (crc & 0xFFFF) as u16;
        } else if sb.has_ro_compat(RO_COMPAT_GDT_CSUM) {
            self.checksum = 0;
            self.encode(&mut tmp[..sz], is_64);
            let uuid = sb.uuid();
            let mut crc = crc16(!0u16, &uuid);
            crc = crc16(crc, &group.to_le_bytes());
            crc = crc16(crc, &tmp[..0x1E]);
            if sz > 0x20 {
                crc = crc16(crc, &tmp[0x20..sz]);
            }
            self.checksum = crc;
        }
    }
}

#[derive(Clone, Default)]
pub struct Inode {
    pub mode: u16,
    pub uid: u32,
    pub size: u64,
    pub atime: u32,
    pub ctime: u32,
    pub mtime: u32,
    pub dtime: u32,
    pub gid: u32,
    pub links_count: u16,
    pub blocks_512: u64,
    pub flags: u32,
    pub osd1: u32,
    pub block: [u32; 15],
    pub generation: u32,
    pub file_acl: u64,
    pub extra_isize: u16,
    pub checksum: u32,
    pub ctime_extra: u32,
    pub mtime_extra: u32,
    pub atime_extra: u32,
    pub crtime: u32,
    pub crtime_extra: u32,
    pub version_hi: u32,
    pub projid: u32,
    pub faddr: u32,
    pub raw_size_hi: u32,
    pub inline_tail: Vec<u8>,
}

pub fn set_raw_inode_csum(sb: &SuperBlock, ino: u32, raw: &mut [u8]) {
    if !sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) || raw.len() < 128 {
        return;
    }
    let isz = sb.inode_size().min(raw.len());
    let has_hi = isz > 128 && raw.len() >= 0x84 && r16(raw, 0x80) >= 4;
    w16(raw, 0x7C, 0);
    if has_hi {
        w16(raw, 0x82, 0);
    }
    let ino_gen = r32(raw, 0x64);
    let mut crc = crc32c_le(sb.csum_seed(), &ino.to_le_bytes());
    crc = crc32c_le(crc, &ino_gen.to_le_bytes());
    crc = crc32c_le(crc, &raw[..isz]);
    w16(raw, 0x7C, crc as u16);
    if has_hi {
        w16(raw, 0x82, (crc >> 16) as u16);
    }
}

pub fn verify_raw_inode_csum(sb: &SuperBlock, ino: u32, raw: &[u8]) -> bool {
    if !sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
        return true;
    }
    if raw.len() < 128 {
        return false;
    }
    let isz = sb.inode_size().min(raw.len());
    let has_hi = isz > 128 && raw.len() >= 0x84 && r16(raw, 0x80) >= 4;
    let mut provided = r16(raw, 0x7C) as u32;
    if has_hi {
        provided |= (r16(raw, 0x82) as u32) << 16;
    }
    let mut tmp = raw[..isz].to_vec();
    w16(&mut tmp, 0x7C, 0);
    if has_hi {
        w16(&mut tmp, 0x82, 0);
    }
    let ino_gen = r32(raw, 0x64);
    let mut crc = crc32c_le(sb.csum_seed(), &ino.to_le_bytes());
    crc = crc32c_le(crc, &ino_gen.to_le_bytes());
    crc = crc32c_le(crc, &tmp);
    let calculated = if has_hi { crc } else { crc & 0xFFFF };
    if provided == calculated {
        return true;
    }
    raw[..128].iter().all(|&b| b == 0)
}

impl Inode {
    pub fn decode(buf: &[u8]) -> Self {
        let mut blk = [0u32; 15];
        for (i, slot) in blk.iter_mut().enumerate() {
            *slot = r32(buf, 0x28 + i * 4);
        }
        let mode = r16(buf, 0x00);
        let size_lo = r32(buf, 0x04) as u64;
        let size_hi = r32(buf, 0x6C) as u64;
        let size = if (mode & S_IFMT) == S_IFREG || (mode & S_IFMT) == S_IFDIR {
            size_lo | (size_hi << 32)
        } else {
            size_lo
        };
        let uid = (r16(buf, 0x02) as u32) | ((r16(buf, 0x78) as u32) << 16);
        let gid = (r16(buf, 0x18) as u32) | ((r16(buf, 0x7A) as u32) << 16);
        let blocks_lo = r32(buf, 0x1C) as u64;
        let blocks_hi = r16(buf, 0x74) as u64;
        let file_acl_hi = r16(buf, 0x76);
        let file_acl = (r32(buf, 0x68) as u64) | ((file_acl_hi as u64) << 32);
        let extra_isize = if buf.len() >= 0x82 { r16(buf, 0x80) } else { 0 };
        let tail_start = (0x80usize + extra_isize as usize).min(buf.len());
        let mut ino = Self {
            mode,
            uid,
            size,
            atime: r32(buf, 0x08),
            ctime: r32(buf, 0x0C),
            mtime: r32(buf, 0x10),
            dtime: r32(buf, 0x14),
            gid,
            links_count: r16(buf, 0x1A),
            blocks_512: blocks_lo | (blocks_hi << 32),
            flags: r32(buf, 0x20),
            osd1: r32(buf, 0x24),
            block: blk,
            generation: r32(buf, 0x64),
            file_acl,
            extra_isize,
            checksum: r16(buf, 0x7C) as u32,
            ctime_extra: if buf.len() >= 0x88 { r32(buf, 0x84) } else { 0 },
            mtime_extra: if buf.len() >= 0x8C { r32(buf, 0x88) } else { 0 },
            atime_extra: if buf.len() >= 0x90 { r32(buf, 0x8C) } else { 0 },
            crtime: if buf.len() >= 0x94 { r32(buf, 0x90) } else { 0 },
            crtime_extra: if buf.len() >= 0x98 { r32(buf, 0x94) } else { 0 },
            version_hi: if buf.len() >= 0x9C { r32(buf, 0x98) } else { 0 },
            projid: if buf.len() >= 0xA0 { r32(buf, 0x9C) } else { 0 },
            faddr: r32(buf, 0x70),
            raw_size_hi: size_hi as u32,
            inline_tail: if tail_start < buf.len() { buf[tail_start..].to_vec() } else { Vec::new() },
        };
        if buf.len() >= 0x84 {
            ino.checksum |= (r16(buf, 0x82) as u32) << 16;
        }
        ino
    }

    pub fn encode(&self, buf: &mut [u8], sb: &SuperBlock, inum: u32) {
        buf.fill(0);
        w16(buf, 0x00, self.mode);
        w16(buf, 0x02, self.uid as u16);
        w32(buf, 0x04, self.size as u32);
        w32(buf, 0x08, self.atime);
        w32(buf, 0x0C, self.ctime);
        w32(buf, 0x10, self.mtime);
        w32(buf, 0x14, self.dtime);
        w16(buf, 0x18, self.gid as u16);
        w16(buf, 0x1A, self.links_count);
        w32(buf, 0x1C, self.blocks_512 as u32);
        w32(buf, 0x20, self.flags);
        w32(buf, 0x24, self.osd1);
        for (i, &v) in self.block.iter().enumerate() {
            w32(buf, 0x28 + i * 4, v);
        }
        w32(buf, 0x64, self.generation);
        w32(buf, 0x68, self.file_acl as u32);
        if self.is_reg() || self.is_dir() {
            w32(buf, 0x6C, (self.size >> 32) as u32);
        } else {
            w32(buf, 0x6C, self.raw_size_hi);
        }
        w32(buf, 0x70, self.faddr);
        w16(buf, 0x74, (self.blocks_512 >> 32) as u16);
        w16(buf, 0x76, (self.file_acl >> 32) as u16);
        w16(buf, 0x78, (self.uid >> 16) as u16);
        w16(buf, 0x7A, (self.gid >> 16) as u16);
        let extra = if self.extra_isize > 0 {
            self.extra_isize
        } else if buf.len() > 0x80 {
            sb.want_extra_isize().max(sb.min_extra_isize())
        } else {
            0
        };
        if buf.len() >= 0x82 {
            w16(buf, 0x80, extra);
        }
        if buf.len() >= 0x88 && extra >= 8 {
            w32(buf, 0x84, self.ctime_extra);
        }
        if buf.len() >= 0x8C && extra >= 12 {
            w32(buf, 0x88, self.mtime_extra);
        }
        if buf.len() >= 0x90 && extra >= 16 {
            w32(buf, 0x8C, self.atime_extra);
        }
        if buf.len() >= 0x94 && extra >= 20 {
            w32(buf, 0x90, self.crtime);
        }
        if buf.len() >= 0x98 && extra >= 24 {
            w32(buf, 0x94, self.crtime_extra);
        }
        if buf.len() >= 0x9C && extra >= 28 {
            w32(buf, 0x98, self.version_hi);
        }
        if buf.len() >= 0xA0 && extra >= 32 {
            w32(buf, 0x9C, self.projid);
        }
        let tail_start = 0x80usize + extra as usize;
        if !self.inline_tail.is_empty() && tail_start < buf.len() {
            let n = self.inline_tail.len().min(buf.len() - tail_start);
            buf[tail_start..tail_start + n].copy_from_slice(&self.inline_tail[..n]);
        }
        set_raw_inode_csum(sb, inum, buf);
    }

    pub fn effective_blocks_512(&self, sb: &SuperBlock) -> u64 {
        if sb.has_ro_compat(RO_COMPAT_HUGE_FILE) {
            self.blocks_512
        } else {
            self.blocks_512 & 0xFFFF_FFFF
        }
    }

    pub fn effective_file_acl(&self, sb: &SuperBlock) -> u64 {
        if sb.has_incompat(INCOMPAT_64BIT) {
            self.file_acl
        } else {
            self.file_acl & 0xFFFF_FFFF
        }
    }

    pub fn is_fast_symlink_canonical(&self) -> bool {
        self.is_symlink() && self.size > 0 && self.size < 60
    }

    pub fn has_valid_blocks(&self, sb: &SuperBlock) -> bool {
        if !self.is_dir() && !self.is_reg() && !self.is_symlink() {
            return false;
        }
        if self.is_symlink() {
            if self.effective_file_acl(sb) == 0 {
                if (self.blocks_512 as u32) == 0 {
                    return false;
                }
                return !self.is_fast_symlink_canonical();
            } else {
                let sz = self.size as u32;
                if sz >= 60 {
                    return true;
                }
                if sz > 4 && self.block[1] == 0 {
                    return true;
                }
                return false;
            }
        }
        (self.flags & EXT4_INLINE_DATA_FL) == 0
    }

    pub fn verify_checksum(&self, sb: &SuperBlock, inum: u32) -> bool {
        if !sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            return true;
        }
        let isz = sb.inode_size();
        let mut enc = vec![0u8; isz];
        self.encode(&mut enc, sb, inum);
        let expected = if isz >= 0x84 {
            r16(&enc, 0x7C) as u32 | ((r16(&enc, 0x82) as u32) << 16)
        } else {
            r16(&enc, 0x7C) as u32
        };
        let stored = if isz >= 0x84 {
            self.checksum
        } else {
            self.checksum & 0xFFFF
        };
        stored == expected
    }

    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }
    pub fn is_reg(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }
    pub fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }
    pub fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }
    pub fn is_fast_symlink(&self) -> bool {
        self.is_symlink() && self.blocks_512 == 0 && self.size <= 60
    }
    pub fn inline_bytes(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        for (i, &w) in self.block.iter().enumerate() {
            w32(&mut out, i * 4, w);
        }
        out
    }
    pub fn set_inline_bytes(&mut self, data: &[u8]) {
        let mut raw = [0u8; 60];
        let n = data.len().min(60);
        raw[..n].copy_from_slice(&data[..n]);
        for (i, slot) in self.block.iter_mut().enumerate() {
            *slot = r32(&raw, i * 4);
        }
    }
    pub fn dir_file_type(&self) -> u8 {
        match self.mode & S_IFMT {
            S_IFREG => EXT2_FT_REG_FILE,
            S_IFDIR => EXT2_FT_DIR,
            S_IFCHR => EXT2_FT_CHRDEV,
            S_IFBLK => EXT2_FT_BLKDEV,
            S_IFIFO => EXT2_FT_FIFO,
            S_IFSOCK => EXT2_FT_SOCK,
            S_IFLNK => EXT2_FT_SYMLINK,
            _ => EXT2_FT_UNKNOWN,
        }
    }
    pub fn init_extent_root(&mut self) {
        self.flags |= EXT4_EXTENTS_FL;
        self.block = [0u32; 15];
        let mut raw = [0u8; 60];
        w16(&mut raw, 0, EXT3_EXT_MAGIC);
        w16(&mut raw, 2, 0); // entries
        w16(&mut raw, 4, 4); // max
        w16(&mut raw, 6, 0); // depth
        w32(&mut raw, 8, 0); // generation
        self.set_inline_bytes(&raw);
    }
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub inode: u32,
    pub file_type: u8,
    pub name: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct RawDirEntry {
    pub inode: u32,
    pub rec_len: u16,
    pub file_type: u8,
    pub name: Vec<u8>,
    pub deleted: bool,
}

#[derive(Clone, Debug)]
pub struct OpenJournal {
    pub is_ext: bool,
    pub ext_path: Option<Vec<u8>>,
    pub ext_bsize: usize,
    pub ext_uuid: [u8; 16],
    pub jsb_blk: u64,
    pub bsize: usize,
    pub total_len: u64,
    pub j_first: u64,
    pub j_last: u64,
    pub j_fc_first: u64,
    pub j_fc_last: u64,
    pub jsb: Vec<u8>,
    pub curr_block: u64,
    pub curr_seq: u32,
    pub dirty_jsb: bool,
}

#[derive(Clone, Debug)]
pub enum JournalCheckResult {
    Clean {
        force_fsck: bool,
        recreate_journal: bool,
        fixed: bool,
        was_changed: bool,
    },
    Fatal {
        msg: Vec<u8>,
        exit_code: i32,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PromptKind {
    Fix,
    Clear,
    Relocate,
    Allocate,
    Expand,
    Connect,
    Create,
    Salvage,
    Truncate,
    ClearInode,
    Abort,
    Recreate,
    Optimize,
    Split,
    ClearFlag,
    Null,
}

impl PromptKind {
    pub fn ask_str(self) -> &'static str {
        match self {
            Self::Fix => "Fix",
            Self::Clear => "Clear",
            Self::Relocate => "Relocate",
            Self::Allocate => "Allocate",
            Self::Expand => "Expand",
            Self::Connect => "Connect to /lost+found",
            Self::Create => "Create",
            Self::Salvage => "Salvage",
            Self::Truncate => "Truncate",
            Self::ClearInode => "Clear inode",
            Self::Abort => "Abort",
            Self::Recreate => "Recreate",
            Self::Optimize => "Optimize",
            Self::Split => "Split",
            Self::ClearFlag => "Clear flag",
            Self::Null => "",
        }
    }

    pub fn preen_str(self) -> &'static str {
        match self {
            Self::Fix => "FIXED",
            Self::Clear => "CLEARED",
            Self::Relocate => "RELOCATED",
            Self::Allocate => "ALLOCATED",
            Self::Expand => "EXPANDED",
            Self::Connect => "RECONNECTED",
            Self::Create => "CREATED",
            Self::Salvage => "SALVAGED",
            Self::Truncate => "TRUNCATED",
            Self::ClearInode => "INODE CLEARED",
            Self::Abort => "ABORTED",
            Self::Recreate => "WILL RECREATE",
            Self::Optimize => "WILL OPTIMIZE",
            Self::Split => "SPLIT",
            Self::ClearFlag => "CLEARED",
            Self::Null => "",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum LatchId {
    Reloc = 1,
    BgChecksum = 2,
    LowDtime = 3,
    Bbitmap = 4,
    Ibitmap = 5,
    TooBig = 6,
    Block = 7,
    Bblock = 8,
}

#[derive(Clone)]
pub struct FsckPrompt {
    pub opt_yes: bool,
    pub opt_no: bool,
    pub opt_preen: bool,
    pub stream_stdout: bool,
    pub yes_answers: i32,
    pub latched: BTreeMap<LatchId, Option<bool>>,
    pub preen_label: Vec<u8>,
    pub reloc_hint_sb: u64,
    pub cur_ino: u32,
    pub any_uncorrected: bool,
    pub preen_halted: bool,
}

impl FsckPrompt {
    pub fn new(opt_yes: bool, opt_no: bool, opt_preen: bool, stream_stdout: bool, preen_label: Vec<u8>) -> Self {
        Self {
            opt_yes,
            opt_no,
            opt_preen,
            stream_stdout,
            yes_answers: 0,
            latched: BTreeMap::new(),
            preen_label,
            reloc_hint_sb: 8193,
            cur_ino: 0,
            any_uncorrected: false,
            preen_halted: false,
        }
    }

    pub fn emit(&self, sys: &mut dyn Sys, log: &mut Vec<u8>, bytes: &[u8]) {
        if self.stream_stdout {
            let _ = sys.write_stdout(bytes);
            let _ = sys.flush_stdout();
        } else {
            log.extend_from_slice(bytes);
        }
    }

    pub fn emit_err(&self, sys: &mut dyn Sys, log: &mut Vec<u8>, bytes: &[u8]) {
        if self.stream_stdout {
            let _ = sys.write_stderr(bytes);
        } else {
            log.extend_from_slice(bytes);
        }
    }

    pub fn ask_yn(&mut self, sys: &mut dyn Sys, log: &mut Vec<u8>, prompt: &str, def_yes: Option<bool>) -> bool {
        let def_val = def_yes.unwrap_or(false);
        if self.opt_no {
            self.emit(sys, log, format!("{prompt}? no\n\n").as_bytes());
            return false;
        }
        if self.opt_yes {
            self.emit(sys, log, format!("{prompt}? yes\n\n").as_bytes());
            return true;
        }
        if self.opt_preen {
            self.emit(
                sys,
                log,
                format!("{prompt}? {}\n\n", if def_val { "yes" } else { "no" }).as_bytes(),
            );
            return def_val;
        }
        // Interactive stdin prompt (e2fsck/util.c:ask_yn)
        if !log.is_empty() && !self.stream_stdout {
            let _ = sys.write_stdout(log);
            let _ = sys.flush_stdout();
            log.clear();
        }
        let defstr = match def_yes {
            Some(true) => "<y>",
            Some(false) => "<n>",
            None => " (y/n)",
        };
        if self.yes_answers > 12 {
            self.yes_answers = -1;
        }
        let extra = if self.yes_answers > 8 {
            " ('a' enables 'yes' to all) "
        } else {
            ""
        };
        let hdr = format!("{prompt}{extra}{defstr}? ");
        self.emit(sys, log, hdr.as_bytes());
        let mut ans = def_val;
        let mut yes_all = false;
        let mut ch = [0u8; 1];
        loop {
            match sys.read_stdin(&mut ch) {
                Ok(0) | Err(_) => {
                    self.yes_answers = -1;
                    break;
                }
                Ok(_) => match ch[0] {
                    b'y' | b'Y' => {
                        ans = true;
                        if self.yes_answers >= 0 {
                            self.yes_answers += 1;
                        }
                        break;
                    }
                    b'n' | b'N' => {
                        ans = false;
                        self.yes_answers = -1;
                        break;
                    }
                    b'a' | b'A' => {
                        ans = true;
                        yes_all = true;
                        self.yes_answers = -1;
                        self.opt_yes = true;
                        break;
                    }
                    b'\n' | b' ' | 0x1b if def_yes.is_some() => {
                        self.yes_answers = -1;
                        break;
                    }
                    _ => {}
                },
            }
        }
        if yes_all {
            self.emit(sys, log, b"yes to all\n");
        } else if ans {
            self.emit(sys, log, b"yes\n");
        } else {
            self.emit(sys, log, b"no\n");
        }
        ans
    }

    pub fn fix_problem(
        &mut self,
        sys: &mut dyn Sys,
        log: &mut Vec<u8>,
        msg: &str,
        kind: Option<PromptKind>,
        preen_ok: bool,
        no_ok: bool,
        preen_nomsg: bool,
        latch: Option<LatchId>,
        fs_valid: &mut bool,
        problems_fixed: &mut bool,
    ) -> bool {
        if self.preen_halted {
            return false;
        }
        if let Some(lid) = latch {
            if !self.latched.contains_key(&lid) {
                match lid {
                    LatchId::BgChecksum => {
                        let lans = self.fix_problem(
                            sys,
                            log,
                            "One or more block group descriptor checksums are invalid.  ",
                            Some(PromptKind::Fix),
                            true,
                            false,
                            false,
                            None,
                            fs_valid,
                            problems_fixed,
                        );
                        self.latched.insert(LatchId::BgChecksum, Some(lans));
                    }
                    LatchId::Reloc => {
                        let sb_num = self.reloc_hint_sb;
                        if self.opt_preen && !self.preen_label.is_empty() {
                            let mut hdr = self.preen_label.clone();
                            hdr.extend_from_slice(b": ");
                            self.emit(sys, log, &hdr);
                        }
                        self.emit(
                            sys,
                            log,
                            format!(
                                "Note: if several inode or block bitmap blocks or part\n\
                                 of the inode table require relocation, you may wish to try\n\
                                 running e2fsck with the '-b {sb_num}' option first.  The problem\n\
                                 may lie only with the primary block group descriptors, and\n\
                                 the backup block group descriptors may be OK.\n\n"
                            )
                            .as_bytes(),
                        );
                        self.latched.insert(LatchId::Reloc, None);
                    }
                    LatchId::Ibitmap => {
                        if !self.opt_preen {
                            self.emit(sys, log, b"Inode bitmap differences: ");
                        }
                        self.latched.insert(LatchId::Ibitmap, Some(!self.opt_no));
                    }
                    LatchId::Bbitmap => {
                        if !self.opt_preen {
                            self.emit(sys, log, b"Block bitmap differences: ");
                        }
                        self.latched.insert(LatchId::Bbitmap, Some(!self.opt_no));
                    }
                    LatchId::TooBig => {
                        let ino_num = self.cur_ino;
                        let lans = self.fix_problem(
                            sys,
                            log,
                            &format!("Inode {ino_num} is too big.  "),
                            Some(PromptKind::Truncate),
                            true,
                            false,
                            false,
                            None,
                            fs_valid,
                            problems_fixed,
                        );
                        self.latched.insert(LatchId::TooBig, Some(lans));
                    }
                    LatchId::Block => {
                        let ino_num = self.cur_ino;
                        let lans = self.fix_problem(
                            sys,
                            log,
                            &format!("Inode {ino_num} has illegal block(s).  "),
                            Some(PromptKind::Clear),
                            false,
                            false,
                            false,
                            None,
                            fs_valid,
                            problems_fixed,
                        );
                        self.latched.insert(LatchId::Block, Some(lans));
                    }
                    LatchId::Bblock => {
                        let lans = self.fix_problem(
                            sys,
                            log,
                            "Bad block inode has illegal block(s).  ",
                            Some(PromptKind::Clear),
                            false,
                            false,
                            false,
                            None,
                            fs_valid,
                            problems_fixed,
                        );
                        self.latched.insert(LatchId::Bblock, Some(lans));
                    }
                    _ => {}
                }
            }
        }
        let suppress = preen_nomsg && self.opt_preen;
        if !suppress && !msg.is_empty() {
            if self.opt_preen && !self.preen_label.is_empty() {
                let mut hdr = self.preen_label.clone();
                hdr.extend_from_slice(b": ");
                self.emit(sys, log, &hdr);
            }
            self.emit(sys, log, msg.as_bytes());
        }
        let Some(k) = kind else {
            return !self.opt_no;
        };
        if self.opt_preen && !preen_ok {
            self.emit_err(
                sys,
                log,
                format!(
                    "\n\n{}: UNEXPECTED INCONSISTENCY; RUN fsck MANUALLY.\n\t(i.e., without -a or -p options)\n",
                    String_lossy(&self.preen_label)
                )
                .as_bytes(),
            );
            *fs_valid = false;
            self.any_uncorrected = true;
            self.preen_halted = true;
            return false;
        }
        let mut print_answer = false;
        let ans = if self.opt_preen {
            if !preen_nomsg {
                print_answer = true;
            }
            true
        } else if let Some(lid) = latch {
            if let Some(Some(prev)) = self.latched.get(&lid).copied() {
                print_answer = true;
                prev
            } else {
                self.ask_yn(sys, log, k.ask_str(), Some(true))
            }
        } else {
            self.ask_yn(sys, log, k.ask_str(), Some(true))
        };
        if !ans && !no_ok {
            *fs_valid = false;
            self.any_uncorrected = true;
        }
        if print_answer && !suppress {
            self.emit(
                sys,
                log,
                format!("{}.\n", if ans { k.preen_str() } else { "IGNORED" }).as_bytes(),
            );
        }
        if ans {
            *problems_fixed = true;
        }
        ans
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QuotaType {
    Usr = 0,
    Grp = 1,
    Prj = 2,
}

impl QuotaType {
    pub fn magic(self) -> u32 {
        match self {
            Self::Usr => 0xd9c0_1f11,
            Self::Grp => 0xd9c0_1927,
            Self::Prj => 0xd9c0_3f14,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Usr => "user",
            Self::Grp => "group",
            Self::Prj => "project",
        }
    }
    pub fn inum(self, sb: &SuperBlock) -> u32 {
        match self {
            Self::Usr => sb.usr_quota_inum(),
            Self::Grp => sb.grp_quota_inum(),
            Self::Prj => sb.prj_quota_inum(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct QuotaDquot {
    pub id: u32,
    pub ihardlimit: u64,
    pub isoftlimit: u64,
    pub curinodes: u64,
    pub bhardlimit: u64,
    pub bsoftlimit: u64,
    pub curspace: u64,
    pub btime: u64,
    pub itime: u64,
}

#[derive(Clone, Debug)]
pub struct JournalRecoveryOutcome {
    pub log: Vec<u8>,
    pub stderr_msg: Vec<u8>,
    pub corrupt_csum_err: bool,
    pub io_or_arg_err: bool,
    pub txn_corrupt_aborted: bool,
    pub fixed: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ExtentRow {
    pub level: u16,
    pub max_depth: u16,
    pub curr_entry: usize,
    pub num_entries: usize,
    pub is_leaf: bool,
    pub lblk: u32,
    pub len: u32,
    pub pblk: u64,
    pub uninit: bool,
}

#[derive(Clone)]
enum ExtPayload {
    Index(Vec<(u32, u64, ExtentNode)>),
    Leaf(Vec<ExtentLeaf>),
}

#[derive(Clone)]
struct ExtentNode {
    blk: Option<u64>,
    max_entries: usize,
    depth: u16,
    payload: ExtPayload,
}

impl ExtentNode {
    fn load(fs: &mut Ext2Fs<'_>, inode: &Inode) -> Result<Self, i32> {
        let root = inode.inline_bytes();
        Self::load_buf(fs, None, 4, &root)
    }

    fn load_buf(
        fs: &mut Ext2Fs<'_>,
        blk: Option<u64>,
        default_max: usize,
        buf: &[u8],
    ) -> Result<Self, i32> {
        if buf.len() < 12 || r16(buf, 0) != EXT3_EXT_MAGIC {
            return Err(5);
        }
        let entries = r16(buf, 2) as usize;
        let max_e = (r16(buf, 4) as usize).max(default_max);
        let depth = r16(buf, 6);
        if entries > max_e || 12 + entries * 12 > buf.len() {
            return Err(5);
        }
        let bsize = fs.block_size();
        let disk_max = (bsize - 16) / 12;
        if depth == 0 {
            let mut leaves = Vec::with_capacity(entries);
            for i in 0..entries {
                let off = 12 + i * 12;
                leaves.push(ExtentLeaf {
                    ee_block: r32(buf, off),
                    ee_len: r16(buf, off + 4),
                    ee_start: (r32(buf, off + 8) as u64) | ((r16(buf, off + 6) as u64) << 32),
                });
            }
            Ok(Self {
                blk,
                max_entries: if blk.is_none() { 4 } else { max_e },
                depth: 0,
                payload: ExtPayload::Leaf(leaves),
            })
        } else {
            let mut idxs = Vec::with_capacity(entries);
            for i in 0..entries {
                let off = 12 + i * 12;
                let ei_lblk = r32(buf, off);
                let child_blk = (r32(buf, off + 4) as u64) | ((r16(buf, off + 8) as u64) << 32);
                let mut cbuf = vec![0u8; bsize];
                fs.read_block(child_blk, &mut cbuf)?;
                let child = Self::load_buf(fs, Some(child_blk), disk_max, &cbuf)?;
                idxs.push((ei_lblk, child_blk, child));
            }
            Ok(Self {
                blk,
                max_entries: if blk.is_none() { 4 } else { max_e },
                depth,
                payload: ExtPayload::Index(idxs),
            })
        }
    }

    fn first_lblk(&self) -> Option<u32> {
        match &self.payload {
            ExtPayload::Leaf(v) => v.first().map(|e| e.ee_block),
            ExtPayload::Index(v) => v.first().map(|e| e.0),
        }
    }

    fn len(&self) -> usize {
        match &self.payload {
            ExtPayload::Leaf(v) => v.len(),
            ExtPayload::Index(v) => v.len(),
        }
    }

    fn refresh_keys(&mut self) {
        if let ExtPayload::Index(ref mut v) = self.payload {
            for entry in v.iter_mut() {
                entry.2.refresh_keys();
                if let Some(k) = entry.2.first_lblk() {
                    entry.0 = k;
                }
            }
        }
    }

    fn save(&mut self, fs: &mut Ext2Fs<'_>, ino: u32, inode: &mut Inode) -> Result<(), i32> {
        self.refresh_keys();
        let bsize = fs.block_size();
        let mut root = [0u8; 60];
        self.encode_into(fs, ino, inode.generation, bsize, &mut root)?;
        inode.set_inline_bytes(&root);
        Ok(())
    }

    fn encode_into(
        &self,
        fs: &mut Ext2Fs<'_>,
        ino: u32,
        gen_num: u32,
        bsize: usize,
        out: &mut [u8],
    ) -> Result<(), i32> {
        out.fill(0);
        w16(out, 0, EXT3_EXT_MAGIC);
        w16(out, 2, self.len() as u16);
        w16(out, 4, self.max_entries as u16);
        w16(out, 6, self.depth);
        match &self.payload {
            ExtPayload::Leaf(v) => {
                for (i, ex) in v.iter().enumerate() {
                    let off = 12 + i * 12;
                    w32(out, off, ex.ee_block);
                    w16(out, off + 4, ex.ee_len);
                    w16(out, off + 6, (ex.ee_start >> 32) as u16);
                    w32(out, off + 8, ex.ee_start as u32);
                }
            }
            ExtPayload::Index(v) => {
                for (i, (lblk, child_blk, child)) in v.iter().enumerate() {
                    let mut cbuf = vec![0u8; bsize];
                    child.encode_into(fs, ino, gen_num, bsize, &mut cbuf)?;
                    fs.update_extent_block_csum(&mut cbuf, ino, gen_num);
                    fs.write_block(*child_blk, &cbuf)?;
                    let off = 12 + i * 12;
                    w32(out, off, *lblk);
                    w32(out, off + 4, *child_blk as u32);
                    w16(out, off + 8, (*child_blk >> 32) as u16);
                }
            }
        }
        Ok(())
    }

    fn collect_leaves(&self, out: &mut Vec<ExtentLeaf>) {
        match &self.payload {
            ExtPayload::Leaf(v) => out.extend_from_slice(v),
            ExtPayload::Index(v) => {
                for (_, _, c) in v {
                    c.collect_leaves(out);
                }
            }
        }
    }

    fn node_split_goal(&self, fs: &mut Ext2Fs<'_>, ino: u32, inode: &Inode) -> u64 {
        let cr = fs.sb.cluster_ratio();
        let cmask = cr - 1;
        let first_pblk = match &self.payload {
            ExtPayload::Leaf(v) => v.first().map(|ex| ex.ee_start).unwrap_or(0),
            ExtPayload::Index(v) => v.first().map(|ix| ix.1).unwrap_or(0),
        };
        let mut goal_blk = if first_pblk >= cr {
            (first_pblk - cr) & !cmask
        } else {
            0
        };
        if goal_blk == 0 || goal_blk >= fs.sb.blocks_count() {
            goal_blk = fs.find_inode_goal(ino, inode, 0);
        }
        goal_blk
    }

    fn split_root_if_full(
        &mut self,
        fs: &mut Ext2Fs<'_>,
        inode: &mut Inode,
        goal: u64,
    ) -> Result<(), i32> {
        if self.blk.is_some() || self.len() < self.max_entries {
            return Ok(());
        }
        let bsize = fs.block_size();
        let disk_max = (bsize - 16) / 12;
        let new_blk = fs.alloc_block_from_goal(goal, true)?;
        let add_sects = fs.sb.cluster_ratio() * ((bsize / 512) as u64);
        inode.blocks_512 += add_sects;
        let old_depth = self.depth;
        let old_payload = core::mem::replace(&mut self.payload, ExtPayload::Leaf(Vec::new()));
        let child = ExtentNode {
            blk: Some(new_blk),
            max_entries: disk_max,
            depth: old_depth,
            payload: old_payload,
        };
        let key = child.first_lblk().unwrap_or(0);
        self.depth = old_depth + 1;
        self.payload = ExtPayload::Index(vec![(key, new_blk, child)]);
        Ok(())
    }

    fn insert_leaf(
        &mut self,
        fs: &mut Ext2Fs<'_>,
        ino: u32,
        inode: &mut Inode,
        leaf: ExtentLeaf,
    ) -> Result<(), i32> {
        if self.blk.is_none() && self.depth == 0 && self.len() >= self.max_entries {
            let split_goal = self.node_split_goal(fs, ino, inode);
            self.split_root_if_full(fs, inode, split_goal)?;
        }
        self.insert_leaf_rec(fs, ino, inode, leaf, true)?;
        Ok(())
    }

    fn insert_leaf_rec(
        &mut self,
        fs: &mut Ext2Fs<'_>,
        ino: u32,
        inode: &mut Inode,
        leaf: ExtentLeaf,
        at_right_edge: bool,
    ) -> Result<Option<(u32, u64, ExtentNode)>, i32> {
        let bsize = fs.block_size();
        let disk_max = (bsize - 16) / 12;
        let add_sects = fs.sb.cluster_ratio() * ((bsize / 512) as u64);
        let pre_goal = if self.len() >= self.max_entries {
            Some(self.node_split_goal(fs, ino, inode))
        } else {
            None
        };
        match &mut self.payload {
            ExtPayload::Leaf(v) => {
                let pos = v.partition_point(|e| e.ee_block < leaf.ee_block);
                v.insert(pos, leaf);
                if self.blk.is_some() && v.len() > self.max_entries {
                    let tocopy = if at_right_edge && pos == v.len() - 1 {
                        2.min(v.len() - 1)
                    } else {
                        v.len() / 2
                    };
                    let split_at = v.len() - tocopy;
                    let right_v = v.split_off(split_at);
                    let r_lblk = right_v[0].ee_block;
                    let g = pre_goal.unwrap_or_else(|| fs.find_inode_goal(ino, inode, 0));
                    let new_blk = fs.alloc_block_from_goal(g, true)?;
                    inode.blocks_512 += add_sects;
                    let right_node = ExtentNode {
                        blk: Some(new_blk),
                        max_entries: disk_max,
                        depth: 0,
                        payload: ExtPayload::Leaf(right_v),
                    };
                    return Ok(Some((r_lblk, new_blk, right_node)));
                }
                Ok(None)
            }
            ExtPayload::Index(v) => {
                if v.is_empty() {
                    let g = fs.find_inode_goal(ino, inode, 0);
                    let new_blk = fs.alloc_block_from_goal(g, true)?;
                    inode.blocks_512 += add_sects;
                    let child = ExtentNode {
                        blk: Some(new_blk),
                        max_entries: disk_max,
                        depth: self.depth - 1,
                        payload: ExtPayload::Leaf(vec![leaf]),
                    };
                    v.push((leaf.ee_block, new_blk, child));
                    return Ok(None);
                }
                let mut idx = 0usize;
                for (i, (k, _, _)) in v.iter().enumerate() {
                    if *k <= leaf.ee_block {
                        idx = i;
                    } else {
                        break;
                    }
                }
                let child_at_right = at_right_edge && idx == v.len() - 1;
                let res = v[idx]
                    .2
                    .insert_leaf_rec(fs, ino, inode, leaf, child_at_right)?;
                if let Some(k) = v[idx].2.first_lblk() {
                    v[idx].0 = k;
                }
                if let Some((rk, rb, rn)) = res {
                    if self.blk.is_none() && v.len() >= self.max_entries {
                        let split_goal = pre_goal.unwrap_or_else(|| fs.find_inode_goal(ino, inode, 0));
                        self.split_root_if_full(fs, inode, split_goal)?;
                        if let ExtPayload::Index(ref mut root_v) = self.payload {
                            if let ExtPayload::Index(ref mut child_v) = root_v[0].2.payload {
                                child_v.insert(idx + 1, (rk, rb, rn));
                            }
                            if let Some(k) = root_v[0].2.first_lblk() {
                                root_v[0].0 = k;
                            }
                        }
                        return Ok(None);
                    }
                    v.insert(idx + 1, (rk, rb, rn));
                    if self.blk.is_some() && v.len() > self.max_entries {
                        let tocopy = v.len() / 2;
                        let split_at = v.len() - tocopy;
                        let right_v = v.split_off(split_at);
                        let r_lblk = right_v[0].0;
                        let g = pre_goal.unwrap_or_else(|| fs.find_inode_goal(ino, inode, 0));
                        let new_blk = fs.alloc_block_from_goal(g, true)?;
                        inode.blocks_512 += add_sects;
                        let right_node = ExtentNode {
                            blk: Some(new_blk),
                            max_entries: disk_max,
                            depth: self.depth,
                            payload: ExtPayload::Index(right_v),
                        };
                        return Ok(Some((r_lblk, new_blk, right_node)));
                    }
                }
                Ok(None)
            }
        }
    }

    fn replace_leaf_by_lblk(&mut self, orig_lblk: u32, updated: ExtentLeaf) -> bool {
        match &mut self.payload {
            ExtPayload::Leaf(v) => {
                if let Some(ex) = v.iter_mut().find(|e| e.ee_block == orig_lblk) {
                    *ex = updated;
                    return true;
                }
                false
            }
            ExtPayload::Index(v) => {
                for (k, _, c) in v.iter_mut() {
                    if c.replace_leaf_by_lblk(orig_lblk, updated) {
                        if let Some(nk) = c.first_lblk() {
                            *k = nk;
                        }
                        return true;
                    }
                }
                false
            }
        }
    }

    fn delete_leaf_by_lblk(&mut self, fs: &mut Ext2Fs<'_>, inode: &mut Inode, lblk: u32) -> bool {
        let bsize = fs.block_size();
        let sub_sects = fs.sb.cluster_ratio() * ((bsize / 512) as u64);
        match &mut self.payload {
            ExtPayload::Leaf(v) => {
                if let Some(pos) = v.iter().position(|e| e.ee_block == lblk) {
                    v.remove(pos);
                    return true;
                }
                false
            }
            ExtPayload::Index(v) => {
                for i in 0..v.len() {
                    if v[i].2.delete_leaf_by_lblk(fs, inode, lblk) {
                        if v[i].2.len() == 0 && v[i].2.blk.is_some() {
                            let b = v[i].1;
                            let _ = fs.free_block(b);
                            inode.blocks_512 = inode.blocks_512.saturating_sub(sub_sects);
                            v.remove(i);
                            if v.is_empty() && self.blk.is_none() {
                                self.depth = 0;
                                self.payload = ExtPayload::Leaf(Vec::new());
                                return true;
                            }
                        } else if let Some(nk) = v[i].2.first_lblk() {
                            v[i].0 = nk;
                        }
                        return true;
                    }
                }
                false
            }
        }
    }

    fn level_stats(&self, level: usize, counts: &mut [usize], maxes: &mut [usize]) {
        if level < counts.len() {
            counts[level] += self.len();
            maxes[level] += self.max_entries;
        }
        if let ExtPayload::Index(v) = &self.payload {
            for (_, _, child) in v {
                child.level_stats(level + 1, counts, maxes);
            }
        }
    }

    fn collect_rows(&self, max_depth: u16, level: u16, end_blk: u64, out: &mut Vec<ExtentRow>) {
        match &self.payload {
            ExtPayload::Leaf(v) => {
                let n = v.len();
                for (i, ex) in v.iter().enumerate() {
                    out.push(ExtentRow {
                        level,
                        max_depth,
                        curr_entry: i + 1,
                        num_entries: n,
                        is_leaf: true,
                        lblk: ex.ee_block,
                        len: ex.actual_len(),
                        pblk: ex.ee_start,
                        uninit: ex.is_uninit(),
                    });
                }
            }
            ExtPayload::Index(v) => {
                let n = v.len();
                for (i, (lblk, child_blk, child)) in v.iter().enumerate() {
                    let next_end = if i + 1 < n {
                        v[i + 1].0 as u64
                    } else {
                        end_blk
                    };
                    let len_u32 = next_end.wrapping_sub(*lblk as u64) as u32;
                    out.push(ExtentRow {
                        level,
                        max_depth,
                        curr_entry: i + 1,
                        num_entries: n,
                        is_leaf: false,
                        lblk: *lblk,
                        len: len_u32,
                        pblk: *child_blk,
                        uninit: false,
                    });
                    child.collect_rows(max_depth, level + 1, next_end, out);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ExtentLeaf {
    pub ee_block: u32,
    pub ee_len: u16,
    pub ee_start: u64,
}

impl ExtentLeaf {
    pub fn actual_len(&self) -> u32 {
        if self.ee_len > 0x8000 {
            (self.ee_len - 0x8000) as u32
        } else {
            self.ee_len as u32
        }
    }
    pub fn is_uninit(&self) -> bool {
        self.ee_len > 0x8000
    }
}

pub fn test_bit(bm: &[u8], idx: usize) -> bool {
    let byte = idx / 8;
    let bit = idx % 8;
    byte < bm.len() && (bm[byte] & (1 << bit)) != 0
}

pub fn set_bit(bm: &mut [u8], idx: usize) {
    let byte = idx / 8;
    let bit = idx % 8;
    if byte < bm.len() {
        bm[byte] |= 1 << bit;
    }
}

pub fn clear_bit(bm: &mut [u8], idx: usize) {
    let byte = idx / 8;
    let bit = idx % 8;
    if byte < bm.len() {
        bm[byte] &= !(1 << bit);
    }
}

pub fn test_bit_range_all_clear(bm: &[u8], start: usize, end: usize) -> bool {
    if start >= end || start / 8 >= bm.len() {
        return true;
    }
    let end = end.min(bm.len() * 8);
    let mut idx = start;
    while idx < end && (idx & 7) != 0 {
        if test_bit(bm, idx) {
            return false;
        }
        idx += 1;
    }
    while idx + 8 <= end {
        if bm[idx / 8] != 0 {
            return false;
        }
        idx += 8;
    }
    while idx < end {
        if test_bit(bm, idx) {
            return false;
        }
        idx += 1;
    }
    true
}

pub fn set_bit_range_count_new(bm: &mut [u8], start: usize, end: usize) -> u32 {
    if start >= end || start / 8 >= bm.len() {
        return 0;
    }
    let end = end.min(bm.len() * 8);
    let mut newly = 0u32;
    let mut idx = start;
    while idx < end && (idx & 7) != 0 {
        if !test_bit(bm, idx) {
            set_bit(bm, idx);
            newly += 1;
        }
        idx += 1;
    }
    while idx + 8 <= end {
        let byte = idx / 8;
        let unset = (!bm[byte]).count_ones();
        if unset != 0 {
            bm[byte] = 0xFF;
            newly += unset;
        }
        idx += 8;
    }
    while idx < end {
        if !test_bit(bm, idx) {
            set_bit(bm, idx);
            newly += 1;
        }
        idx += 1;
    }
    newly
}

pub fn set_bits_to_end(bm: &mut [u8], start: usize) {
    let byte = start / 8;
    if byte >= bm.len() {
        return;
    }
    let rem = start & 7;
    if rem != 0 {
        bm[byte] |= !((1u8 << rem) - 1);
        if byte + 1 < bm.len() {
            bm[byte + 1..].fill(0xFF);
        }
    } else {
        bm[byte..].fill(0xFF);
    }
}

pub fn check_and_fix_padding_bits(bm: &mut [u8], start: usize, fix: bool) -> bool {
    let byte = start / 8;
    if byte >= bm.len() {
        return false;
    }
    let rem = start & 7;
    let mut bad = false;
    if rem != 0 {
        let mask = !((1u8 << rem) - 1);
        if (bm[byte] & mask) != mask {
            bad = true;
            if fix {
                bm[byte] |= mask;
            }
        }
        if byte + 1 < bm.len() && bm[byte + 1..].iter().any(|&b| b != 0xFF) {
            bad = true;
            if fix {
                bm[byte + 1..].fill(0xFF);
            }
        }
    } else if bm[byte..].iter().any(|&b| b != 0xFF) {
        bad = true;
        if fix {
            bm[byte..].fill(0xFF);
        }
    }
    bad
}

pub fn mmp_checksum_le(csum_seed: u32, mmp_buf: &[u8]) -> u32 {
    crc32c_le(csum_seed, &mmp_buf[..mmp_buf.len().min(0x3FC)])
}

pub struct Ext2Fs<'a> {
    pub sys: &'a mut dyn Sys,
    pub fd: i32,
    pub rw: bool,
    pub dev_offset: u64,
    pub sb: SuperBlock,
    pub groups: Vec<GroupDesc>,
    pub dirty_sb: bool,
    pub dirty_gdt: bool,
    pub is_image_file: bool,
    pub image_block_bmaps: Option<Vec<Vec<u8>>>,
    pub image_inode_bmaps: Option<Vec<Vec<u8>>>,
    pub undo: Option<&'a mut UndoRecorder>,
    pub bytes_written: u64,
    pub skip_gdt_csum_update: bool,
    pub master_sb_only: bool,
    pub mmp_cmp: Option<Vec<u8>>,
}

/// Matches `lib/ext2fs/openfs.c:501-514`: opening via backup superblock clears
/// UNINIT flags and refreshes group checksums because backup GDTs do not track
/// runtime uninit state reliably.
fn clear_uninit_on_backup_sb(
    sb: &SuperBlock,
    groups: &mut [GroupDesc],
    rw: bool,
    superblock_hint: Option<u64>,
    superblock_only: bool,
) -> bool {
    if superblock_only
        || !superblock_hint.is_some_and(|s| s > 1)
        || !sb.has_ro_compat(RO_COMPAT_GDT_CSUM | RO_COMPAT_METADATA_CSUM)
    {
        return false;
    }
    for (g, gd) in groups.iter_mut().enumerate() {
        gd.flags &= !(BG_BLOCK_UNINIT | BG_INODE_UNINIT);
        gd.itable_unused = 0;
        gd.update_checksum(sb, g as u32);
    }
    rw
}

impl<'a> Ext2Fs<'a> {
    pub fn open(
        sys: &'a mut dyn Sys,
        fd: i32,
        rw: bool,
        block_size_hint: Option<usize>,
        superblock_hint: Option<u64>,
        dev_offset: u64,
    ) -> Result<Self, i32> {
        let mut sb = SuperBlock::default();
        match (superblock_hint, block_size_hint) {
            (Some(blk), None) => {
                let mut found = false;
                for &try_bsz in &[1024usize, 2048, 4096, 8192, 16384, 32768, 65536] {
                    let off = dev_offset + blk * try_bsz as u64;
                    if pread_exact(sys, fd, &mut sb.raw, off).is_ok()
                        && sb.magic() == EXT2_SUPER_MAGIC
                        && sb.log_block_size() <= 6
                        && sb.block_size() == try_bsz
                    {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Err(22);
                }
            }
            (Some(blk), Some(bsz)) => {
                pread_exact(sys, fd, &mut sb.raw, dev_offset + blk * bsz as u64)?;
            }
            (None, _) => {
                pread_exact(sys, fd, &mut sb.raw, dev_offset + 1024)?;
            }
        }
        if sb.magic() != EXT2_SUPER_MAGIC {
            return Err(22);
        }
        let log_bsize = sb.log_block_size();
        if log_bsize > 6 {
            return Err(22);
        }
        let bsize = sb.block_size();
        if let Some(hint) = block_size_hint {
            if hint != bsize {
                return Err(22);
            }
        }
        if (sb.feature_incompat() & INCOMPAT_JOURNAL_DEV) != 0 {
            return Ok(Self {
                sys,
                fd,
                rw,
                dev_offset,
                sb,
                groups: Vec::new(),
                dirty_sb: false,
                dirty_gdt: false,
                is_image_file: false,
                image_block_bmaps: None,
                image_inode_bmaps: None,
                undo: None,
                bytes_written: 0,
                skip_gdt_csum_update: false,
                master_sb_only: false,
                mmp_cmp: None,
            });
        }
        if sb.blocks_per_group() == 0 || sb.inodes_per_group() == 0 || sb.blocks_count() == 0 {
            return Err(22);
        }

        let gcount = sb.group_count();
        let desc_sz = sb.desc_size();
        let is_64 = sb.has_incompat(INCOMPAT_64BIT);
        let gdt_blocks = sb.gdt_blocks();
        let sb_blk = superblock_hint.unwrap_or(sb.first_data_block() as u64);
        let mut gdt_buf = vec![0u8; gdt_blocks * bsize];
        for b in 0..gdt_blocks {
            let loc = sb.descriptor_block_loc(sb_blk, b);
            pread_exact(
                sys,
                fd,
                &mut gdt_buf[b * bsize..(b + 1) * bsize],
                dev_offset + loc * bsize as u64,
            )?;
        }
        let mut groups = Vec::with_capacity(gcount);
        for g in 0..gcount {
            let off = g * desc_sz;
            groups.push(GroupDesc::decode(&gdt_buf[off..off + desc_sz], is_64));
        }
        let backup_dirty = clear_uninit_on_backup_sb(&sb, &mut groups, rw, superblock_hint, false);

        Ok(Self {
            sys,
            fd,
            rw,
            dev_offset,
            sb,
            groups,
            dirty_sb: backup_dirty,
            dirty_gdt: false,
            is_image_file: false,
            image_block_bmaps: None,
            image_inode_bmaps: None,
            undo: None,
            bytes_written: 0,
            skip_gdt_csum_update: false,
            master_sb_only: false,
            mmp_cmp: None,
        })
    }

    /// Open a filesystem for `e2fsck` with libext2fs-matching validation error codes and flags.
    pub fn open_fsck(
        sys: &'a mut dyn Sys,
        fd: i32,
        rw: bool,
        block_size_hint: Option<usize>,
        superblock_hint: Option<u64>,
        ignore_sb_errors: bool,
        superblock_only: bool,
    ) -> Result<Self, i32> {
        let mut sb = SuperBlock::default();
        match (superblock_hint, block_size_hint) {
            (Some(blk), None) => {
                let mut found = false;
                for &try_bsz in &[1024usize, 2048, 4096, 8192, 16384, 32768, 65536] {
                    let off = blk * try_bsz as u64;
                    if pread_exact(sys, fd, &mut sb.raw, off).is_ok()
                        && sb.magic() == EXT2_SUPER_MAGIC
                        && sb.log_block_size() <= 6
                        && sb.block_size() == try_bsz
                    {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Err(EXT2_ET_BAD_MAGIC);
                }
            }
            (Some(blk), Some(bsz)) => {
                pread_exact(sys, fd, &mut sb.raw, blk * bsz as u64)
                    .map_err(|_| EXT2_ET_UNEXPECTED_BLOCK_SIZE)?;
            }
            (None, _) => {
                pread_exact(sys, fd, &mut sb.raw, 1024)
                    .map_err(|_| EXT2_ET_UNEXPECTED_BLOCK_SIZE)?;
            }
        }
        if sb.magic() != EXT2_SUPER_MAGIC {
            return Err(EXT2_ET_BAD_MAGIC);
        }
        if !ignore_sb_errors && sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            if sb.checksum_type() != 1 || crc32c_le(!0u32, &sb.raw[..0x3FC]) != r32(&sb.raw, 0x3FC) {
                return Err(EXT2_ET_SB_CSUM_INVALID);
            }
        }
        if sb.rev_level() > 1 {
            return Err(EXT2_ET_REV_TOO_HIGH);
        }
        let log_bsize = sb.log_block_size();
        let log_csize = sb.log_cluster_size();
        if log_bsize > 6
            || log_csize > 16
            || log_bsize > log_csize
            || sb.log_groups_per_flex() > 31
            || (!sb.has_ro_compat(RO_COMPAT_BIGALLOC) && log_bsize != log_csize)
        {
            return Err(EXT2_ET_CORRUPT_SUPERBLOCK);
        }
        let bsize = sb.block_size();
        if let Some(hint) = block_size_hint {
            if hint != bsize {
                return Err(EXT2_ET_UNEXPECTED_BLOCK_SIZE);
            }
        }
        let raw_isize = sb.raw_inode_size();
        if sb.rev_level() > EXT2_GOOD_OLD_REV
            && (raw_isize < 128 || raw_isize > bsize || !raw_isize.is_power_of_two())
        {
            if !ignore_sb_errors {
                return Err(EXT2_ET_CORRUPT_SUPERBLOCK);
            }
        }
        if sb.has_incompat(INCOMPAT_64BIT) {
            let rds = sb.raw_desc_size();
            if rds == 0
                || (!ignore_sb_errors && (rds > 1024 || rds < 64 || !rds.is_power_of_two()))
            {
                return Err(EXT2_ET_BAD_DESC_SIZE);
            }
        }
        if sb.has_incompat(INCOMPAT_JOURNAL_DEV) {
            return Ok(Self {
                sys,
                fd,
                rw,
                dev_offset: 0,
                sb,
                groups: Vec::new(),
                dirty_sb: false,
                dirty_gdt: false,
                is_image_file: false,
                image_block_bmaps: None,
                image_inode_bmaps: None,
                undo: None,
                bytes_written: 0,
                skip_gdt_csum_update: false,
                master_sb_only: true,
                mmp_cmp: None,
            });
        }
        let cr_bits = sb.cluster_ratio_bits();
        if (sb.clusters_per_group() << cr_bits) != sb.blocks_per_group() {
            return Err(EXT2_ET_CORRUPT_SUPERBLOCK);
        }
        if sb.blocks_per_group() < 8
            || sb.inodes_per_group() == 0
            || sb.blocks_count() == 0
            || (sb.first_data_block() as u64) >= sb.blocks_count()
        {
            return Err(EXT2_ET_CORRUPT_SUPERBLOCK);
        }
        let gcount = sb.group_count();
        if !ignore_sb_errors
            && (gcount as u64) * (sb.inodes_per_group() as u64) != sb.inodes_count() as u64
        {
            return Err(EXT2_ET_CORRUPT_SUPERBLOCK);
        }
        let gdt_blocks = sb.gdt_blocks();
        if !ignore_sb_errors
            && sb.has_incompat(INCOMPAT_META_BG)
            && sb.first_meta_bg() > gdt_blocks as u32
        {
            return Err(EXT2_ET_CORRUPT_SUPERBLOCK);
        }
        let desc_sz = if sb.has_incompat(INCOMPAT_64BIT) {
            sb.raw_desc_size().max(32)
        } else {
            32
        };
        let is_64 = sb.has_incompat(INCOMPAT_64BIT);
        let sb_blk = superblock_hint.unwrap_or(sb.first_data_block() as u64);
        let mut gdt_buf = vec![0u8; gdt_blocks * bsize];
        if !superblock_only {
            for b in 0..gdt_blocks {
                let loc = sb.descriptor_block_loc(sb_blk, b);
                pread_exact(
                    sys,
                    fd,
                    &mut gdt_buf[b * bsize..(b + 1) * bsize],
                    loc * bsize as u64,
                )
                .map_err(|_| EXT2_ET_UNEXPECTED_BLOCK_SIZE)?;
            }
        }
        let mut groups = Vec::with_capacity(gcount);
        for g in 0..gcount {
            if superblock_only {
                groups.push(GroupDesc::default());
            } else {
                let off = g * desc_sz;
                let end = (off + desc_sz).min(gdt_buf.len());
                if off < gdt_buf.len() {
                    groups.push(GroupDesc::decode(&gdt_buf[off..end], is_64));
                } else {
                    groups.push(GroupDesc::default());
                }
            }
        }
        let backup_dirty =
            clear_uninit_on_backup_sb(&sb, &mut groups, rw, superblock_hint, superblock_only);
        Ok(Self {
            sys,
            fd,
            rw,
            dev_offset: 0,
            sb,
            groups,
            dirty_sb: backup_dirty,
            dirty_gdt: false,
            is_image_file: false,
            image_block_bmaps: None,
            image_inode_bmaps: None,
            undo: None,
            bytes_written: 0,
            skip_gdt_csum_update: false,
            master_sb_only: true,
            mmp_cmp: None,
        })
    }

    /// Mirrors `lib/ext2fs/check_desc.c:ext2fs_check_desc` in O(ng log ng) interval space.
    pub fn check_desc(&self) -> Result<(), i32> {
        let rds = self.sb.raw_desc_size();
        if rds != 0 && !rds.is_power_of_two() {
            return Err(EXT2_ET_BAD_DESC_SIZE);
        }
        let fdb = self.sb.first_data_block() as u64;
        let blocks_count = self.sb.blocks_count();
        if blocks_count == 0 || fdb >= blocks_count {
            return Err(EXT2_ET_CORRUPT_SUPERBLOCK);
        }
        // Map of start_blk -> end_blk_inclusive for claimed metadata spans.
        let mut claimed: BTreeMap<u64, u64> = BTreeMap::new();
        let insert_span =
            |claimed: &mut BTreeMap<u64, u64>, s: u64, len: u64, reserve_only: bool| -> bool {
                if len == 0 {
                    return true;
                }
                let Some(e) = s.checked_add(len - 1) else {
                    return false;
                };
                if e >= blocks_count {
                    return false;
                }
                if let Some((&ps, &pe)) = claimed.range(..=e).next_back() {
                    if pe >= s {
                        if !reserve_only {
                            return false;
                        }
                        if pe >= e {
                            return true;
                        }
                        claimed.insert(ps, e);
                        return true;
                    }
                }
                claimed.insert(s, e);
                true
            };
        for g in 0..self.groups.len() {
            let (sblk, old_desc, new_desc, _) = self.sb.super_and_bgd_loc(g);
            if let Some(sb_b) = sblk {
                let _ = insert_span(&mut claimed, sb_b, 1, true);
            }
            if let Some((ob, oc)) = old_desc {
                let _ = insert_span(&mut claimed, ob, oc, true);
                if !self.sb.has_incompat(INCOMPAT_META_BG) {
                    let _ = insert_span(
                        &mut claimed,
                        ob + oc,
                        self.sb.reserved_gdt_blocks() as u64,
                        true,
                    );
                }
            }
            if let Some(nb) = new_desc {
                let _ = insert_span(&mut claimed, nb, 1, true);
            }
        }
        let flex_bg = self.sb.has_incompat(INCOMPAT_FLEX_BG);
        let it_blocks = self.sb.itable_blocks_per_group() as u64;
        for g in 0..self.groups.len() {
            let (first_blk, last_blk) = if flex_bg {
                (fdb, blocks_count - 1)
            } else {
                let gf = self.group_first_block(g);
                let gc = self.group_blocks_count(g) as u64;
                if gc == 0 {
                    return Err(EXT2_ET_GDESC_BAD_BLOCK_MAP);
                }
                (gf, gf + gc - 1)
            };
            let bbm = self.groups[g].block_bitmap;
            if bbm < first_blk || bbm > last_blk || !insert_span(&mut claimed, bbm, 1, false) {
                return Err(EXT2_ET_GDESC_BAD_BLOCK_MAP);
            }
            let ibm = self.groups[g].inode_bitmap;
            if ibm < first_blk || ibm > last_blk || !insert_span(&mut claimed, ibm, 1, false) {
                return Err(EXT2_ET_GDESC_BAD_INODE_MAP);
            }
            let it = self.groups[g].inode_table;
            if it < first_blk
                || it.saturating_add(it_blocks.saturating_sub(1)) > last_blk
                || !insert_span(&mut claimed, it, it_blocks, false)
            {
                return Err(EXT2_ET_GDESC_BAD_INODE_TABLE);
            }
        }
        Ok(())
    }

    pub fn open_e2image(sys: &'a mut dyn Sys, fd: i32) -> Result<Self, i32> {
        let mut hdr = [0u8; 320];
        pread_exact(sys, fd, &mut hdr, 0)?;
        if r32(&hdr, 0) != EXT2_ET_MAGIC_E2IMAGE {
            return Err(22);
        }
        let off_super = r32(&hdr, 284) as u64;
        let off_inodemap = r32(&hdr, 292) as u64;
        let off_blockmap = r32(&hdr, 296) as u64;

        let mut sb = SuperBlock::default();
        pread_exact(sys, fd, &mut sb.raw, off_super)?;
        if sb.magic() != EXT2_SUPER_MAGIC {
            return Err(22);
        }
        let log_bsize = sb.log_block_size();
        if log_bsize > 6 {
            return Err(22);
        }
        let bsize = sb.block_size();
        if sb.blocks_per_group() == 0 || sb.inodes_per_group() == 0 || sb.blocks_count() == 0 {
            return Err(22);
        }

        let gcount = sb.group_count();
        let desc_sz = sb.desc_size();
        let is_64 = sb.has_incompat(INCOMPAT_64BIT);
        let gdt_blocks = sb.gdt_blocks();
        let mut gdt_buf = vec![0u8; gdt_blocks * bsize];
        pread_exact(sys, fd, &mut gdt_buf, off_super + bsize as u64)?;
        let mut groups = Vec::with_capacity(gcount);
        for g in 0..gcount {
            let off = g * desc_sz;
            groups.push(GroupDesc::decode(&gdt_buf[off..off + desc_sz], is_64));
        }

        let cpg_bytes = (sb.clusters_per_group() as usize).div_ceil(8);
        let ipg_bytes = (sb.inodes_per_group() as usize).div_ceil(8);
        let mut all_bbms = vec![0u8; gcount * cpg_bytes];
        let mut all_ibms = vec![0u8; gcount * ipg_bytes];
        let mut image_block_bmaps = Vec::with_capacity(gcount);
        let mut image_inode_bmaps = Vec::with_capacity(gcount);
        if pread_exact(sys, fd, &mut all_bbms, off_blockmap).is_ok() {
            for g in 0..gcount {
                let mut bm = vec![0u8; bsize];
                let s = g * cpg_bytes;
                let n = cpg_bytes.min(bsize);
                bm[..n].copy_from_slice(&all_bbms[s..s + n]);
                image_block_bmaps.push(bm);
            }
        }
        if pread_exact(sys, fd, &mut all_ibms, off_inodemap).is_ok() {
            for g in 0..gcount {
                let mut bm = vec![0u8; bsize];
                let s = g * ipg_bytes;
                let n = ipg_bytes.min(bsize);
                bm[..n].copy_from_slice(&all_ibms[s..s + n]);
                image_inode_bmaps.push(bm);
            }
        }

        Ok(Self {
            sys,
            fd,
            rw: false,
            dev_offset: 0,
            sb,
            groups,
            dirty_sb: false,
            dirty_gdt: false,
            is_image_file: true,
            image_block_bmaps: if image_block_bmaps.len() == gcount {
                Some(image_block_bmaps)
            } else {
                None
            },
            image_inode_bmaps: if image_inode_bmaps.len() == gcount {
                Some(image_inode_bmaps)
            } else {
                None
            },
            undo: None,
            bytes_written: 0,
            skip_gdt_csum_update: false,
            master_sb_only: false,
            mmp_cmp: None,
        })
    }

    pub fn mmp_verify_buf(&self, buf: &[u8]) -> Result<(), i32> {
        if buf.len() < 1024 || r32(buf, 0x00) != EXT4_MMP_MAGIC {
            return Err(1);
        }
        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM)
            && mmp_checksum_le(self.sb.csum_seed(), buf) != r32(buf, 0x3FC)
        {
            return Err(2);
        }
        Ok(())
    }

    pub fn mmp_clear(&mut self) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let mmp_blk = self.sb.mmp_block();
        if mmp_blk == 0 || mmp_blk >= self.sb.blocks_count() {
            return Err(22);
        }
        let nodename = self.sys.uname().map(|u| u.nodename).unwrap_or_default();
        let interval = self.sb.mmp_update_interval().max(5);
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u64;
        self.write_mmp_block(mmp_blk, EXT4_MMP_SEQ_CLEAN, now, &nodename, b"", interval)
    }

    /// Mirrors `lib/ext2fs/mmp.c:ext2fs_mmp_start` (sets `EXT4_MMP_SEQ_FSCK` and snapshots `mmp_cmp`).
    pub fn mmp_start(&mut self, dev_name: &[u8]) -> Result<(), i32> {
        if !self.sb.has_incompat(INCOMPAT_MMP) {
            return Ok(());
        }
        let mmp_blk = self.sb.mmp_block();
        if mmp_blk < self.sb.first_data_block() as u64 || mmp_blk >= self.sb.blocks_count() {
            return Err(22);
        }
        let buf = self.read_mmp_block(mmp_blk)?;
        self.mmp_verify_buf(&buf)?;
        let seq = r32(&buf, 0x04);
        if seq != EXT4_MMP_SEQ_CLEAN && (seq == EXT4_MMP_SEQ_FSCK || seq > EXT4_MMP_SEQ_MAX) {
            return Err(16);
        }
        if !self.rw {
            return Ok(());
        }
        let nodename = self.sys.uname().map(|u| u.nodename).unwrap_or_default();
        let interval = self.sb.mmp_update_interval().max(5);
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u64;
        self.write_mmp_block(mmp_blk, EXT4_MMP_SEQ_FSCK, now, &nodename, dev_name, interval)?;
        if let Ok(written) = self.read_mmp_block(mmp_blk) {
            self.mmp_cmp = Some(written);
        }
        Ok(())
    }

    /// Mirrors `lib/ext2fs/mmp.c:ext2fs_mmp_stop`: only clears MMP to CLEAN if unchanged since open.
    pub fn mmp_stop(&mut self) {
        if !self.sb.has_incompat(INCOMPAT_MMP) || !self.rw {
            return;
        }
        let Some(ref cmp) = self.mmp_cmp.clone() else {
            return;
        };
        let mmp_blk = self.sb.mmp_block();
        if mmp_blk < self.sb.first_data_block() as u64 || mmp_blk >= self.sb.blocks_count() {
            return;
        }
        let Ok(mut cur) = self.read_mmp_block(mmp_blk) else {
            return;
        };
        if self.mmp_verify_buf(&cur).is_err() || cur != *cmp {
            return;
        }
        w32(&mut cur, 0x04, EXT4_MMP_SEQ_CLEAN);
        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            let crc = mmp_checksum_le(self.sb.csum_seed(), &cur);
            w32(&mut cur, 0x3FC, crc);
        }
        let _ = self.write_block(mmp_blk, &cur);
        self.mmp_cmp = None;
    }

    pub fn write_mmp_block(
        &mut self,
        blk: u64,
        seq: u32,
        time_sec: u64,
        nodename: &[u8],
        bdevname: &[u8],
        check_interval: u16,
    ) -> Result<(), i32> {
        let bsize = self.block_size().max(1024);
        let mut buf = vec![0u8; bsize];
        w32(&mut buf, 0x00, EXT4_MMP_MAGIC);
        w32(&mut buf, 0x04, seq);
        w64(&mut buf, 0x08, time_sec);
        let nn = nodename.len().min(64);
        buf[0x10..0x10 + nn].copy_from_slice(&nodename[..nn]);
        let clean_dev = bdevname.strip_prefix(b"/dev/").unwrap_or(bdevname);
        let bn = clean_dev.len().min(32);
        buf[0x50..0x50 + bn].copy_from_slice(&clean_dev[..bn]);
        w16(&mut buf, 0x70, check_interval);
        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            let crc = mmp_checksum_le(self.sb.csum_seed(), &buf);
            w32(&mut buf, 0x3FC, crc);
        }
        self.write_block(blk, &buf)
    }

    pub fn read_mmp_block(&mut self, blk: u64) -> Result<Vec<u8>, i32> {
        let bsize = self.block_size().max(1024);
        let mut buf = vec![0u8; bsize];
        self.read_block(blk, &mut buf)?;
        Ok(buf)
    }

    pub fn block_size(&self) -> usize {
        self.sb.block_size()
    }

    pub fn read_block(&mut self, blk: u64, buf: &mut [u8]) -> Result<(), i32> {
        let bsize = self.block_size();
        if buf.len() < bsize {
            return Err(22);
        }
        pread_exact(
            self.sys,
            self.fd,
            &mut buf[..bsize],
            self.dev_offset + blk * bsize as u64,
        )
    }

    pub fn pwrite_dev(&mut self, data: &[u8], rel_offset: u64) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let bsize = self.block_size();
        if let Some(u) = self.undo.as_deref_mut() {
            u.set_fs_block_size(bsize);
            u.record_write(self.sys, self.fd, rel_offset, data.len())?;
        }
        pwrite_exact(self.sys, self.fd, data, self.dev_offset + rel_offset)?;
        self.bytes_written = self.bytes_written.saturating_add(data.len() as u64);
        Ok(())
    }

    pub fn write_block(&mut self, blk: u64, data: &[u8]) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let bsize = self.block_size();
        if data.len() < bsize {
            return Err(22);
        }
        self.pwrite_dev(&data[..bsize], blk * bsize as u64)
    }

    pub fn zero_block(&mut self, blk: u64) -> Result<(), i32> {
        let zeros = vec![0u8; self.block_size()];
        self.write_block(blk, &zeros)
    }

    pub fn group_of_block(&self, blk: u64) -> Option<usize> {
        let fdb = self.sb.first_data_block() as u64;
        let bpg = self.sb.blocks_per_group() as u64;
        if blk < fdb || blk >= self.sb.blocks_count() || bpg == 0 {
            return None;
        }
        let g = ((blk - fdb) / bpg) as usize;
        if g < self.groups.len() { Some(g) } else { None }
    }

    pub fn group_first_block(&self, group: usize) -> u64 {
        self.sb.first_data_block() as u64 + (group as u64) * (self.sb.blocks_per_group() as u64)
    }

    pub fn group_blocks_count(&self, group: usize) -> usize {
        let start = self.group_first_block(group);
        let total = self.sb.blocks_count();
        if start >= total {
            return 0;
        }
        let rem = total - start;
        rem.min(self.sb.blocks_per_group() as u64) as usize
    }

    pub fn group_of_inode(&self, ino: u32) -> Option<(usize, usize)> {
        if ino == 0 || ino > self.sb.inodes_count() {
            return None;
        }
        let ipg = self.sb.inodes_per_group() as usize;
        let idx0 = (ino - 1) as usize;
        let g = idx0 / ipg;
        let off = idx0 % ipg;
        if g < self.groups.len() {
            Some((g, off))
        } else {
            None
        }
    }

    pub fn read_inode_raw(&mut self, ino: u32) -> Result<Vec<u8>, i32> {
        let (g, off) = self.group_of_inode(ino).ok_or(2)?;
        let isize = self.sb.inode_size();
        let bsize = self.block_size();
        let itable_blk = self.groups[g].inode_table;
        let byte_off = self.dev_offset + itable_blk * bsize as u64 + (off * isize) as u64;
        let mut buf = vec![0u8; isize];
        pread_exact(self.sys, self.fd, &mut buf, byte_off)?;
        Ok(buf)
    }

    pub fn read_inode(&mut self, ino: u32) -> Result<Inode, i32> {
        let buf = self.read_inode_raw(ino)?;
        Ok(Inode::decode(&buf))
    }

    pub fn write_inode(&mut self, ino: u32, inode: &Inode) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let (g, off) = self.group_of_inode(ino).ok_or(2)?;
        let isize = self.sb.inode_size();
        let bsize = self.block_size();
        let itable_blk = self.groups[g].inode_table;
        let rel_off = itable_blk * bsize as u64 + (off * isize) as u64;
        let mut buf = vec![0u8; isize];
        inode.encode(&mut buf, &self.sb, ino);
        self.pwrite_dev(&buf, rel_off)
    }

    pub fn write_inode_raw(&mut self, ino: u32, raw: &[u8]) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let (g, off) = self.group_of_inode(ino).ok_or(2)?;
        let isize = self.sb.inode_size();
        let bsize = self.block_size();
        let itable_blk = self.groups[g].inode_table;
        let rel_off = itable_blk * bsize as u64 + (off * isize) as u64;
        let n = isize.min(raw.len());
        self.pwrite_dev(&raw[..n], rel_off)
    }

    fn update_bitmap_csum(&mut self, group: usize, is_inode: bool, bm: &[u8]) {
        if !self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            return;
        }
        let len = if is_inode {
            (self.sb.inodes_per_group() as usize).div_ceil(8)
        } else {
            (self.sb.clusters_per_group() as usize).div_ceil(8)
        };
        let crc = crc32c_le(self.sb.csum_seed(), &bm[..len.min(bm.len())]);
        if is_inode {
            self.groups[group].inode_bitmap_csum = crc;
        } else {
            self.groups[group].block_bitmap_csum = crc;
        }
        self.dirty_gdt = true;
    }

    fn init_uninit_block_bitmap(&mut self, group: usize) -> Result<Vec<u8>, i32> {
        let bsize = self.block_size();
        let mut bm = vec![0u8; bsize];
        let g_start = self.group_first_block(group);
        let g_blocks = self.group_blocks_count(group);
        let cr_bits = self.sb.cluster_ratio_bits();
        let g_clusters = ((g_blocks as u64) >> cr_bits).max(1) as usize;
        let (sb_loc, old_desc, new_desc, _) = self.sb.super_and_bgd_loc(group);
        let mark_blk_bit = |bm: &mut [u8], blk: u64| {
            if blk >= g_start && blk < g_start + g_blocks as u64 {
                let idx = ((blk - g_start) >> cr_bits) as usize;
                set_bit(bm, idx);
            }
        };
        if let Some(sb_b) = sb_loc {
            mark_blk_bit(&mut bm, sb_b);
        }
        if let Some((oblk, ocnt)) = old_desc {
            for k in 0..ocnt {
                mark_blk_bit(&mut bm, oblk + k);
            }
            if !self.sb.has_incompat(INCOMPAT_META_BG) {
                for k in 0..self.sb.reserved_gdt_blocks() as u64 {
                    mark_blk_bit(&mut bm, oblk + ocnt + k);
                }
            }
        }
        if let Some(nblk) = new_desc {
            mark_blk_bit(&mut bm, nblk);
        }
        if self.groups[group].block_bitmap != 0 {
            mark_blk_bit(&mut bm, self.groups[group].block_bitmap);
        }
        if self.groups[group].inode_bitmap != 0 {
            mark_blk_bit(&mut bm, self.groups[group].inode_bitmap);
        }
        let it_start = self.groups[group].inode_table;
        if it_start != 0 {
            let it_len = self.sb.itable_blocks_per_group() as u64;
            for i in 0..it_len {
                mark_blk_bit(&mut bm, it_start + i);
            }
        }
        set_bits_to_end(&mut bm, g_clusters);
        Ok(bm)
    }

    pub fn read_block_bitmap(&mut self, group: usize) -> Result<Vec<u8>, i32> {
        if let Some(ref bms) = self.image_block_bmaps {
            if let Some(bm) = bms.get(group) {
                return Ok(bm.clone());
            }
        }
        if (self.groups[group].flags & BG_BLOCK_UNINIT) != 0 {
            return self.init_uninit_block_bitmap(group);
        }
        let bsize = self.block_size();
        let mut bm = vec![0u8; bsize];
        let blk = self.groups[group].block_bitmap;
        self.read_block(blk, &mut bm)?;
        Ok(bm)
    }

    pub fn write_block_bitmap(&mut self, group: usize, bm: &[u8]) -> Result<(), i32> {
        if (self.groups[group].flags & BG_BLOCK_UNINIT) != 0 {
            self.groups[group].flags &= !BG_BLOCK_UNINIT;
            self.dirty_gdt = true;
        }
        let blk = self.groups[group].block_bitmap;
        self.write_block(blk, bm)?;
        self.update_bitmap_csum(group, false, bm);
        Ok(())
    }

    pub fn read_inode_bitmap(&mut self, group: usize) -> Result<Vec<u8>, i32> {
        if let Some(ref bms) = self.image_inode_bmaps {
            if let Some(bm) = bms.get(group) {
                return Ok(bm.clone());
            }
        }
        let bsize = self.block_size();
        if (self.groups[group].flags & BG_INODE_UNINIT) != 0 {
            let mut bm = vec![0u8; bsize];
            let ipg = self.sb.inodes_per_group() as usize;
            set_bits_to_end(&mut bm, ipg);
            return Ok(bm);
        }
        let mut bm = vec![0u8; bsize];
        let blk = self.groups[group].inode_bitmap;
        self.read_block(blk, &mut bm)?;
        Ok(bm)
    }

    pub fn write_inode_bitmap(&mut self, group: usize, bm: &[u8]) -> Result<(), i32> {
        if (self.groups[group].flags & BG_INODE_UNINIT) != 0 {
            self.groups[group].flags &= !BG_INODE_UNINIT;
            self.dirty_gdt = true;
        }
        let blk = self.groups[group].inode_bitmap;
        self.write_block(blk, bm)?;
        self.update_bitmap_csum(group, true, bm);
        Ok(())
    }

    pub fn alloc_block(&mut self, goal_group: usize) -> Result<u64, i32> {
        let ng = self.groups.len();
        if ng == 0 {
            return Err(28);
        }
        let cr_bits = self.sb.cluster_ratio_bits();
        let cr = 1u64 << cr_bits;
        for offset in 0..ng {
            let g = (goal_group + offset) % ng;
            if self.groups[g].free_blocks_count == 0 {
                continue;
            }
            let mut bm = self.read_block_bitmap(g)?;
            let g_blocks = self.group_blocks_count(g);
            let g_clusters = (g_blocks as u64 >> cr_bits) as usize;
            let g_start = self.group_first_block(g);
            for i in 0..g_clusters {
                if !test_bit(&bm, i) {
                    set_bit(&mut bm, i);
                    self.write_block_bitmap(g, &bm)?;
                    self.groups[g].free_blocks_count -= 1;
                    let total_free = self.sb.free_blocks_count().saturating_sub(cr);
                    self.sb.set_free_blocks_count(total_free);
                    self.dirty_gdt = true;
                    self.dirty_sb = true;
                    let blk = g_start + ((i as u64) << cr_bits);
                    self.zero_block(blk)?;
                    return Ok(blk);
                }
            }
        }
        Err(28) // ENOSPC
    }

    pub fn alloc_block_from_goal(&mut self, goal_blk: u64, zero: bool) -> Result<u64, i32> {
        let ng = self.groups.len();
        if ng == 0 {
            return Err(28);
        }
        let fdb = self.sb.first_data_block() as u64;
        let max_b = self.sb.blocks_count();
        let bpg = self.sb.blocks_per_group() as u64;
        let cr_bits = self.sb.cluster_ratio_bits();
        let cr = 1u64 << cr_bits;
        let mut goal = if goal_blk < fdb || goal_blk >= max_b {
            fdb
        } else {
            goal_blk
        };
        goal &= !(cr - 1);
        let goal_g = ((goal - fdb) / bpg) as usize;
        let goal_idx = ((goal - fdb - (goal_g as u64) * bpg) >> cr_bits) as usize;

        for pass in 0..2 {
            let g_range: core::ops::Range<usize> = if pass == 0 {
                goal_g..ng
            } else {
                0..(goal_g + 1).min(ng)
            };
            for g in g_range {
                if self.groups[g].free_blocks_count == 0 {
                    continue;
                }
                let mut bm = self.read_block_bitmap(g)?;
                let g_blocks = self.group_blocks_count(g);
                let g_clusters = (g_blocks as u64 >> cr_bits) as usize;
                let g_start = self.group_first_block(g);
                let start_i = if pass == 0 && g == goal_g { goal_idx } else { 0 };
                let end_i = if pass == 1 && g == goal_g {
                    goal_idx.min(g_clusters)
                } else {
                    g_clusters
                };
                for i in start_i..end_i {
                    if !test_bit(&bm, i) {
                        set_bit(&mut bm, i);
                        self.write_block_bitmap(g, &bm)?;
                        self.groups[g].free_blocks_count -= 1;
                        let total_free = self.sb.free_blocks_count().saturating_sub(cr);
                        self.sb.set_free_blocks_count(total_free);
                        self.dirty_gdt = true;
                        self.dirty_sb = true;
                        let blk = g_start + ((i as u64) << cr_bits);
                        if zero {
                            for sub in 0..cr {
                                if blk + sub < max_b {
                                    self.zero_block(blk + sub)?;
                                }
                            }
                        }
                        return Ok(blk);
                    }
                }
            }
        }
        Err(28)
    }

    pub fn free_block(&mut self, blk: u64) -> Result<(), i32> {
        let Some(g) = self.group_of_block(blk) else {
            return Err(22);
        };
        let cr_bits = self.sb.cluster_ratio_bits();
        let cr = 1u64 << cr_bits;
        let g_start = self.group_first_block(g);
        let idx = ((blk - g_start) >> cr_bits) as usize;
        let mut bm = self.read_block_bitmap(g)?;
        if test_bit(&bm, idx) {
            clear_bit(&mut bm, idx);
            self.write_block_bitmap(g, &bm)?;
            self.groups[g].free_blocks_count += 1;
            let total_free = self.sb.free_blocks_count() + cr;
            self.sb.set_free_blocks_count(total_free);
            self.dirty_gdt = true;
            self.dirty_sb = true;
        }
        Ok(())
    }

    pub fn mark_block(&mut self, blk: u64, allocate: bool) -> Result<(), i32> {
        let Some(g) = self.group_of_block(blk) else {
            return Err(22);
        };
        let cr_bits = self.sb.cluster_ratio_bits();
        let cr = 1u64 << cr_bits;
        let g_start = self.group_first_block(g);
        let idx = ((blk - g_start) >> cr_bits) as usize;
        let mut bm = self.read_block_bitmap(g)?;
        let was = test_bit(&bm, idx);
        if allocate && !was {
            set_bit(&mut bm, idx);
            self.write_block_bitmap(g, &bm)?;
            self.groups[g].free_blocks_count = self.groups[g].free_blocks_count.saturating_sub(1);
            let tf = self.sb.free_blocks_count().saturating_sub(cr);
            self.sb.set_free_blocks_count(tf);
            self.dirty_gdt = true;
            self.dirty_sb = true;
        } else if !allocate && was {
            clear_bit(&mut bm, idx);
            self.write_block_bitmap(g, &bm)?;
            self.groups[g].free_blocks_count += 1;
            let tf = self.sb.free_blocks_count() + cr;
            self.sb.set_free_blocks_count(tf);
            self.dirty_gdt = true;
            self.dirty_sb = true;
        }
        Ok(())
    }

    pub fn test_block_used(&mut self, blk: u64) -> Result<bool, i32> {
        let Some(g) = self.group_of_block(blk) else {
            return Err(22);
        };
        let cr_bits = self.sb.cluster_ratio_bits();
        let g_start = self.group_first_block(g);
        let idx = ((blk - g_start) >> cr_bits) as usize;
        let bm = self.read_block_bitmap(g)?;
        Ok(test_bit(&bm, idx))
    }

    pub fn alloc_inode(&mut self, goal_group: usize, is_dir: bool) -> Result<u32, i32> {
        let ng = self.groups.len();
        let ipg = self.sb.inodes_per_group() as usize;
        let first_ino = self.sb.first_ino() as usize;
        for offset in 0..ng {
            let g = (goal_group + offset) % ng;
            if self.groups[g].free_inodes_count == 0 {
                continue;
            }
            if (self.groups[g].flags & BG_INODE_ZEROED) == 0 && (self.groups[g].flags & BG_INODE_UNINIT) != 0 {
                let it_start = self.groups[g].inode_table;
                let it_len = self.sb.itable_blocks_per_group();
                for i in 0..it_len {
                    self.zero_block(it_start + i as u64)?;
                }
                self.groups[g].flags &= !(BG_INODE_ZEROED & 0);
            }
            let mut bm = self.read_inode_bitmap(g)?;
            for i in 0..ipg {
                let ino = g * ipg + i + 1;
                if ino < first_ino {
                    continue;
                }
                if !test_bit(&bm, i) {
                    set_bit(&mut bm, i);
                    self.write_inode_bitmap(g, &bm)?;
                    self.groups[g].free_inodes_count -= 1;
                    if is_dir {
                        self.groups[g].used_dirs_count += 1;
                    }
                    let max_unused = (ipg - (i + 1)) as u32;
                    if self.groups[g].itable_unused > max_unused {
                        self.groups[g].itable_unused = max_unused;
                    }
                    self.groups[g].flags &= !BG_INODE_UNINIT;
                    let fi = self.sb.free_inodes_count().saturating_sub(1);
                    self.sb.set_free_inodes_count(fi);
                    self.dirty_gdt = true;
                    self.dirty_sb = true;
                    return Ok(ino as u32);
                }
            }
        }
        Err(28)
    }

    pub fn free_inode(&mut self, ino: u32, is_dir: bool) -> Result<(), i32> {
        let Some((g, off)) = self.group_of_inode(ino) else {
            return Err(2);
        };
        let mut bm = self.read_inode_bitmap(g)?;
        if test_bit(&bm, off) {
            clear_bit(&mut bm, off);
            self.write_inode_bitmap(g, &bm)?;
            self.groups[g].free_inodes_count += 1;
            if is_dir {
                self.groups[g].used_dirs_count = self.groups[g].used_dirs_count.saturating_sub(1);
            }
            let fi = self.sb.free_inodes_count() + 1;
            self.sb.set_free_inodes_count(fi);
            self.dirty_gdt = true;
            self.dirty_sb = true;
        }
        Ok(())
    }

    pub fn free_inode_alloc_stats(&mut self, ino: u32, is_dir: bool) -> Result<(), i32> {
        let Some((g, off)) = self.group_of_inode(ino) else {
            return Err(2);
        };
        let mut bm = self.read_inode_bitmap(g)?;
        if test_bit(&bm, off) {
            clear_bit(&mut bm, off);
            self.write_inode_bitmap(g, &bm)?;
        }
        self.groups[g].free_inodes_count += 1;
        if is_dir {
            self.groups[g].used_dirs_count = self.groups[g].used_dirs_count.saturating_sub(1);
        }
        self.groups[g].flags &= !BG_INODE_UNINIT;
        if self.sb.has_ro_compat(RO_COMPAT_GDT_CSUM)
            || self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM)
        {
            let ipg = self.sb.inodes_per_group();
            let first_unused = ipg - self.groups[g].itable_unused + (g as u32) * ipg + 1;
            if ino >= first_unused {
                self.groups[g].itable_unused = ((g as u32) + 1) * ipg - ino;
            }
        }
        let fi = self.sb.free_inodes_count() + 1;
        self.sb.set_free_inodes_count(fi);
        self.dirty_gdt = true;
        self.dirty_sb = true;
        Ok(())
    }

    pub fn mark_inode(&mut self, ino: u32, allocate: bool) -> Result<(), i32> {
        let Some((g, off)) = self.group_of_inode(ino) else {
            return Err(2);
        };
        let ipg = self.sb.inodes_per_group() as usize;
        let mut bm = self.read_inode_bitmap(g)?;
        let was = test_bit(&bm, off);
        if allocate && !was {
            set_bit(&mut bm, off);
            self.write_inode_bitmap(g, &bm)?;
            self.groups[g].free_inodes_count = self.groups[g].free_inodes_count.saturating_sub(1);
            let max_unused = (ipg.saturating_sub(off + 1)) as u32;
            if self.groups[g].itable_unused > max_unused {
                self.groups[g].itable_unused = max_unused;
            }
            self.groups[g].flags &= !BG_INODE_UNINIT;
            let fi = self.sb.free_inodes_count().saturating_sub(1);
            self.sb.set_free_inodes_count(fi);
            self.dirty_gdt = true;
            self.dirty_sb = true;
        } else if !allocate && was {
            clear_bit(&mut bm, off);
            self.write_inode_bitmap(g, &bm)?;
            self.groups[g].free_inodes_count += 1;
            let fi = self.sb.free_inodes_count() + 1;
            self.sb.set_free_inodes_count(fi);
            self.dirty_gdt = true;
            self.dirty_sb = true;
        }
        Ok(())
    }

    pub fn mark_block_range_allocated(&mut self, start_blk: u64, count: u64) -> Result<(), i32> {
        if count == 0 {
            return Ok(());
        }
        let fdb = self.sb.first_data_block() as u64;
        let max_b = self.sb.blocks_count();
        let cr_bits = self.sb.cluster_ratio_bits();
        let cr = 1u64 << cr_bits;
        let mut cur = start_blk.max(fdb) & !(cr - 1);
        let end = start_blk.saturating_add(count).min(max_b);
        while cur < end {
            let Some(g) = self.group_of_block(cur) else {
                break;
            };
            let g_start = self.group_first_block(g);
            let g_blocks = self.group_blocks_count(g) as u64;
            let g_end = g_start + g_blocks;
            let take_end = end.min(g_end);
            let c_start = ((cur - g_start) >> cr_bits) as usize;
            let c_end = ((take_end - g_start).div_ceil(cr)) as usize;
            let mut bm = self.read_block_bitmap(g)?;
            let newly = set_bit_range_count_new(&mut bm, c_start, c_end);
            if newly > 0 || (self.groups[g].flags & BG_BLOCK_UNINIT) != 0 {
                self.write_block_bitmap(g, &bm)?;
                self.groups[g].free_blocks_count = self.groups[g].free_blocks_count.saturating_sub(newly);
                let tf = self.sb.free_blocks_count().saturating_sub((newly as u64) * cr);
                self.sb.set_free_blocks_count(tf);
                self.dirty_gdt = true;
                self.dirty_sb = true;
            }
            cur = take_end;
        }
        Ok(())
    }

    pub fn test_inode_used(&mut self, ino: u32) -> Result<bool, i32> {
        let Some((g, off)) = self.group_of_inode(ino) else {
            return Err(2);
        };
        let bm = self.read_inode_bitmap(g)?;
        Ok(test_bit(&bm, off))
    }

    pub fn set_block_bitmap_only(&mut self, blk: u64, set: bool) -> Result<bool, i32> {
        let Some(g) = self.group_of_block(blk) else {
            return Err(22);
        };
        let cr_bits = self.sb.cluster_ratio_bits();
        let g_start = self.group_first_block(g);
        let idx = ((blk - g_start) >> cr_bits) as usize;
        let mut bm = self.read_block_bitmap(g)?;
        let was = test_bit(&bm, idx);
        if set {
            set_bit(&mut bm, idx);
        } else {
            clear_bit(&mut bm, idx);
        }
        self.write_block_bitmap(g, &bm)?;
        self.dirty_gdt = true;
        Ok(was)
    }

    pub fn set_inode_bitmap_only(&mut self, ino: u32, set: bool) -> Result<bool, i32> {
        let Some((g, off)) = self.group_of_inode(ino) else {
            return Err(2);
        };
        let mut bm = self.read_inode_bitmap(g)?;
        let was = test_bit(&bm, off);
        if set {
            set_bit(&mut bm, off);
        } else {
            clear_bit(&mut bm, off);
        }
        self.write_inode_bitmap(g, &bm)?;
        self.dirty_gdt = true;
        Ok(was)
    }

    pub fn flush(&mut self) -> Result<(), i32> {
        if !self.rw {
            return Ok(());
        }
        if !self.dirty_sb && !self.dirty_gdt {
            return Ok(());
        }
        let bsize = self.block_size();
        let desc_sz = self.sb.desc_size();
        let desc_per_blk = (bsize / desc_sz).max(1);
        let is_64 = self.sb.has_incompat(INCOMPAT_64BIT);
        let gdt_blocks = self.sb.gdt_blocks();

        let mut gdt_buf = vec![0u8; gdt_blocks * bsize];
        for (g, gd) in self.groups.iter_mut().enumerate() {
            if !self.skip_gdt_csum_update {
                gd.update_checksum(&self.sb, g as u32);
            }
            let off = g * desc_sz;
            gd.encode(&mut gdt_buf[off..off + desc_sz], is_64);
        }

        let cur_kb = r64(&self.sb.raw, 0x178);
        if cur_kb != 0 {
            let add_kb = (self.bytes_written >> 10) + (((gdt_blocks + 1) * bsize) >> 10) as u64;
            w64(&mut self.sb.raw, 0x178, cur_kb.saturating_add(add_kb.max(1)));
            self.bytes_written = 0;
        }

        // Write primary superblock
        self.sb.set_block_group_nr(0);
        self.sb.update_checksum();
        let raw_sb = self.sb.raw;
        self.pwrite_dev(&raw_sb, 1024)?;

        // Write primary & backup superblocks and GDT blocks (handling meta_bg & sparse_super2)
        let ng = self.groups.len();
        let write_gdt = self.dirty_gdt || !self.master_sb_only;
        let mut sb_copy = self.sb.clone();
        sb_copy.set_state(self.sb.state() & !EXT2_VALID_FS);
        let copy_incompat = self.sb.feature_incompat() & !INCOMPAT_RECOVER;
        sb_copy.set_feature_incompat(copy_incompat);
        for g in 0..ng {
            let (super_blk, old_desc, new_desc, _) = self.sb.super_and_bgd_loc(g);
            if self.master_sb_only && g > 0 && new_desc.is_none() {
                continue;
            }
            if g > 0 {
                if let Some(sblk) = super_blk {
                    if sblk < self.sb.blocks_count() {
                        sb_copy.set_block_group_nr(g.min(u16::MAX as usize) as u16);
                        sb_copy.update_checksum();
                        self.pwrite_dev(&sb_copy.raw, sblk * bsize as u64)?;
                    }
                }
            }
            if write_gdt {
                if let Some((oblk, ocnt)) = old_desc {
                    if oblk + ocnt <= self.sb.blocks_count() && (ocnt as usize * bsize) <= gdt_buf.len()
                    {
                        self.pwrite_dev(&gdt_buf[..ocnt as usize * bsize], oblk * bsize as u64)?;
                    }
                }
                if let Some(nblk) = new_desc {
                    let m = g / desc_per_blk;
                    if nblk < self.sb.blocks_count() && (m + 1) * bsize <= gdt_buf.len() {
                        self.write_block(nblk, &gdt_buf[m * bsize..(m + 1) * bsize])?;
                    }
                }
            }
        }
        self.dirty_sb = false;
        self.dirty_gdt = false;
        Ok(())
    }

    pub fn std_group_meta_clusters(&self, group: usize) -> u32 {
        let g_start = self.group_first_block(group);
        let g_blocks = self.group_blocks_count(group) as u64;
        let g_end = g_start + g_blocks;
        let cr_bits = self.sb.cluster_ratio_bits();
        let g_clusters = ((g_blocks) >> cr_bits).max(1);
        let mut ivs: Vec<(u64, u64)> = Vec::with_capacity(6);
        let mut push_blk_range = |start: u64, count: u64| {
            if count == 0 {
                return;
            }
            let s = start.max(g_start);
            let e = start.saturating_add(count).min(g_end);
            if s < e {
                let cs = (s - g_start) >> cr_bits;
                let ce = (((e - 1) - g_start) >> cr_bits) + 1;
                ivs.push((cs, ce.min(g_clusters)));
            }
        };
        let (sb_loc, old_desc, new_desc, _) = self.sb.super_and_bgd_loc(group);
        if let Some(sb_b) = sb_loc {
            push_blk_range(sb_b, 1);
        }
        if let Some((oblk, ocnt)) = old_desc {
            let extra = if !self.sb.has_incompat(INCOMPAT_META_BG) {
                self.sb.reserved_gdt_blocks() as u64
            } else {
                0
            };
            push_blk_range(oblk, ocnt + extra);
        }
        if let Some(nblk) = new_desc {
            push_blk_range(nblk, 1);
        }
        if self.groups[group].block_bitmap != 0 {
            push_blk_range(self.groups[group].block_bitmap, 1);
        }
        if self.groups[group].inode_bitmap != 0 {
            push_blk_range(self.groups[group].inode_bitmap, 1);
        }
        if self.groups[group].inode_table != 0 {
            push_blk_range(
                self.groups[group].inode_table,
                self.sb.itable_blocks_per_group() as u64,
            );
        }
        if ivs.is_empty() {
            return 0;
        }
        ivs.sort_unstable();
        let mut total = 0u64;
        let (mut cur_s, mut cur_e) = ivs[0];
        for (s, e) in ivs.into_iter().skip(1) {
            if s <= cur_e {
                if e > cur_e {
                    cur_e = e;
                }
            } else {
                total += cur_e - cur_s;
                cur_s = s;
                cur_e = e;
            }
        }
        total += cur_e - cur_s;
        total as u32
    }

    pub fn std_group_meta_contains(&self, group: usize, cluster_idx: usize) -> bool {
        let g_start = self.group_first_block(group);
        let g_blocks = self.group_blocks_count(group) as u64;
        let g_end = g_start + g_blocks;
        let cr_bits = self.sb.cluster_ratio_bits();
        let g_clusters = ((g_blocks) >> cr_bits).max(1) as usize;
        if cluster_idx >= g_clusters {
            return true;
        }
        let target = cluster_idx as u64;
        let in_range = |start: u64, count: u64| -> bool {
            if count == 0 {
                return false;
            }
            let s = start.max(g_start);
            let e = start.saturating_add(count).min(g_end);
            if s >= e {
                return false;
            }
            let cs = (s - g_start) >> cr_bits;
            let ce = (((e - 1) - g_start) >> cr_bits) + 1;
            target >= cs && target < ce
        };
        let (sb_loc, old_desc, new_desc, _) = self.sb.super_and_bgd_loc(group);
        if let Some(sb_b) = sb_loc {
            if in_range(sb_b, 1) {
                return true;
            }
        }
        if let Some((oblk, ocnt)) = old_desc {
            let extra = if !self.sb.has_incompat(INCOMPAT_META_BG) {
                self.sb.reserved_gdt_blocks() as u64
            } else {
                0
            };
            if in_range(oblk, ocnt + extra) {
                return true;
            }
        }
        if let Some(nblk) = new_desc {
            if in_range(nblk, 1) {
                return true;
            }
        }
        (self.groups[group].block_bitmap != 0 && in_range(self.groups[group].block_bitmap, 1))
            || (self.groups[group].inode_bitmap != 0
                && in_range(self.groups[group].inode_bitmap, 1))
            || (self.groups[group].inode_table != 0
                && in_range(
                    self.groups[group].inode_table,
                    self.sb.itable_blocks_per_group() as u64,
                ))
    }

    pub fn std_group_meta_range_clear(&self, group: usize, start_c: usize, end_c: usize) -> bool {
        let g_start = self.group_first_block(group);
        let g_blocks = self.group_blocks_count(group) as u64;
        let g_end = g_start + g_blocks;
        let cr_bits = self.sb.cluster_ratio_bits();
        let g_clusters = ((g_blocks) >> cr_bits).max(1) as usize;
        if end_c > g_clusters {
            return false;
        }
        let s_u = start_c as u64;
        let e_u = end_c as u64;
        let overlaps = |start: u64, count: u64| -> bool {
            if count == 0 {
                return false;
            }
            let s = start.max(g_start);
            let e = start.saturating_add(count).min(g_end);
            if s >= e {
                return false;
            }
            let cs = (s - g_start) >> cr_bits;
            let ce = (((e - 1) - g_start) >> cr_bits) + 1;
            cs < e_u && ce > s_u
        };
        let (sb_loc, old_desc, new_desc, _) = self.sb.super_and_bgd_loc(group);
        if let Some(sb_b) = sb_loc {
            if overlaps(sb_b, 1) {
                return false;
            }
        }
        if let Some((oblk, ocnt)) = old_desc {
            let extra = if !self.sb.has_incompat(INCOMPAT_META_BG) {
                self.sb.reserved_gdt_blocks() as u64
            } else {
                0
            };
            if overlaps(oblk, ocnt + extra) {
                return false;
            }
        }
        if let Some(nblk) = new_desc {
            if overlaps(nblk, 1) {
                return false;
            }
        }
        !(self.groups[group].block_bitmap != 0 && overlaps(self.groups[group].block_bitmap, 1))
            && !(self.groups[group].inode_bitmap != 0
                && overlaps(self.groups[group].inode_bitmap, 1))
            && !(self.groups[group].inode_table != 0
                && overlaps(
                    self.groups[group].inode_table,
                    self.sb.itable_blocks_per_group() as u64,
                ))
    }

    pub fn default_orphan_file_blocks(&self) -> u32 {
        let bsize = self.block_size() as u64;
        let num_blocks = self.sb.blocks_count();
        let cr_mask = self.sb.cluster_ratio() - 1;
        let blks = if num_blocks < 128 * 1024 {
            32u64
        } else if num_blocks < EXT4_DEFAULT_ORPHAN_FILE_SIZE as u64 {
            num_blocks / bsize
        } else {
            (EXT4_DEFAULT_ORPHAN_FILE_SIZE as u64) / bsize
        };
        ((blks + cr_mask) & !cr_mask) as u32
    }

    pub fn orphan_file_block_csum(&self, ino: u32, gen_num: u32, blk: u64, buf: &[u8]) -> u32 {
        let inodes_per_ob = (self.block_size().saturating_sub(8)) / 4;
        let mut crc = crc32c_le(self.sb.csum_seed(), &ino.to_le_bytes());
        crc = crc32c_le(crc, &gen_num.to_le_bytes());
        crc = crc32c_le(crc, &blk.to_le_bytes());
        crc32c_le(crc, &buf[..inodes_per_ob * 4])
    }

    pub fn create_orphan_file(&mut self, mut num_blocks: u32, now: u32) -> Result<u32, i32> {
        let bsize = self.block_size();
        let max_blks = (EXT4_MAX_ORPHAN_FILE_SIZE / bsize) as u32;
        if num_blocks > max_blks {
            num_blocks = max_blks;
        }
        let ino = self.alloc_inode(0, false)?;
        let mut inode = Inode {
            mode: S_IFREG | 0o600,
            links_count: 1,
            atime: now,
            ctime: now,
            mtime: now,
            crtime: now,
            ..Default::default()
        };
        if self.sb.has_incompat(INCOMPAT_EXTENTS) {
            inode.init_extent_root();
        }
        self.write_inode(ino, &inode)?;

        let mut obuf = vec![0u8; bsize];
        let tail = bsize - 8;
        w32(&mut obuf, tail, EXT4_ORPHAN_BLOCK_MAGIC);
        let has_mcsum = self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let cr_mask = self.sb.cluster_ratio() - 1;
        let spb = (bsize / 512) as u64;
        let c_sects = self.sb.cluster_ratio() * spb;
        let mut last_blk = 0u64;
        let mut alloc_clusters = 0u64;

        for bidx in 0..num_blocks {
            let new_blk = if bidx > 0 && ((last_blk + 1) & cr_mask) != 0 {
                last_blk + 1
            } else {
                alloc_clusters += 1;
                self.alloc_block_from_goal(last_blk, false)?
            };
            if has_mcsum {
                let csum = self.orphan_file_block_csum(ino, inode.generation, new_blk, &obuf);
                w32(&mut obuf, tail + 4, csum);
            }
            self.write_block(new_blk, &obuf)?;
            let added = if inode.uses_extents() {
                self.extent_insert(ino, &mut inode, bidx, new_blk)?
            } else {
                self.ensure_indirect_parent(0, &mut inode, bidx as u64, c_sects)?;
                let _ = self.inode_map_block_raw(&mut inode, bidx as u64, new_blk)?;
                0
            };
            alloc_clusters += added;
            last_blk = new_blk;
        }

        inode.blocks_512 = alloc_clusters * c_sects;
        inode.size = (bsize as u64) * (num_blocks as u64);
        self.write_inode(ino, &inode)?;

        self.sb.set_orphan_file_inum(ino);
        let c = self.sb.feature_compat() | COMPAT_ORPHAN_FILE;
        self.sb.set_feature_compat(c);
        self.dirty_sb = true;
        self.dirty_gdt = true;
        Ok(ino)
    }

    // ---- Block mapping (Direct/Indirect & Extents) ----

    pub fn inode_bmap(&mut self, inode: &Inode, lblk: u64) -> Result<u64, i32> {
        if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            return Ok(0);
        }
        if inode.uses_extents() {
            let root = inode.inline_bytes();
            return self.extent_lookup(&root, lblk);
        }
        let bsize = self.block_size();
        let ptrs = (bsize / 4) as u64;
        if lblk < 12 {
            return Ok(inode.block[lblk as usize] as u64);
        }
        let mut rel = lblk - 12;
        if rel < ptrs {
            let ind = inode.block[12] as u64;
            if ind == 0 {
                return Ok(0);
            }
            let mut buf = vec![0u8; bsize];
            self.read_block(ind, &mut buf)?;
            return Ok(r32(&buf, rel as usize * 4) as u64);
        }
        rel -= ptrs;
        if rel < ptrs * ptrs {
            let dind = inode.block[13] as u64;
            if dind == 0 {
                return Ok(0);
            }
            let mut buf = vec![0u8; bsize];
            self.read_block(dind, &mut buf)?;
            let ind = r32(&buf, (rel / ptrs) as usize * 4) as u64;
            if ind == 0 {
                return Ok(0);
            }
            self.read_block(ind, &mut buf)?;
            return Ok(r32(&buf, (rel % ptrs) as usize * 4) as u64);
        }
        rel -= ptrs * ptrs;
        if rel < ptrs * ptrs * ptrs {
            let tind = inode.block[14] as u64;
            if tind == 0 {
                return Ok(0);
            }
            let mut buf = vec![0u8; bsize];
            self.read_block(tind, &mut buf)?;
            let dind = r32(&buf, (rel / (ptrs * ptrs)) as usize * 4) as u64;
            if dind == 0 {
                return Ok(0);
            }
            self.read_block(dind, &mut buf)?;
            let rem = rel % (ptrs * ptrs);
            let ind = r32(&buf, (rem / ptrs) as usize * 4) as u64;
            if ind == 0 {
                return Ok(0);
            }
            self.read_block(ind, &mut buf)?;
            return Ok(r32(&buf, (rem % ptrs) as usize * 4) as u64);
        }
        Err(27) // EFBIG
    }

    pub fn collect_indirect_tree_order(&mut self, inode: &Inode) -> Result<Vec<u64>, i32> {
        let mut out = Vec::new();
        if inode.is_fast_symlink()
            || (inode.flags & EXT4_INLINE_DATA_FL) != 0
            || matches!(inode.mode & S_IFMT, S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
        {
            return Ok(out);
        }
        for i in 0..12 {
            let b = inode.block[i] as u64;
            if b != 0 {
                out.push(b);
            }
        }
        let bsize = self.block_size();
        let ptrs = bsize / 4;
        let ind = inode.block[12] as u64;
        if ind != 0 {
            out.push(ind);
            let mut buf = vec![0u8; bsize];
            self.read_block(ind, &mut buf)?;
            for i in 0..ptrs {
                let b = r32(&buf, i * 4) as u64;
                if b != 0 {
                    out.push(b);
                }
            }
        }
        let dind = inode.block[13] as u64;
        if dind != 0 {
            out.push(dind);
            let mut dbuf = vec![0u8; bsize];
            self.read_block(dind, &mut dbuf)?;
            for i in 0..ptrs {
                let ib = r32(&dbuf, i * 4) as u64;
                if ib != 0 {
                    out.push(ib);
                    let mut ibuf = vec![0u8; bsize];
                    self.read_block(ib, &mut ibuf)?;
                    for j in 0..ptrs {
                        let b = r32(&ibuf, j * 4) as u64;
                        if b != 0 {
                            out.push(b);
                        }
                    }
                }
            }
        }
        let tind = inode.block[14] as u64;
        if tind != 0 {
            out.push(tind);
            let mut tbuf = vec![0u8; bsize];
            self.read_block(tind, &mut tbuf)?;
            for l in 0..ptrs {
                let db = r32(&tbuf, l * 4) as u64;
                if db != 0 {
                    out.push(db);
                    let mut dbuf = vec![0u8; bsize];
                    self.read_block(db, &mut dbuf)?;
                    for i in 0..ptrs {
                        let ib = r32(&dbuf, i * 4) as u64;
                        if ib != 0 {
                            out.push(ib);
                            let mut ibuf = vec![0u8; bsize];
                            self.read_block(ib, &mut ibuf)?;
                            for j in 0..ptrs {
                                let b = r32(&ibuf, j * 4) as u64;
                                if b != 0 {
                                    out.push(b);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn extent_lookup(&mut self, node: &[u8], lblk: u64) -> Result<u64, i32> {
        if node.len() < 12 || r16(node, 0) != EXT3_EXT_MAGIC {
            return Err(5);
        }
        let entries = r16(node, 2) as usize;
        let depth = r16(node, 6);
        let max = r16(node, 4) as usize;
        if entries > max || 12 + entries * 12 > node.len() {
            return Err(5);
        }
        if depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                let ee_block = r32(node, off) as u64;
                let ee_len_raw = r16(node, off + 4);
                let len = if ee_len_raw > 0x8000 {
                    (ee_len_raw - 0x8000) as u64
                } else {
                    ee_len_raw as u64
                };
                if lblk >= ee_block && lblk < ee_block + len {
                    if ee_len_raw > 0x8000 {
                        return Ok(0);
                    }
                    let start = (r32(node, off + 8) as u64) | ((r16(node, off + 6) as u64) << 32);
                    return Ok(start + (lblk - ee_block));
                }
            }
            return Ok(0);
        }
        let mut child_blk = None;
        for i in 0..entries {
            let off = 12 + i * 12;
            let ei_block = r32(node, off) as u64;
            if lblk >= ei_block {
                child_blk = Some((r32(node, off + 4) as u64) | ((r16(node, off + 8) as u64) << 32));
            } else {
                break;
            }
        }
        let Some(cblk) = child_blk else {
            return Ok(0);
        };
        let bsize = self.block_size();
        let mut buf = vec![0u8; bsize];
        self.read_block(cblk, &mut buf)?;
        self.extent_lookup(&buf, lblk)
    }

    pub fn update_extent_block_csum(&self, blk: &mut [u8], ino: u32, ino_gen: u32) {
        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && blk.len() >= 16 {
            let eh_max = r16(blk, 4) as usize;
            let tail_off = 12 + eh_max * 12;
            if tail_off + 4 <= blk.len() {
                let mut crc = crc32c_le(self.sb.csum_seed(), &ino.to_le_bytes());
                crc = crc32c_le(crc, &ino_gen.to_le_bytes());
                crc = crc32c_le(crc, &blk[..tail_off]);
                w32(blk, tail_off, crc);
            }
        }
    }

    fn verify_extent_block_csum(&self, blk: &[u8], ino: u32, ino_gen: u32) -> bool {
        if !self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) || blk.len() < 16 {
            return true;
        }
        let eh_max = r16(blk, 4) as usize;
        let tail_off = 12 + eh_max * 12;
        if tail_off + 4 > blk.len() {
            return true;
        }
        let mut crc = crc32c_le(self.sb.csum_seed(), &ino.to_le_bytes());
        crc = crc32c_le(crc, &ino_gen.to_le_bytes());
        crc = crc32c_le(crc, &blk[..tail_off]);
        r32(blk, tail_off) == crc
    }

    fn ensure_indirect_parent(
        &mut self,
        goal_g: usize,
        inode: &mut Inode,
        lblk: u64,
        c_sects: u64,
    ) -> Result<(), i32> {
        let bsize = self.block_size();
        let ptrs = (bsize / 4) as u64;
        if lblk < 12 {
            return Ok(());
        }
        let mut rel = lblk - 12;
        if rel < ptrs {
            if inode.block[12] == 0 {
                let ind = self.alloc_block(goal_g)?;
                inode.block[12] = ind as u32;
                inode.blocks_512 += c_sects;
            }
            return Ok(());
        }
        rel -= ptrs;
        if rel < ptrs * ptrs {
            if inode.block[13] == 0 {
                let dind = self.alloc_block(goal_g)?;
                inode.block[13] = dind as u32;
                inode.blocks_512 += c_sects;
            }
            let dind = inode.block[13] as u64;
            let mut dbuf = vec![0u8; bsize];
            self.read_block(dind, &mut dbuf)?;
            let idx1 = (rel / ptrs) as usize;
            if r32(&dbuf, idx1 * 4) == 0 {
                let ind = self.alloc_block(goal_g)?;
                w32(&mut dbuf, idx1 * 4, ind as u32);
                self.write_block(dind, &dbuf)?;
                inode.blocks_512 += c_sects;
            }
            return Ok(());
        }
        rel -= ptrs * ptrs;
        if rel < ptrs * ptrs * ptrs {
            if inode.block[14] == 0 {
                let tind = self.alloc_block(goal_g)?;
                inode.block[14] = tind as u32;
                inode.blocks_512 += c_sects;
            }
            let tind = inode.block[14] as u64;
            let mut tbuf = vec![0u8; bsize];
            self.read_block(tind, &mut tbuf)?;
            let idx0 = (rel / (ptrs * ptrs)) as usize;
            let mut dind = r32(&tbuf, idx0 * 4) as u64;
            if dind == 0 {
                dind = self.alloc_block(goal_g)?;
                w32(&mut tbuf, idx0 * 4, dind as u32);
                self.write_block(tind, &tbuf)?;
                inode.blocks_512 += c_sects;
            }
            let rem = rel % (ptrs * ptrs);
            let idx1 = (rem / ptrs) as usize;
            let mut dbuf = vec![0u8; bsize];
            self.read_block(dind, &mut dbuf)?;
            if r32(&dbuf, idx1 * 4) == 0 {
                let ind = self.alloc_block(goal_g)?;
                w32(&mut dbuf, idx1 * 4, ind as u32);
                self.write_block(dind, &dbuf)?;
                inode.blocks_512 += c_sects;
            }
            return Ok(());
        }
        Err(27)
    }

    pub fn inode_alloc_block_at(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        lblk: u64,
        goal_group: usize,
    ) -> Result<u64, i32> {
        let cr = self.sb.cluster_ratio();
        let cmask = cr - 1;
        let spb = (self.block_size() / 512) as u64;
        let c_sects = cr * spb;
        if !inode.uses_extents() {
            self.ensure_indirect_parent(goal_group, inode, lblk, c_sects)?;
        }
        if cr > 1 {
            let implied = self.map_cluster_block(inode, lblk)?;
            if implied != 0 {
                if inode.uses_extents() {
                    let added = self.extent_insert(ino, inode, lblk as u32, implied)?;
                    inode.blocks_512 += added * c_sects;
                } else {
                    let _ = self.inode_map_block_raw(inode, lblk, implied)?;
                }
                return Ok(implied);
            }
        }
        let c_base = self.alloc_block(goal_group)?;
        let pblk = if cr > 1 { c_base + (lblk & cmask) } else { c_base };
        if let Err(e) = self.inode_map_block(ino, inode, lblk, pblk) {
            let _ = self.free_block(c_base);
            return Err(e);
        }
        Ok(pblk)
    }

    fn inode_map_block_raw(
        &mut self,
        inode: &mut Inode,
        lblk: u64,
        pblk: u64,
    ) -> Result<bool, i32> {
        let bsize = self.block_size();
        let ptrs = (bsize / 4) as u64;
        if lblk < 12 {
            let was_empty = inode.block[lblk as usize] == 0;
            inode.block[lblk as usize] = pblk as u32;
            return Ok(was_empty);
        }
        let mut rel = lblk - 12;
        if rel < ptrs {
            let ind = inode.block[12] as u64;
            let mut buf = vec![0u8; bsize];
            self.read_block(ind, &mut buf)?;
            let was_empty = r32(&buf, rel as usize * 4) == 0;
            w32(&mut buf, rel as usize * 4, pblk as u32);
            self.write_block(ind, &buf)?;
            return Ok(was_empty);
        }
        rel -= ptrs;
        if rel < ptrs * ptrs {
            let dind = inode.block[13] as u64;
            let mut dbuf = vec![0u8; bsize];
            self.read_block(dind, &mut dbuf)?;
            let ind = r32(&dbuf, (rel / ptrs) as usize * 4) as u64;
            let mut ibuf = vec![0u8; bsize];
            self.read_block(ind, &mut ibuf)?;
            let idx2 = (rel % ptrs) as usize;
            let was_empty = r32(&ibuf, idx2 * 4) == 0;
            w32(&mut ibuf, idx2 * 4, pblk as u32);
            self.write_block(ind, &ibuf)?;
            return Ok(was_empty);
        }
        rel -= ptrs * ptrs;
        if rel < ptrs * ptrs * ptrs {
            let tind = inode.block[14] as u64;
            let mut tbuf = vec![0u8; bsize];
            self.read_block(tind, &mut tbuf)?;
            let dind = r32(&tbuf, (rel / (ptrs * ptrs)) as usize * 4) as u64;
            let mut dbuf = vec![0u8; bsize];
            self.read_block(dind, &mut dbuf)?;
            let rem = rel % (ptrs * ptrs);
            let ind = r32(&dbuf, (rem / ptrs) as usize * 4) as u64;
            let mut ibuf = vec![0u8; bsize];
            self.read_block(ind, &mut ibuf)?;
            let idx2 = (rem % ptrs) as usize;
            let was_empty = r32(&ibuf, idx2 * 4) == 0;
            w32(&mut ibuf, idx2 * 4, pblk as u32);
            self.write_block(ind, &ibuf)?;
            return Ok(was_empty);
        }
        Err(27)
    }

    pub fn inode_map_block(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        lblk: u64,
        pblk: u64,
    ) -> Result<(), i32> {
        let cr = self.sb.cluster_ratio();
        let spb = (self.block_size() / 512) as u64;
        let c_sects = cr * spb;
        if inode.uses_extents() {
            let added = self.extent_insert(ino, inode, lblk as u32, pblk)?;
            inode.blocks_512 += (1 + added) * c_sects;
            return Ok(());
        }
        let goal_g = self.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
        self.ensure_indirect_parent(goal_g, inode, lblk, c_sects)?;
        if self.inode_map_block_raw(inode, lblk, pblk)? {
            inode.blocks_512 += c_sects;
        }
        Ok(())
    }

    fn extent_insert(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        lblk: u32,
        pblk: u64,
    ) -> Result<u64, i32> {
        let goal_g = self.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
        let bsize = self.block_size();
        let max_ext_entries = ((bsize - 16) / 12) as u16;
        let mut root = inode.inline_bytes();
        if r16(&root, 0) != EXT3_EXT_MAGIC {
            inode.init_extent_root();
            root = inode.inline_bytes();
        }
        let depth = r16(&root, 6);
        let mut added_meta = 0u64;

        if depth == 0 {
            let entries = r16(&root, 2) as usize;
            let max = r16(&root, 4) as usize;
            if entries > 0 {
                let last_off = 12 + (entries - 1) * 12;
                let e_blk = r32(&root, last_off);
                let e_len = r16(&root, last_off + 4);
                let e_start = (r32(&root, last_off + 8) as u64) | ((r16(&root, last_off + 6) as u64) << 32);
                if e_len < 0x8000
                    && e_blk + e_len as u32 == lblk
                    && e_start + e_len as u64 == pblk
                {
                    w16(&mut root, last_off + 4, e_len + 1);
                    inode.set_inline_bytes(&root);
                    return Ok(0);
                }
            }
            if entries < max {
                let off = 12 + entries * 12;
                w32(&mut root, off, lblk);
                w16(&mut root, off + 4, 1);
                w16(&mut root, off + 6, (pblk >> 32) as u16);
                w32(&mut root, off + 8, pblk as u32);
                w16(&mut root, 2, (entries + 1) as u16);
                inode.set_inline_bytes(&root);
                return Ok(0);
            }
            // Split root leaf into depth 1
            let leaf_blk = self.alloc_block(goal_g)?;
            added_meta += 1;
            let mut leaf = vec![0u8; bsize];
            w16(&mut leaf, 0, EXT3_EXT_MAGIC);
            w16(&mut leaf, 2, (entries + 1) as u16);
            w16(&mut leaf, 4, max_ext_entries);
            w16(&mut leaf, 6, 0);
            leaf[12..12 + entries * 12].copy_from_slice(&root[12..12 + entries * 12]);
            let new_off = 12 + entries * 12;
            w32(&mut leaf, new_off, lblk);
            w16(&mut leaf, new_off + 4, 1);
            w16(&mut leaf, new_off + 6, (pblk >> 32) as u16);
            w32(&mut leaf, new_off + 8, pblk as u32);
            self.update_extent_block_csum(&mut leaf, ino, inode.generation);
            self.write_block(leaf_blk, &leaf)?;

            let first_lblk = r32(&leaf, 12);
            root.fill(0);
            w16(&mut root, 0, EXT3_EXT_MAGIC);
            w16(&mut root, 2, 1);
            w16(&mut root, 4, 4);
            w16(&mut root, 6, 1);
            w32(&mut root, 12, first_lblk);
            w32(&mut root, 16, leaf_blk as u32);
            w16(&mut root, 20, (leaf_blk >> 32) as u16);
            inode.set_inline_bytes(&root);
            return Ok(added_meta);
        }

        // Depth >= 1: follow last path down (for append) or matching path
        let mut path_blks: Vec<u64> = Vec::new();
        let mut cur_buf = root.to_vec();
        let mut cur_depth = depth;
        while cur_depth > 0 {
            let entries = r16(&cur_buf, 2) as usize;
            if entries == 0 {
                return Err(5);
            }
            let mut chosen = entries - 1;
            for i in 0..entries {
                let ei_blk = r32(&cur_buf, 12 + i * 12);
                if lblk < ei_blk && i > 0 {
                    chosen = i - 1;
                    break;
                }
            }
            let off = 12 + chosen * 12;
            let child = (r32(&cur_buf, off + 4) as u64) | ((r16(&cur_buf, off + 8) as u64) << 32);
            path_blks.push(child);
            let mut next_buf = vec![0u8; bsize];
            self.read_block(child, &mut next_buf)?;
            cur_buf = next_buf;
            cur_depth -= 1;
        }

        let leaf_blk = *path_blks.last().ok_or(5)?;
        let leaf_entries = r16(&cur_buf, 2) as usize;
        let leaf_max = r16(&cur_buf, 4) as usize;
        if leaf_entries > 0 {
            let last_off = 12 + (leaf_entries - 1) * 12;
            let e_blk = r32(&cur_buf, last_off);
            let e_len = r16(&cur_buf, last_off + 4);
            let e_start = (r32(&cur_buf, last_off + 8) as u64) | ((r16(&cur_buf, last_off + 6) as u64) << 32);
            if e_len < 0x8000 && e_blk + e_len as u32 == lblk && e_start + e_len as u64 == pblk {
                w16(&mut cur_buf, last_off + 4, e_len + 1);
                self.update_extent_block_csum(&mut cur_buf, ino, inode.generation);
                self.write_block(leaf_blk, &cur_buf)?;
                return Ok(0);
            }
        }
        if leaf_entries < leaf_max {
            let off = 12 + leaf_entries * 12;
            w32(&mut cur_buf, off, lblk);
            w16(&mut cur_buf, off + 4, 1);
            w16(&mut cur_buf, off + 6, (pblk >> 32) as u16);
            w32(&mut cur_buf, off + 8, pblk as u32);
            w16(&mut cur_buf, 2, (leaf_entries + 1) as u16);
            self.update_extent_block_csum(&mut cur_buf, ino, inode.generation);
            self.write_block(leaf_blk, &cur_buf)?;
            return Ok(0);
        }

        // Leaf block is full: allocate a new leaf block and attach to parent
        let new_leaf_blk = self.alloc_block(goal_g)?;
        added_meta += 1;
        let mut new_leaf = vec![0u8; bsize];
        w16(&mut new_leaf, 0, EXT3_EXT_MAGIC);
        w16(&mut new_leaf, 2, 1);
        w16(&mut new_leaf, 4, max_ext_entries);
        w16(&mut new_leaf, 6, 0);
        w32(&mut new_leaf, 12, lblk);
        w16(&mut new_leaf, 16, 1);
        w16(&mut new_leaf, 18, (pblk >> 32) as u16);
        w32(&mut new_leaf, 20, pblk as u32);
        self.update_extent_block_csum(&mut new_leaf, ino, inode.generation);
        self.write_block(new_leaf_blk, &new_leaf)?;

        if path_blks.len() == 1 {
            let r_entries = r16(&root, 2) as usize;
            let r_max = r16(&root, 4) as usize;
            if r_entries < r_max {
                let off = 12 + r_entries * 12;
                w32(&mut root, off, lblk);
                w32(&mut root, off + 4, new_leaf_blk as u32);
                w16(&mut root, off + 8, (new_leaf_blk >> 32) as u16);
                w16(&mut root, 2, (r_entries + 1) as u16);
                inode.set_inline_bytes(&root);
                return Ok(added_meta);
            }
            // Split root index into depth 2
            let idx_blk = self.alloc_block(goal_g)?;
            added_meta += 1;
            let mut idx = vec![0u8; bsize];
            w16(&mut idx, 0, EXT3_EXT_MAGIC);
            w16(&mut idx, 2, (r_entries + 1) as u16);
            w16(&mut idx, 4, max_ext_entries);
            w16(&mut idx, 6, 1);
            idx[12..12 + r_entries * 12].copy_from_slice(&root[12..12 + r_entries * 12]);
            let off = 12 + r_entries * 12;
            w32(&mut idx, off, lblk);
            w32(&mut idx, off + 4, new_leaf_blk as u32);
            w16(&mut idx, off + 8, (new_leaf_blk >> 32) as u16);
            self.update_extent_block_csum(&mut idx, ino, inode.generation);
            self.write_block(idx_blk, &idx)?;

            let first_blk = r32(&idx, 12);
            root.fill(0);
            w16(&mut root, 0, EXT3_EXT_MAGIC);
            w16(&mut root, 2, 1);
            w16(&mut root, 4, 4);
            w16(&mut root, 6, 2);
            w32(&mut root, 12, first_blk);
            w32(&mut root, 16, idx_blk as u32);
            w16(&mut root, 20, (idx_blk >> 32) as u16);
            inode.set_inline_bytes(&root);
            return Ok(added_meta);
        }

        // Attach to parent index block at path_blks[path_blks.len() - 2]
        let parent_blk = path_blks[path_blks.len() - 2];
        let mut pbuf = vec![0u8; bsize];
        self.read_block(parent_blk, &mut pbuf)?;
        let pentries = r16(&pbuf, 2) as usize;
        let pmax = r16(&pbuf, 4) as usize;
        if pentries < pmax {
            let off = 12 + pentries * 12;
            w32(&mut pbuf, off, lblk);
            w32(&mut pbuf, off + 4, new_leaf_blk as u32);
            w16(&mut pbuf, off + 8, (new_leaf_blk >> 32) as u16);
            w16(&mut pbuf, 2, (pentries + 1) as u16);
            self.update_extent_block_csum(&mut pbuf, ino, inode.generation);
            self.write_block(parent_blk, &pbuf)?;
            return Ok(added_meta);
        }
        Err(27)
    }

    pub fn collect_inode_blocks(
        &mut self,
        inode: &Inode,
    ) -> Result<(Vec<ExtentLeaf>, Vec<u64>), i32> {
        let mut data_extents = Vec::new();
        let mut meta_blocks = Vec::new();
        if inode.is_fast_symlink()
            || (inode.flags & EXT4_INLINE_DATA_FL) != 0
            || matches!(inode.mode & S_IFMT, S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
        {
            return Ok((data_extents, meta_blocks));
        }
        if inode.uses_extents() {
            let root = inode.inline_bytes();
            self.collect_extent_node(&root, &mut data_extents, &mut meta_blocks)?;
            return Ok((data_extents, meta_blocks));
        }
        let bsize = self.block_size();
        let ptrs = bsize / 4;
        for i in 0..12 {
            let b = inode.block[i] as u64;
            if b != 0 {
                data_extents.push(ExtentLeaf {
                    ee_block: i as u32,
                    ee_len: 1,
                    ee_start: b,
                });
            }
        }
        let mut lblk_base = 12u32;
        if inode.block[12] != 0 {
            let ind = inode.block[12] as u64;
            meta_blocks.push(ind);
            let mut buf = vec![0u8; bsize];
            self.read_block(ind, &mut buf)?;
            for i in 0..ptrs {
                let b = r32(&buf, i * 4) as u64;
                if b != 0 {
                    data_extents.push(ExtentLeaf {
                        ee_block: lblk_base + i as u32,
                        ee_len: 1,
                        ee_start: b,
                    });
                }
            }
        }
        lblk_base += ptrs as u32;
        if inode.block[13] != 0 {
            let dind = inode.block[13] as u64;
            meta_blocks.push(dind);
            let mut dbuf = vec![0u8; bsize];
            self.read_block(dind, &mut dbuf)?;
            for i in 0..ptrs {
                let ind = r32(&dbuf, i * 4) as u64;
                if ind != 0 {
                    meta_blocks.push(ind);
                    let mut ibuf = vec![0u8; bsize];
                    self.read_block(ind, &mut ibuf)?;
                    for j in 0..ptrs {
                        let b = r32(&ibuf, j * 4) as u64;
                        if b != 0 {
                            data_extents.push(ExtentLeaf {
                                ee_block: lblk_base + (i * ptrs + j) as u32,
                                ee_len: 1,
                                ee_start: b,
                            });
                        }
                    }
                }
            }
        }
        lblk_base += (ptrs * ptrs) as u32;
        if inode.block[14] != 0 {
            let tind = inode.block[14] as u64;
            meta_blocks.push(tind);
            let mut tbuf = vec![0u8; bsize];
            self.read_block(tind, &mut tbuf)?;
            for k in 0..ptrs {
                let dind = r32(&tbuf, k * 4) as u64;
                if dind != 0 {
                    meta_blocks.push(dind);
                    let mut dbuf = vec![0u8; bsize];
                    self.read_block(dind, &mut dbuf)?;
                    for i in 0..ptrs {
                        let ind = r32(&dbuf, i * 4) as u64;
                        if ind != 0 {
                            meta_blocks.push(ind);
                            let mut ibuf = vec![0u8; bsize];
                            self.read_block(ind, &mut ibuf)?;
                            for j in 0..ptrs {
                                let b = r32(&ibuf, j * 4) as u64;
                                if b != 0 {
                                    data_extents.push(ExtentLeaf {
                                        ee_block: lblk_base
                                            + (k * ptrs * ptrs + i * ptrs + j) as u32,
                                        ee_len: 1,
                                        ee_start: b,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok((data_extents, meta_blocks))
    }

    fn collect_extent_node(
        &mut self,
        node: &[u8],
        data: &mut Vec<ExtentLeaf>,
        meta: &mut Vec<u64>,
    ) -> Result<(), i32> {
        if node.len() < 12 || r16(node, 0) != EXT3_EXT_MAGIC {
            return Err(5);
        }
        let entries = r16(node, 2) as usize;
        let max = r16(node, 4) as usize;
        let depth = r16(node, 6);
        if entries > max || 12 + entries * 12 > node.len() {
            return Err(5);
        }
        if depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                let ee_block = r32(node, off);
                let ee_len = r16(node, off + 4);
                let ee_start = (r32(node, off + 8) as u64) | ((r16(node, off + 6) as u64) << 32);
                data.push(ExtentLeaf {
                    ee_block,
                    ee_len,
                    ee_start,
                });
            }
            return Ok(());
        }
        let bsize = self.block_size();
        for i in 0..entries {
            let off = 12 + i * 12;
            let child = (r32(node, off + 4) as u64) | ((r16(node, off + 8) as u64) << 32);
            if child != 0 {
                meta.push(child);
                let mut buf = vec![0u8; bsize];
                self.read_block(child, &mut buf)?;
                self.collect_extent_node(&buf, data, meta)?;
            }
        }
        Ok(())
    }

    pub fn find_inode_goal(&mut self, ino: u32, inode: &Inode, lblk: u64) -> u64 {
        if !inode.is_fast_symlink() && (inode.flags & EXT4_INLINE_DATA_FL) == 0 {
            if inode.uses_extents() {
                if let Ok((exts, _)) = self.collect_inode_blocks(inode) {
                    let mut chosen: Option<ExtentLeaf> = None;
                    for ex in exts {
                        if (ex.ee_block as u64) <= lblk {
                            chosen = Some(ex);
                        } else if chosen.is_none() {
                            chosen = Some(ex);
                            break;
                        } else {
                            break;
                        }
                    }
                    if let Some(ex) = chosen {
                        if lblk >= ex.ee_block as u64 {
                            return ex.ee_start + (lblk - ex.ee_block as u64);
                        }
                        return ex.ee_start;
                    }
                }
            } else if inode.block[0] != 0 {
                return inode.block[0] as u64;
            }
        }
        let (mut g, _) = self.group_of_inode(ino).unwrap_or((0, 0));
        let lf = self.sb.log_groups_per_flex();
        if lf > 0 {
            g &= !((1usize << lf) - 1);
        }
        self.group_first_block(g)
    }

    pub fn new_range(
        &mut self,
        fixed_goal: bool,
        min_len: bool,
        goal_blk: u64,
        len_blks: u64,
    ) -> Result<(u64, u64), i32> {
        if len_blks == 0 {
            return Err(22);
        }
        let fdb = self.sb.first_data_block() as u64;
        let max_blocks = self.sb.blocks_count();
        let goal = if goal_blk < fdb || goal_blk >= max_blocks {
            fdb
        } else {
            goal_blk
        };
        let mut start = goal;
        let mut looped = false;
        while !looped || start <= goal {
            let mut found = None;
            let mut b = start;
            while b < max_blocks {
                if !self.test_block_used(b)? {
                    found = Some(b);
                    break;
                }
                b += 1;
            }
            let Some(st) = found else {
                if fixed_goal || start == fdb {
                    return Err(28);
                }
                start = fdb;
                looped = true;
                continue;
            };
            if fixed_goal && st != goal {
                return Err(28);
            }
            let limit = st.saturating_add(len_blks - 1).min(max_blocks - 1);
            let mut end = st;
            while end <= limit {
                if self.test_block_used(end)? {
                    break;
                }
                end += 1;
            }
            let plen = end - st;
            if !min_len || plen >= len_blks {
                let bpg = self.sb.blocks_per_group() as u64;
                let mut cur = st;
                while cur < end {
                    if let Some(gr) = self.group_of_block(cur) {
                        if (self.groups[gr].flags & BG_BLOCK_UNINIT) != 0 {
                            let _ = self.read_block_bitmap(gr)?;
                        }
                    }
                    cur += bpg;
                }
                return Ok((st, plen));
            }
            if fixed_goal {
                return Err(28);
            }
            start = end + 1;
            if start >= max_blocks {
                if looped {
                    return Err(28);
                }
                looped = true;
                start = fdb;
            }
        }
        Err(28)
    }

    pub fn claim_range(&mut self, inode: &mut Inode, blk: u64, len: u64) -> Result<(), i32> {
        let cr_bits = self.sb.cluster_ratio_bits();
        let cr = 1u64 << cr_bits;
        let clusters = len.div_ceil(cr);
        let spb = (self.block_size() / 512) as u64;
        for c in 0..clusters {
            self.mark_block(blk + c * cr, true)?;
        }
        inode.blocks_512 += clusters * cr * spb;
        Ok(())
    }

    fn zero_blocks_range(&mut self, start_blk: u64, count: u64) -> Result<(), i32> {
        let zeros = vec![0u8; self.block_size()];
        let max_b = self.sb.blocks_count();
        for k in 0..count {
            if start_blk + k < max_b {
                self.write_block(start_blk + k, &zeros)?;
            }
        }
        Ok(())
    }

    fn map_cluster_in_leaves(&self, exts: &[ExtentLeaf], lblk: u64) -> u64 {
        let cr = self.sb.cluster_ratio();
        if cr <= 1 {
            return 0;
        }
        let cmask = cr - 1;
        let lblk_base = lblk & !cmask;
        let lblk_end = lblk_base + cmask;
        for ex in exts {
            let ex_start = ex.ee_block as u64;
            let ex_end = ex_start + ex.actual_len() as u64 - 1;
            if ex_end >= lblk_base && ex_start <= lblk_end {
                let sample_lblk = ex_start.max(lblk_base);
                let sample_pblk = ex.ee_start + (sample_lblk - ex_start);
                let p_base = sample_pblk & !cmask;
                return p_base + (lblk & cmask);
            }
        }
        0
    }

    fn map_cluster_in_tree(&self, tree: &ExtentNode, lblk: u64) -> u64 {
        let mut exts = Vec::new();
        tree.collect_leaves(&mut exts);
        self.map_cluster_in_leaves(&exts, lblk)
    }

    fn map_cluster_block(&mut self, inode: &Inode, lblk: u64) -> Result<u64, i32> {
        if self.sb.cluster_ratio() <= 1 {
            return Ok(0);
        }
        let (exts, _) = self.collect_inode_blocks(inode)?;
        Ok(self.map_cluster_in_leaves(&exts, lblk))
    }

    pub fn collect_extent_rows(&mut self, inode: &Inode) -> Result<Vec<ExtentRow>, i32> {
        let tree = ExtentNode::load(self, inode)?;
        let end_blk = inode.size.div_ceil(self.block_size() as u64);
        let mut out = Vec::new();
        tree.collect_rows(tree.depth, 0, end_blk, &mut out);
        Ok(out)
    }

    pub fn set_bmap_extent(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        lblk: u64,
        pblk: u64,
        uninit: bool,
    ) -> Result<(), i32> {
        if !inode.uses_extents() {
            return Err(22);
        }
        let mut tree = ExtentNode::load(self, inode)?;
        let lblk32 = lblk as u32;
        let mut leaves = Vec::new();
        tree.collect_leaves(&mut leaves);
        let covering = leaves
            .iter()
            .find(|ex| lblk32 >= ex.ee_block && lblk32 < ex.ee_block + ex.actual_len())
            .copied();

        if pblk == 0 {
            if let Some(ex) = covering {
                let len = ex.actual_len();
                let un = ex.is_uninit();
                let flag = if un { 0x8000 } else { 0 };
                if len == 1 {
                    tree.delete_leaf_by_lblk(self, inode, ex.ee_block);
                } else if lblk32 == ex.ee_block {
                    let updated = ExtentLeaf {
                        ee_block: ex.ee_block + 1,
                        ee_len: ((len - 1) as u16) | flag,
                        ee_start: ex.ee_start + 1,
                    };
                    tree.replace_leaf_by_lblk(ex.ee_block, updated);
                } else if lblk32 == ex.ee_block + len - 1 {
                    let updated = ExtentLeaf {
                        ee_block: ex.ee_block,
                        ee_len: ((len - 1) as u16) | flag,
                        ee_start: ex.ee_start,
                    };
                    tree.replace_leaf_by_lblk(ex.ee_block, updated);
                } else {
                    let left_len = lblk32 - ex.ee_block;
                    let right_len = len - left_len - 1;
                    let left = ExtentLeaf {
                        ee_block: ex.ee_block,
                        ee_len: (left_len as u16) | flag,
                        ee_start: ex.ee_start,
                    };
                    let right = ExtentLeaf {
                        ee_block: lblk32 + 1,
                        ee_len: (right_len as u16) | flag,
                        ee_start: ex.ee_start + left_len as u64 + 1,
                    };
                    tree.replace_leaf_by_lblk(ex.ee_block, left);
                    tree.insert_leaf(self, ino, inode, right)?;
                }
            }
            return tree.save(self, ino, inode);
        }

        let new_ex = ExtentLeaf {
            ee_block: lblk32,
            ee_len: if uninit { 0x8001 } else { 1 },
            ee_start: pblk,
        };
        if let Some(ex) = covering {
            let len = ex.actual_len();
            let flag = if ex.is_uninit() { 0x8000 } else { 0 };
            if len == 1 {
                tree.replace_leaf_by_lblk(ex.ee_block, new_ex);
            } else if lblk32 == ex.ee_block {
                let right = ExtentLeaf {
                    ee_block: ex.ee_block + 1,
                    ee_len: ((len - 1) as u16) | flag,
                    ee_start: ex.ee_start + 1,
                };
                tree.replace_leaf_by_lblk(ex.ee_block, new_ex);
                tree.insert_leaf(self, ino, inode, right)?;
            } else if lblk32 == ex.ee_block + len - 1 {
                let left = ExtentLeaf {
                    ee_block: ex.ee_block,
                    ee_len: ((len - 1) as u16) | flag,
                    ee_start: ex.ee_start,
                };
                tree.replace_leaf_by_lblk(ex.ee_block, left);
                tree.insert_leaf(self, ino, inode, new_ex)?;
            } else {
                let left_len = lblk32 - ex.ee_block;
                let right_len = len - left_len - 1;
                let left = ExtentLeaf {
                    ee_block: ex.ee_block,
                    ee_len: (left_len as u16) | flag,
                    ee_start: ex.ee_start,
                };
                let right = ExtentLeaf {
                    ee_block: lblk32 + 1,
                    ee_len: (right_len as u16) | flag,
                    ee_start: ex.ee_start + left_len as u64 + 1,
                };
                tree.replace_leaf_by_lblk(ex.ee_block, left);
                tree.insert_leaf(self, ino, inode, new_ex)?;
                tree.insert_leaf(self, ino, inode, right)?;
            }
        } else {
            tree.insert_leaf(self, ino, inode, new_ex)?;
        }
        tree.save(self, ino, inode)
    }

    pub fn bmap_alloc_indirect(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        lblk: u64,
    ) -> Result<u64, i32> {
        let bsize = self.block_size();
        let ptrs = (bsize / 4) as u64;
        let spb = (bsize / 512) as u64;
        if lblk < 12 {
            let idx = lblk as usize;
            if inode.block[idx] != 0 {
                return Ok(inode.block[idx] as u64);
            }
            let goal = if idx > 0 && inode.block[idx - 1] != 0 {
                inode.block[idx - 1] as u64
            } else {
                self.find_inode_goal(ino, inode, lblk)
            };
            let pblk = self.alloc_block_from_goal(goal, true)?;
            inode.block[idx] = pblk as u32;
            inode.blocks_512 += spb;
            return Ok(pblk);
        }
        let mut rel = lblk - 12;
        if rel < ptrs {
            if inode.block[12] == 0 {
                let ind = self.alloc_block_from_goal(inode.block[11] as u64, true)?;
                inode.block[12] = ind as u32;
                inode.blocks_512 += spb;
            }
            let ind = inode.block[12] as u64;
            return self.ind_alloc_entry(inode, ind, rel as usize, spb);
        }
        rel -= ptrs;
        if rel < ptrs * ptrs {
            if inode.block[13] == 0 {
                let dind = self.alloc_block_from_goal(inode.block[12] as u64, true)?;
                inode.block[13] = dind as u32;
                inode.blocks_512 += spb;
            }
            let dind = inode.block[13] as u64;
            let ind = self.ind_alloc_entry(inode, dind, (rel / ptrs) as usize, spb)?;
            return self.ind_alloc_entry(inode, ind, (rel % ptrs) as usize, spb);
        }
        rel -= ptrs * ptrs;
        if rel < ptrs * ptrs * ptrs {
            if inode.block[14] == 0 {
                let tind = self.alloc_block_from_goal(inode.block[13] as u64, true)?;
                inode.block[14] = tind as u32;
                inode.blocks_512 += spb;
            }
            let tind = inode.block[14] as u64;
            let dind = self.ind_alloc_entry(inode, tind, (rel / (ptrs * ptrs)) as usize, spb)?;
            let rem = rel % (ptrs * ptrs);
            let ind = self.ind_alloc_entry(inode, dind, (rem / ptrs) as usize, spb)?;
            return self.ind_alloc_entry(inode, ind, (rem % ptrs) as usize, spb);
        }
        Err(27)
    }

    fn ind_alloc_entry(
        &mut self,
        inode: &mut Inode,
        ind_blk: u64,
        nr: usize,
        spb: u64,
    ) -> Result<u64, i32> {
        let bsize = self.block_size();
        let mut buf = vec![0u8; bsize];
        self.read_block(ind_blk, &mut buf)?;
        let cur = r32(&buf, nr * 4) as u64;
        if cur != 0 {
            return Ok(cur);
        }
        let goal = if nr > 0 {
            let prev = r32(&buf, (nr - 1) * 4) as u64;
            if prev != 0 { prev } else { ind_blk }
        } else {
            ind_blk
        };
        let pblk = self.alloc_block_from_goal(goal, true)?;
        w32(&mut buf, nr * 4, pblk as u32);
        self.write_block(ind_blk, &buf)?;
        inode.blocks_512 += spb;
        Ok(pblk)
    }

    fn ext_falloc_helper(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        tree: &mut ExtentNode,
        mut left_opt: Option<ExtentLeaf>,
        mut right_opt: Option<ExtentLeaf>,
        mut range_start: u64,
        mut range_len: u64,
        mut alloc_goal: u64,
    ) -> Result<(), i32> {
        let cr = self.sb.cluster_ratio();
        let cmask = cr - 1;
        alloc_goal = (alloc_goal & !cmask) | (range_start & cmask);
        let max_uninit = (0x8000u64) & !cmask;
        let max_init = (0x8000u64 - 1) & !cmask;
        let fdb = self.sb.first_data_block() as u64;
        let max_blocks = self.sb.blocks_count();

        if let Some(ref mut left_ext) = left_opt {
            if cr > 1 {
                let fillable_max = if left_ext.is_uninit() { max_uninit } else { max_init };
                let mut fillable = fillable_max.saturating_sub(left_ext.actual_len() as u64);
                fillable = fillable.min(range_len);
                if fillable > 0 {
                    let mut cfill = (cr - (range_start & cmask)) & cmask;
                    if cfill > 0 {
                        cfill = cfill.min(fillable);
                        let orig_lblk = left_ext.ee_block;
                        let new_len = left_ext.actual_len() + cfill as u32;
                        let flag = if left_ext.is_uninit() { 0x8000 } else { 0 };
                        left_ext.ee_len = (new_len as u16) | flag;
                        range_start += cfill;
                        range_len -= cfill;
                        alloc_goal += cfill;
                        tree.replace_leaf_by_lblk(orig_lblk, *left_ext);
                        if !left_ext.is_uninit() {
                            self.zero_blocks_range(
                                left_ext.ee_start + (new_len as u64 - cfill),
                                cfill,
                            )?;
                        }
                    }
                }
            }
        }

        if let Some(ref mut right_ext) = right_opt {
            if cr > 1 && range_len > 0 {
                let fillable_max = if right_ext.is_uninit() { max_uninit } else { max_init };
                let mut fillable = fillable_max.saturating_sub(right_ext.actual_len() as u64);
                fillable = fillable.min(range_len);
                if fillable > 0 {
                    let mut cfill = (right_ext.ee_block as u64) & cmask;
                    if cfill > 0 {
                        cfill = cfill.min(fillable);
                        let orig_lblk = right_ext.ee_block;
                        let flag = if right_ext.is_uninit() { 0x8000 } else { 0 };
                        right_ext.ee_block -= cfill as u32;
                        right_ext.ee_start -= cfill;
                        right_ext.ee_len = ((right_ext.actual_len() + cfill as u32) as u16) | flag;
                        range_len -= cfill;
                        tree.replace_leaf_by_lblk(orig_lblk, *right_ext);
                        if !right_ext.is_uninit() {
                            self.zero_blocks_range(right_ext.ee_start, cfill)?;
                        }
                    }
                }
            }
        }

        // Try merging left_ext + range + right_ext
        let mut try_left = true;
        if let (Some(left_ext), Some(right_ext)) = (&mut left_opt, &mut right_opt) {
            if left_ext.is_uninit() && right_ext.is_uninit() && range_len > 0 {
                let max_l = max_uninit;
                let total_l = left_ext.actual_len() as u64 + range_len + right_ext.actual_len() as u64;
                if total_l <= max_l
                    && left_ext.ee_start + left_ext.actual_len() as u64 + range_len
                        == right_ext.ee_start
                {
                    let y = left_ext.ee_start + left_ext.actual_len() as u64;
                    let need = right_ext.ee_start - y;
                    if need > 0 {
                        if let Ok((pblk, plen)) = self.new_range(true, true, y, need + 1) {
                            if pblk == y && plen >= need + 1 {
                                self.claim_range(inode, pblk, need)?;
                                let orig_lblk = left_ext.ee_block;
                                left_ext.ee_len = (total_l as u16) | 0x8000;
                                tree.replace_leaf_by_lblk(orig_lblk, *left_ext);
                                tree.delete_leaf_by_lblk(self, inode, right_ext.ee_block);
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // Try extending left_ext
        if try_left {
            if let Some(ref mut left_ext) = left_opt {
                if range_len > 0 && left_ext.is_uninit() {
                    let mut fillable = max_uninit.saturating_sub(left_ext.actual_len() as u64);
                    fillable = fillable.min(range_len);
                    let x = left_ext.ee_block as u64 + left_ext.actual_len() as u64 - 1;
                    if cr > 1 && fillable > 0 {
                        if self.map_cluster_in_tree(tree, x + fillable) != 0 {
                            fillable = fillable.saturating_sub(1 + ((x + fillable) & cmask));
                        }
                    }
                    if fillable > 0 {
                        let goal_p = left_ext.ee_start + left_ext.actual_len() as u64;
                        if let Ok((pblk, plen)) = self.new_range(true, true, goal_p, fillable) {
                            self.claim_range(inode, pblk, plen)?;
                            let orig_lblk = left_ext.ee_block;
                            left_ext.ee_len =
                                ((left_ext.actual_len() as u64 + plen) as u16) | 0x8000;
                            range_start += plen;
                            range_len -= plen;
                            tree.replace_leaf_by_lblk(orig_lblk, *left_ext);
                        }
                    }
                }
            }
            let _ = &mut try_left;
        }

        // Try extending right_ext
        if let Some(ref mut right_ext) = right_opt {
            if range_len > 0 && right_ext.is_uninit() {
                let mut fillable = max_uninit.saturating_sub(right_ext.actual_len() as u64);
                fillable = fillable.min(range_len);
                if cr > 1 && fillable > 0 {
                    let edge = (right_ext.ee_block as u64).saturating_sub(fillable);
                    if self.map_cluster_in_tree(tree, edge) != 0 {
                        fillable = fillable.saturating_sub(cr - (edge & cmask));
                    }
                }
                if fillable > 0 && right_ext.ee_start >= fdb + fillable {
                    let goal_p = right_ext.ee_start - fillable;
                    if let Ok((pblk, plen)) = self.new_range(true, true, goal_p, fillable) {
                        self.claim_range(
                            inode,
                            pblk & !cmask,
                            plen + (pblk & cmask),
                        )?;
                        let orig_lblk = right_ext.ee_block;
                        right_ext.ee_block -= plen as u32;
                        right_ext.ee_start -= plen;
                        right_ext.ee_len = ((right_ext.actual_len() as u64 + plen) as u16) | 0x8000;
                        range_len -= plen;
                        tree.replace_leaf_by_lblk(orig_lblk, *right_ext);
                    }
                }
            }
        }

        // Implied cluster alloc on left/right ends
        if range_len > 0 && (range_start & cmask) != 0 {
            let mut cfill = (cr - (range_start & cmask)) & cmask;
            cfill = cfill.min(range_len);
            let pblk = self.map_cluster_in_tree(tree, range_start);
            if pblk != 0 {
                let newex = ExtentLeaf {
                    ee_block: range_start as u32,
                    ee_len: (cfill as u16) | 0x8000,
                    ee_start: pblk,
                };
                tree.insert_leaf(self, ino, inode, newex)?;
                range_start += cfill;
                range_len -= cfill;
            }
        }

        let y = range_start + range_len;
        if range_len > 0 && (y & cmask) != 0 {
            let mut cfill = y & cmask;
            cfill = cfill.min(range_len);
            let new_lblk = y & !cmask;
            let pblk = self.map_cluster_in_tree(tree, new_lblk);
            if pblk != 0 {
                let newex = ExtentLeaf {
                    ee_block: new_lblk as u32,
                    ee_len: (cfill as u16) | 0x8000,
                    ee_start: pblk,
                };
                tree.insert_leaf(self, ino, inode, newex)?;
                range_len -= cfill;
            }
        }

        if range_len == 0 {
            return Ok(());
        }

        let mut cur_lblk = range_start;
        let mut pblk_goal = alloc_goal;
        while range_len > 0 {
            let cfill = cur_lblk & cmask;
            let fillable = (range_len + cfill).min(max_uninit);
            let (pblk, plen) = self.new_range(false, false, pblk_goal & !cmask, fillable)?;
            self.claim_range(inode, pblk, plen)?;
            let step = plen.saturating_sub(cfill);
            let newex = ExtentLeaf {
                ee_block: cur_lblk as u32,
                ee_len: (step as u16) | 0x8000,
                ee_start: pblk + cfill,
            };
            tree.insert_leaf(self, ino, inode, newex)?;
            range_len -= step;
            cur_lblk += step;
            pblk_goal = pblk + step;
            if pblk_goal >= max_blocks {
                pblk_goal = fdb;
            }
        }
        Ok(())
    }

    pub fn fallocate_inode(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        start: u64,
        len: u64,
    ) -> Result<(), i32> {
        if len == 0 {
            return Ok(());
        }
        if !inode.uses_extents() {
            for lblk in start..start.saturating_add(len) {
                if self.inode_bmap(inode, lblk)? == 0 {
                    let _ = self.bmap_alloc_indirect(ino, inode, lblk)?;
                }
            }
            return Ok(());
        }

        let end = start + len - 1;
        let mut tree = ExtentNode::load(self, inode)?;
        let mut leaves = Vec::new();
        tree.collect_leaves(&mut leaves);

        if leaves.is_empty() {
            let base_goal = self.find_inode_goal(ino, inode, start);
            let (g, _) = self.new_range(false, false, base_goal, 1).unwrap_or((base_goal, 1));
            self.ext_falloc_helper(
                ino,
                inode,
                &mut tree,
                None,
                None,
                start,
                len,
                g + start,
            )?;
            return tree.save(self, ino, inode);
        }

        let mut cur = start;
        loop {
            let mut leaves = Vec::new();
            tree.collect_leaves(&mut leaves);
            if cur > end {
                break;
            }
            // Find covering or first leaf after cur
            let left_idx = leaves
                .iter()
                .rposition(|e| (e.ee_block as u64) <= cur);
            if let Some(li) = left_idx {
                let left_ex = leaves[li];
                let left_next = left_ex.ee_block as u64 + left_ex.actual_len() as u64;
                if left_next >= cur {
                    if left_next > end {
                        break;
                    }
                    let right_ex = leaves.get(li + 1).copied().filter(|re| (re.ee_block as u64) <= end + 1);
                    let rstart = left_next;
                    let rend = right_ex.map(|re| re.ee_block as u64 - 1).unwrap_or(end);
                    let mut goal = left_ex.ee_start + (rstart - left_ex.ee_block as u64);
                    if let Some(re) = right_ex {
                        if (rstart - left_next) > rend.wrapping_sub(re.ee_block as u64) {
                            goal = re.ee_start.saturating_sub(re.ee_block as u64 - rstart);
                        }
                    }
                    if rstart <= rend {
                        self.ext_falloc_helper(
                            ino,
                            inode,
                            &mut tree,
                            Some(left_ex),
                            right_ex,
                            rstart,
                            rend - rstart + 1,
                            goal,
                        )?;
                    }
                    cur = rend + 1;
                } else {
                    let right_ex = leaves.get(li + 1).copied().filter(|re| (re.ee_block as u64) <= end + 1);
                    let rend = right_ex.map(|re| re.ee_block as u64 - 1).unwrap_or(end);
                    let goal = left_ex.ee_start + (cur - left_ex.ee_block as u64);
                    if cur <= rend {
                        self.ext_falloc_helper(
                            ino,
                            inode,
                            &mut tree,
                            None,
                            right_ex,
                            cur,
                            rend - cur + 1,
                            goal,
                        )?;
                    }
                    cur = rend + 1;
                }
            } else {
                // First leaf starts strictly after cur
                let right_ex = leaves.first().copied().filter(|re| (re.ee_block as u64) <= end + 1);
                let rend = right_ex.map(|re| re.ee_block as u64 - 1).unwrap_or(end);
                let goal = if let Some(re) = right_ex {
                    re.ee_start.saturating_sub(re.ee_block as u64 - cur)
                } else {
                    self.find_inode_goal(ino, inode, cur)
                };
                if cur <= rend {
                    self.ext_falloc_helper(
                        ino,
                        inode,
                        &mut tree,
                        None,
                        right_ex,
                        cur,
                        rend - cur + 1,
                        goal,
                    )?;
                }
                cur = rend + 1;
            }
        }
        tree.save(self, ino, inode)
    }

    fn punch_extent_blocks(
        &mut self,
        tree: &ExtentNode,
        mut lfree_start: u64,
        mut free_start: u64,
        mut free_count: u32,
        freed_clusters: &mut u64,
    ) -> Result<(), i32> {
        let cr = self.sb.cluster_ratio();
        let cmask = cr - 1;
        if cr == 1 {
            *freed_clusters += free_count as u64;
            for _ in 0..free_count {
                let _ = self.free_block(free_start);
                free_start += 1;
            }
            return Ok(());
        }
        if (free_start & cmask) != 0 {
            let pblk = self.map_cluster_in_tree(tree, lfree_start);
            if pblk == 0 {
                let _ = self.free_block(free_start);
                *freed_clusters += 1;
            }
            let cfree = ((cr - (free_start & cmask)) as u32).min(free_count);
            free_count -= cfree;
            free_start += cfree as u64;
            lfree_start += cfree as u64;
        }
        while free_count >= cr as u32 {
            let _ = self.free_block(free_start);
            *freed_clusters += 1;
            free_count -= cr as u32;
            free_start += cr;
            lfree_start += cr;
        }
        if free_count > 0 {
            let pblk = self.map_cluster_in_tree(tree, lfree_start);
            if pblk == 0 {
                let _ = self.free_block(free_start);
                *freed_clusters += 1;
            }
        }
        Ok(())
    }

    pub fn punch_inode(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        start: u64,
        end: u64,
    ) -> Result<(), i32> {
        if start > end {
            return Err(22);
        }
        if !inode.uses_extents() {
            // Indirect punch preserving unpunched blocks in-place
            let (exts, _) = self.collect_inode_blocks(inode)?;
            let mut keep = Vec::new();
            for ex in exts {
                let lblk = ex.ee_block as u64;
                if lblk < start || lblk > end {
                    keep.push((lblk, ex.ee_start));
                }
            }
            let saved_acl = inode.file_acl;
            self.free_inode_blocks(inode)?;
            inode.file_acl = saved_acl;
            if saved_acl != 0 {
                let _ = self.mark_block(saved_acl, true);
                inode.blocks_512 += (self.block_size() / 512) as u64;
            }
            for (lblk, pblk) in keep {
                let _ = self.mark_block(pblk, true);
                let _ = self.inode_map_block(ino, inode, lblk, pblk);
            }
            return Ok(());
        }

        let mut tree = ExtentNode::load(self, inode)?;
        let mut leaves = Vec::new();
        tree.collect_leaves(&mut leaves);
        let mut freed_clusters = 0u64;

        for ex in leaves {
            let e_start = ex.ee_block as u64;
            let e_len = ex.actual_len() as u64;
            let e_next = e_start + e_len;
            if e_start > end || e_next <= start {
                continue;
            }
            let flag = if ex.is_uninit() { 0x8000 } else { 0 };
            if start <= e_start {
                let free_cnt = if e_next > end {
                    (end - e_start + 1) as u32
                } else {
                    e_len as u32
                };
                let new_len = e_len - free_cnt as u64;
                if new_len > 0 {
                    let updated = ExtentLeaf {
                        ee_block: (e_start + free_cnt as u64) as u32,
                        ee_len: (new_len as u16) | flag,
                        ee_start: ex.ee_start + free_cnt as u64,
                    };
                    tree.replace_leaf_by_lblk(ex.ee_block, updated);
                } else {
                    tree.delete_leaf_by_lblk(self, inode, ex.ee_block);
                }
                self.punch_extent_blocks(
                    &tree,
                    e_start,
                    ex.ee_start,
                    free_cnt,
                    &mut freed_clusters,
                )?;
            } else if end >= e_next - 1 {
                let new_len = (start - e_start) as u32;
                let free_cnt = (e_len as u32) - new_len;
                let updated = ExtentLeaf {
                    ee_block: ex.ee_block,
                    ee_len: (new_len as u16) | flag,
                    ee_start: ex.ee_start,
                };
                tree.replace_leaf_by_lblk(ex.ee_block, updated);
                self.punch_extent_blocks(
                    &tree,
                    e_start + new_len as u64,
                    ex.ee_start + new_len as u64,
                    free_cnt,
                    &mut freed_clusters,
                )?;
            } else {
                let left_len = (start - e_start) as u32;
                let free_cnt = (end - start + 1) as u32;
                let right_len = (e_next - end - 1) as u32;
                let left = ExtentLeaf {
                    ee_block: ex.ee_block,
                    ee_len: (left_len as u16) | flag,
                    ee_start: ex.ee_start,
                };
                let right = ExtentLeaf {
                    ee_block: (end + 1) as u32,
                    ee_len: (right_len as u16) | flag,
                    ee_start: ex.ee_start + (end + 1 - e_start),
                };
                tree.replace_leaf_by_lblk(ex.ee_block, left);
                tree.insert_leaf(self, ino, inode, right)?;
                self.punch_extent_blocks(
                    &tree,
                    e_start + left_len as u64,
                    ex.ee_start + left_len as u64,
                    free_cnt,
                    &mut freed_clusters,
                )?;
            }
        }
        let spb = (self.block_size() / 512) as u64;
        let sub_sects = freed_clusters * self.sb.cluster_ratio() * spb;
        inode.blocks_512 = inode.blocks_512.saturating_sub(sub_sects);
        tree.save(self, ino, inode)
    }

    pub fn free_inode_blocks(&mut self, inode: &mut Inode) -> Result<(), i32> {
        if inode.is_fast_symlink()
            || (inode.flags & EXT4_INLINE_DATA_FL) != 0
            || matches!(inode.mode & S_IFMT, S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
        {
            if inode.file_acl != 0 {
                let _ = self.free_block(inode.file_acl);
                inode.file_acl = 0;
            }
            inode.flags &= !EXT4_INLINE_DATA_FL;
            inode.block = [0u32; 15];
            inode.blocks_512 = 0;
            return Ok(());
        }
        let (exts, metas) = self.collect_inode_blocks(inode)?;
        for ex in exts {
            let len = ex.actual_len() as u64;
            for k in 0..len {
                let _ = self.free_block(ex.ee_start + k);
            }
        }
        for m in metas {
            let _ = self.free_block(m);
        }
        if inode.file_acl != 0 {
            let _ = self.free_block(inode.file_acl);
        }
        inode.block = [0u32; 15];
        inode.blocks_512 = 0;
        inode.file_acl = 0;
        Ok(())
    }

    pub fn ea_index_to_prefix(idx: u8) -> Option<&'static [u8]> {
        match idx {
            1 => Some(b"user."),
            2 => Some(b"system.posix_acl_access"),
            3 => Some(b"system.posix_acl_default"),
            4 => Some(b"trusted."),
            6 => Some(b"security."),
            7 => Some(b"system."),
            8 => Some(b"system.richacl"),
            _ => None,
        }
    }

    pub fn ea_split_name(full: &[u8]) -> Option<(u8, &[u8])> {
        if let Some(rest) = full.strip_prefix(b"user.") {
            Some((1, rest))
        } else if full == b"system.posix_acl_access" {
            Some((2, b""))
        } else if full == b"system.posix_acl_default" {
            Some((3, b""))
        } else if let Some(rest) = full.strip_prefix(b"trusted.") {
            Some((4, rest))
        } else if let Some(rest) = full.strip_prefix(b"security.") {
            Some((6, rest))
        } else if full == b"system.richacl" {
            Some((8, b""))
        } else if let Some(rest) = full.strip_prefix(b"system.") {
            Some((7, rest))
        } else {
            None
        }
    }

    fn ea_hash_entry(short: &[u8], val: &[u8]) -> u32 {
        let mut hash = 0u32;
        for &b in short {
            hash = hash.rotate_left(5) ^ (b as u32);
        }
        for chunk in val.chunks(4) {
            let mut word = [0u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            hash = hash.rotate_left(16) ^ u32::from_le_bytes(word);
        }
        hash
    }

    fn ea_sort_key(full: &[u8]) -> (u8, usize, &[u8]) {
        if let Some((idx, short)) = Self::ea_split_name(full) {
            (idx, short.len(), short)
        } else {
            (u8::MAX, full.len(), full)
        }
    }

    fn ea_decode_entries(
        &mut self,
        buf: &[u8],
        start_off: usize,
        value_base: usize,
        raw: bool,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        if buf.len() < start_off || r32(buf, 0) != EXT2_EXT_ATTR_MAGIC {
            return out;
        }
        let mut off = start_off;
        while off + 4 <= buf.len() {
            if r32(buf, off) == 0 {
                break;
            }
            if off + 16 > buf.len() {
                break;
            }
            let nlen = buf[off] as usize;
            let nidx = buf[off + 1];
            let voff = r16(buf, off + 2) as usize;
            let vinum = r32(buf, off + 4);
            let vsz = r32(buf, off + 8) as usize;
            let rec_len = (16 + nlen + 3) & !3;
            if off + rec_len > buf.len() || off + 16 + nlen > buf.len() {
                break;
            }
            if let Some(pfx) = Self::ea_index_to_prefix(nidx) {
                let mut full = pfx.to_vec();
                full.extend_from_slice(&buf[off + 16..off + 16 + nlen]);
                let val = if vinum != 0 && !raw {
                    self.read_file_data(vinum).unwrap_or_default()
                } else if vsz == 0 {
                    Vec::new()
                } else {
                    let start = value_base + voff;
                    if start + vsz <= buf.len() {
                        buf[start..start + vsz].to_vec()
                    } else {
                        Vec::new()
                    }
                };
                out.push((full, val));
            }
            off += rec_len;
        }
        out
    }

    fn ea_encode_entries(
        buf: &mut [u8],
        start_off: usize,
        value_base: usize,
        entries: &[(Vec<u8>, Vec<u8>)],
        compute_hash: bool,
    ) -> (usize, u32) {
        buf[start_off..].fill(0);
        if entries.is_empty() || buf.len() < start_off + 4 {
            return (0, 0);
        }
        let mut hdr_off = start_off;
        let mut val_end = buf.len();
        let mut h_hash = 0u32;
        let mut count = 0usize;
        for (full, val) in entries {
            let Some((nidx, short)) = Self::ea_split_name(full) else {
                break;
            };
            let rec_len = (16 + short.len() + 3) & !3;
            let val_pad = if val.is_empty() { 0 } else { (val.len() + 3) & !3 };
            if hdr_off + rec_len + 4 > val_end.saturating_sub(val_pad) {
                break;
            }
            let voff = if val.is_empty() {
                0usize
            } else {
                val_end -= val_pad;
                buf[val_end..val_end + val.len()].copy_from_slice(val);
                val_end - value_base
            };
            let ehash = if compute_hash {
                Self::ea_hash_entry(short, val)
            } else {
                0
            };
            if compute_hash {
                h_hash = h_hash.rotate_left(16) ^ ehash;
            }
            buf[hdr_off] = short.len() as u8;
            buf[hdr_off + 1] = nidx;
            w16(buf, hdr_off + 2, voff as u16);
            w32(buf, hdr_off + 4, 0);
            w32(buf, hdr_off + 8, val.len() as u32);
            w32(buf, hdr_off + 12, ehash);
            buf[hdr_off + 16..hdr_off + 16 + short.len()].copy_from_slice(short);
            hdr_off += rec_len;
            count += 1;
        }
        (count, h_hash)
    }

    pub fn ea_read_all(&mut self, iv: &Inode, raw: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut all = Vec::new();
        if iv.inline_tail.len() >= 4 && r32(&iv.inline_tail, 0) == EXT2_EXT_ATTR_MAGIC {
            all.extend(self.ea_decode_entries(&iv.inline_tail, 4, 4, raw));
        }
        if iv.file_acl != 0 {
            let mut eablk = vec![0u8; self.block_size()];
            if self.read_block(iv.file_acl, &mut eablk).is_ok() {
                for (k, v) in self.ea_decode_entries(&eablk, 0x20, 0, raw) {
                    if let Some(pos) = all.iter().position(|(ek, _)| ek == &k) {
                        all[pos].1 = v;
                    } else {
                        all.push((k, v));
                    }
                }
            }
        }
        all
    }

    pub fn ea_write_all(
        &mut self,
        ino: u32,
        iv: &mut Inode,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), i32> {
        for (k, _) in entries {
            if Self::ea_split_name(k).is_none() {
                return Err(22);
            }
        }
        let mut inline_first: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut rest: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (k, v) in entries {
            if k.as_slice() == b"system.data" {
                inline_first.push((k.clone(), v.clone()));
            } else {
                rest.push((k.clone(), v.clone()));
            }
        }
        rest.sort_by(|a, b| Self::ea_sort_key(&a.0).cmp(&Self::ea_sort_key(&b.0)));

        let mut ordered = Vec::with_capacity(entries.len());
        ordered.extend(inline_first);
        ordered.extend(rest);

        let bsize = self.block_size();
        let isz = self.sb.inode_size();
        let want_extra = if iv.extra_isize > 0 {
            iv.extra_isize as usize
        } else if isz > 0x80 {
            self.sb.want_extra_isize().max(self.sb.min_extra_isize()) as usize
        } else {
            0
        };
        if iv.inline_tail.is_empty() && isz > 0x80 + want_extra {
            iv.inline_tail = vec![0u8; isz - (0x80 + want_extra)];
            if iv.extra_isize == 0 {
                iv.extra_isize = want_extra as u16;
            }
        }

        let mut ibody_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut block_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut avail = iv.inline_tail.len().saturating_sub(8);
        for (k, v) in ordered {
            let (_, short) = Self::ea_split_name(&k).unwrap();
            let rec_len = (16 + short.len() + 3) & !3;
            let val_pad = if v.is_empty() { 0 } else { (v.len() + 3) & !3 };
            let need = rec_len + val_pad;
            if need <= avail {
                avail -= need;
                ibody_entries.push((k, v));
            } else if k.as_slice() == b"system.data" {
                return Err(28);
            } else {
                block_entries.push((k, v));
            }
        }
        if iv.inline_tail.len() >= 8 && !ibody_entries.is_empty() {
            w32(&mut iv.inline_tail, 0, EXT2_EXT_ATTR_MAGIC);
            let (cnt, _) =
                Self::ea_encode_entries(&mut iv.inline_tail, 4, 4, &ibody_entries, false);
            if cnt == 0 {
                iv.inline_tail.fill(0);
            }
        } else if !iv.inline_tail.is_empty() {
            iv.inline_tail.fill(0);
        }

        if block_entries.is_empty() {
            if iv.file_acl != 0 {
                let old = iv.file_acl;
                iv.file_acl = 0;
                iv.blocks_512 = iv.blocks_512.saturating_sub((bsize / 512) as u64);
                let _ = self.free_block(old);
            }
        } else {
            let mut blk = vec![0u8; bsize];
            w32(&mut blk, 0x00, EXT2_EXT_ATTR_MAGIC);
            w32(&mut blk, 0x04, 1);
            w32(&mut blk, 0x08, 1);
            let (cnt, h_hash) = Self::ea_encode_entries(&mut blk, 0x20, 0, &block_entries, true);
            if cnt < block_entries.len() {
                return Err(28);
            }
            w32(&mut blk, 0x0C, h_hash);
            if iv.file_acl == 0 {
                let goal = self.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
                let pblk = self.alloc_block(goal)?;
                iv.file_acl = pblk;
                iv.blocks_512 += (bsize / 512) as u64;
            }
            if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                w32(&mut blk, 0x10, 0);
                let crc = crc32c_le(self.sb.csum_seed(), &iv.file_acl.to_le_bytes());
                let crc = crc32c_le(crc, &blk);
                w32(&mut blk, 0x10, crc);
            }
            self.write_block(iv.file_acl, &blk)?;
        }

        if !entries.is_empty() && !self.sb.has_compat(COMPAT_EXT_ATTR) {
            let compat = self.sb.feature_compat() | COMPAT_EXT_ATTR;
            self.sb.set_feature_compat(compat);
            self.dirty_sb = true;
        }
        self.write_inode(ino, iv)?;
        Ok(())
    }

    pub fn write_inline_file(&mut self, ino: u32, data: &[u8]) -> Result<bool, i32> {
        if !self.rw {
            return Err(30);
        }
        if !self.sb.has_incompat(INCOMPAT_INLINE_DATA) {
            return Ok(false);
        }
        let mut inode = self.read_inode(ino)?;
        let isz = self.sb.inode_size();
        let want_extra = if inode.extra_isize > 0 {
            inode.extra_isize as usize
        } else if isz > 0x80 {
            self.sb.want_extra_isize().max(self.sb.min_extra_isize()) as usize
        } else {
            0
        };
        let tail_len = if !inode.inline_tail.is_empty() {
            inode.inline_tail.len()
        } else if isz > 0x80 + want_extra {
            isz - (0x80 + want_extra)
        } else {
            0
        };
        // Need header(4) + "system.data" entry(20) + term(4) + padded value in inline_tail
        let ea_val = if data.len() > 60 { &data[60..] } else { &[][..] };
        let ea_val_pad = if ea_val.is_empty() {
            0
        } else {
            (ea_val.len() + 3) & !3
        };
        // Check against current EAs too
        let mut eas = self.ea_read_all(&inode, false);
        let other_need: usize = eas
            .iter()
            .filter(|(k, _)| k.as_slice() != b"system.data")
            .map(|(k, v)| {
                let s_len = Self::ea_split_name(k).map(|(_, s)| s.len()).unwrap_or(0);
                let rec = (16 + s_len + 3) & !3;
                let vp = if v.is_empty() { 0 } else { (v.len() + 3) & !3 };
                rec + vp
            })
            .sum();
        let need_total = if tail_len >= 28 { 20 + ea_val_pad } else { usize::MAX };
        if data.len() > 60 && (need_total + other_need > tail_len.saturating_sub(8) || tail_len < 28) {
            return Ok(false);
        }

        inode.flags = (inode.flags & !EXT4_EXTENTS_FL) | EXT4_INLINE_DATA_FL;
        inode.set_inline_bytes(&data[..data.len().min(60)]);
        inode.size = data.len() as u64;
        inode.blocks_512 = 0;

        if tail_len >= 28 {
            if let Some(pos) = eas.iter().position(|(k, _)| k.as_slice() == b"system.data") {
                eas[pos].1 = ea_val.to_vec();
            } else {
                eas.insert(0, (b"system.data".to_vec(), ea_val.to_vec()));
            }
            if self.ea_write_all(ino, &mut inode, &eas).is_err() {
                if data.len() > 60 {
                    return Ok(false);
                }
                self.write_inode(ino, &inode)?;
            }
        } else {
            self.write_inode(ino, &inode)?;
        }
        Ok(true)
    }

    pub fn read_file_data(&mut self, ino: u32) -> Result<Vec<u8>, i32> {
        let inode = self.read_inode(ino)?;
        if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            let total = inode.size as usize;
            let mut out = Vec::with_capacity(total);
            let raw = inode.inline_bytes();
            let first = total.min(60);
            out.extend_from_slice(&raw[..first]);
            if total > 60 {
                let eas = self.ea_read_all(&inode, false);
                if let Some((_, val)) = eas.iter().find(|(k, _)| k.as_slice() == b"system.data") {
                    let take = (total - 60).min(val.len());
                    out.extend_from_slice(&val[..take]);
                }
                if out.len() < total {
                    out.resize(total, 0);
                }
            }
            return Ok(out);
        }
        if inode.is_fast_symlink() {
            let raw = inode.inline_bytes();
            return Ok(raw[..(inode.size as usize).min(60)].to_vec());
        }
        let bsize = self.block_size();
        let total = inode.size as usize;
        let mut out = Vec::with_capacity(total);
        let nblks = total.div_ceil(bsize);
        let mut blk_buf = vec![0u8; bsize];
        for lblk in 0..nblks {
            let pblk = self.inode_bmap(&inode, lblk as u64)?;
            let take = (total - out.len()).min(bsize);
            if pblk == 0 {
                out.resize(out.len() + take, 0);
            } else {
                self.read_block(pblk, &mut blk_buf)?;
                out.extend_from_slice(&blk_buf[..take]);
            }
        }
        Ok(out)
    }

    pub fn write_file_data(&mut self, ino: u32, data: &[u8]) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let mut inode = self.read_inode(ino)?;
        let saved_eas: Option<Vec<(Vec<u8>, Vec<u8>)>> = if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            let mut eas = self.ea_read_all(&inode, false);
            eas.retain(|(k, _)| k.as_slice() != b"system.data");
            Some(eas)
        } else {
            None
        };
        self.free_inode_blocks(&mut inode)?;
        inode.flags &= !EXT4_INLINE_DATA_FL;
        if self.sb.has_incompat(INCOMPAT_EXTENTS) {
            inode.init_extent_root();
        } else {
            inode.flags &= !EXT4_EXTENTS_FL;
            inode.block = [0u32; 15];
        }
        let bsize = self.block_size();
        let goal_g = self.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
        let nblks = data.len().div_ceil(bsize);
        let mut blk_buf = vec![0u8; bsize];
        for lblk in 0..nblks {
            let start = lblk * bsize;
            let end = (start + bsize).min(data.len());
            let chunk = &data[start..end];
            if chunk.iter().all(|&b| b == 0) {
                continue;
            }
            let pblk = self.inode_alloc_block_at(ino, &mut inode, lblk as u64, goal_g)?;
            blk_buf.fill(0);
            blk_buf[..chunk.len()].copy_from_slice(chunk);
            self.write_block(pblk, &blk_buf)?;
        }
        inode.size = data.len() as u64;
        if inode.size >= 0x8000_0000 && !self.sb.has_ro_compat(RO_COMPAT_LARGE_FILE) {
            let rc = self.sb.feature_ro_compat() | RO_COMPAT_LARGE_FILE;
            self.sb.set_feature_ro_compat(rc);
            self.dirty_sb = true;
        }
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        inode.mtime = now;
        inode.ctime = now;
        if let Some(eas) = saved_eas {
            self.ea_write_all(ino, &mut inode, &eas)?;
        } else {
            self.write_inode(ino, &inode)?;
        }
        Ok(())
    }

    // ---- Directories & Paths ----

    pub fn update_dir_block_csum(&self, blk: &mut [u8], dir_ino: u32, dir_gen: u32) {
        if !self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) || blk.len() < 12 {
            return;
        }
        let tail = blk.len() - 12;
        if r32(blk, tail) == 0 && r16(blk, tail + 4) == 12 && r16(blk, tail + 6) == 0xDE00 {
            let mut crc = crc32c_le(self.sb.csum_seed(), &dir_ino.to_le_bytes());
            crc = crc32c_le(crc, &dir_gen.to_le_bytes());
            crc = crc32c_le(crc, &blk[..tail]);
            w32(blk, tail + 8, crc);
            return;
        }
        let _ = self.update_dx_block_csum(blk, dir_ino, dir_gen);
    }

    pub fn dx_countlimit_offset(blk: &[u8]) -> Option<usize> {
        if blk.len() < 40 {
            return None;
        }
        // dx_root has '.' (rec_len == 12, name == ".") and '..' (rec_len == bsize - 12, name == "..")
        if r32(blk, 0) != 0
            && r16(blk, 4) == 12
            && blk[6] == 1
            && blk[8] == b'.'
            && r16(blk, 16) as usize == blk.len() - 12
            && blk[18] == 2
            && &blk[20..22] == b".."
            && r32(blk, 24) == 0
            && blk[29] == 8
        {
            return Some(32);
        }
        // dx_node has fake dirent (inode == 0, rec_len == bsize)
        if r32(blk, 0) == 0 && r16(blk, 4) as usize == blk.len() {
            let limit = r16(blk, 8) as usize;
            let count = r16(blk, 10) as usize;
            if limit > 0 && count <= limit && 8 + limit * 8 <= blk.len() {
                return Some(8);
            }
        }
        None
    }

    pub fn compute_dx_csum(
        &self,
        dir_ino: u32,
        dir_gen: u32,
        blk: &[u8],
        coff: usize,
        count: usize,
        tail_off: usize,
    ) -> u32 {
        let size = coff + count * 8;
        let mut crc = crc32c_le(self.sb.csum_seed(), &dir_ino.to_le_bytes());
        crc = crc32c_le(crc, &dir_gen.to_le_bytes());
        crc = crc32c_le(crc, &blk[..size]);
        crc = crc32c_le(crc, &blk[tail_off..tail_off + 4]);
        crc32c_le(crc, &[0u8; 4])
    }

    fn update_dx_block_csum(&self, blk: &mut [u8], dir_ino: u32, dir_gen: u32) -> bool {
        let Some(coff) = Self::dx_countlimit_offset(blk) else {
            return false;
        };
        let limit = r16(blk, coff) as usize;
        let count = r16(blk, coff + 2) as usize;
        let tail_off = coff + limit * 8;
        if count > limit || tail_off + 8 > blk.len() {
            return false;
        }
        w32(blk, tail_off, 0);
        let crc = self.compute_dx_csum(dir_ino, dir_gen, blk, coff, count, tail_off);
        w32(blk, tail_off + 4, crc);
        true
    }

    pub fn dirhash(&self, name: &[u8]) -> (u32, u32) {
        self.dirhash_with_version(self.sb.def_hash_version(), name)
    }

    pub fn dirhash_with_version(&self, hash_version: u8, name: &[u8]) -> (u32, u32) {
        let unsigned = (self.sb.flags() & EXT2_FLAGS_UNSIGNED_HASH) != 0;
        let mut ver = hash_version;
        if ver == 0 {
            ver = EXT2_HASH_HALF_MD4;
        }
        let seed_words = self.sb.hash_seed();
        let seed = if seed_words == [0u32; 4] {
            [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476]
        } else {
            seed_words
        };

        let str2hashbuf = |msg: &[u8], num: usize, buf: &mut [u32], unsigned_flag: bool| {
            let pad = (msg.len() as u32 & 0xFF) * 0x0101_0101;
            let mut val = pad;
            let mut count = 0usize;
            for (idx, &b) in msg.iter().take(num * 4).enumerate() {
                if (idx % 4) == 0 {
                    val = pad;
                }
                let bv = if unsigned_flag {
                    b as u32
                } else {
                    (b as i8 as i32) as u32
                };
                val = bv.wrapping_add(val << 8);
                if (idx % 4) == 3 {
                    buf[count] = val;
                    count += 1;
                }
            }
            if count < num {
                buf[count] = val;
                count += 1;
                while count < num {
                    buf[count] = pad;
                    count += 1;
                }
            }
        };

        match ver {
            EXT2_HASH_LEGACY | EXT2_HASH_LEGACY_UNSIGNED => {
                let u = unsigned || ver == EXT2_HASH_LEGACY_UNSIGNED;
                let mut h0: u32 = 0x12A3_FE2D;
                let mut h1: u32 = 0x37AB_E8F9;
                for &b in name {
                    let c = if u { b as i32 } else { b as i8 as i32 };
                    let h = h1.wrapping_add(h0 ^ ((c as u32).wrapping_mul(715_2373)));
                    let h = if (h & 0x8000_0000) != 0 {
                        h.wrapping_sub(0x7FFF_FFFF)
                    } else {
                        h
                    };
                    h1 = h0;
                    h0 = h;
                }
                ((h0 << 1) & !1, 0)
            }
            EXT2_HASH_HALF_MD4 | EXT2_HASH_HALF_MD4_UNSIGNED => {
                let u = unsigned || ver == EXT2_HASH_HALF_MD4_UNSIGNED;
                let mut buf = seed;
                let mut chunk_in = [0u32; 8];
                let mut pos = 0usize;
                let f_fn = |x: u32, y: u32, z: u32| -> u32 { z ^ (x & (y ^ z)) };
                let g_fn = |x: u32, y: u32, z: u32| -> u32 { (x & y) | (x & z) | (y & z) };
                let h_fn = |x: u32, y: u32, z: u32| -> u32 { x ^ y ^ z };
                loop {
                    let rem = &name[pos..];
                    str2hashbuf(rem, 8, &mut chunk_in, u);
                    let (mut a, mut b, mut c, mut d) = (buf[0], buf[1], buf[2], buf[3]);
                    // Round 1
                    for &(idx, sh) in &[(0, 3), (1, 7), (2, 11), (3, 19), (4, 3), (5, 7), (6, 11), (7, 19)] {
                        let tmp = a.wrapping_add(f_fn(b, c, d)).wrapping_add(chunk_in[idx]).rotate_left(sh);
                        a = d;
                        d = c;
                        c = b;
                        b = tmp;
                    }
                    // Round 2
                    for &(idx, sh) in &[(1, 3), (3, 5), (5, 9), (7, 13), (0, 3), (2, 5), (4, 9), (6, 13)] {
                        let tmp = a
                            .wrapping_add(g_fn(b, c, d))
                            .wrapping_add(chunk_in[idx])
                            .wrapping_add(0x5A82_7999)
                            .rotate_left(sh);
                        a = d;
                        d = c;
                        c = b;
                        b = tmp;
                    }
                    // Round 3
                    for &(idx, sh) in &[(3, 3), (7, 9), (2, 11), (6, 15), (1, 3), (5, 9), (0, 11), (4, 15)] {
                        let tmp = a
                            .wrapping_add(h_fn(b, c, d))
                            .wrapping_add(chunk_in[idx])
                            .wrapping_add(0x6ED9_EBA1)
                            .rotate_left(sh);
                        a = d;
                        d = c;
                        c = b;
                        b = tmp;
                    }
                    buf[0] = buf[0].wrapping_add(a);
                    buf[1] = buf[1].wrapping_add(b);
                    buf[2] = buf[2].wrapping_add(c);
                    buf[3] = buf[3].wrapping_add(d);
                    if rem.len() <= 32 {
                        break;
                    }
                    pos += 32;
                }
                (buf[1] & !1, buf[2])
            }
            _ => {
                // TEA / TEA_UNSIGNED
                let u = unsigned || ver == EXT2_HASH_TEA_UNSIGNED;
                let mut buf = seed;
                let mut chunk_in = [0u32; 4];
                let mut pos = 0usize;
                loop {
                    let rem = &name[pos..];
                    str2hashbuf(rem, 4, &mut chunk_in, u);
                    let mut x = buf[0];
                    let mut y = buf[1];
                    let (a, b, c, d) = (chunk_in[0], chunk_in[1], chunk_in[2], chunk_in[3]);
                    let mut sum = 0u32;
                    let delta = 0x9E37_79B9u32;
                    for _ in 0..16 {
                        sum = sum.wrapping_add(delta);
                        x = x.wrapping_add(
                            (y << 4).wrapping_add(a) ^ y.wrapping_add(sum) ^ (y >> 5).wrapping_add(b),
                        );
                        y = y.wrapping_add(
                            (x << 4).wrapping_add(c) ^ x.wrapping_add(sum) ^ (x >> 5).wrapping_add(d),
                        );
                    }
                    buf[0] = buf[0].wrapping_add(x);
                    buf[1] = buf[1].wrapping_add(y);
                    if rem.len() <= 16 {
                        break;
                    }
                    pos += 16;
                }
                (buf[0] & !1, buf[1])
            }
        }
    }

    /// Rewrite checksum tails on a directory's blocks (`add_csum`: insert/update, `strip_csum`: remove).
    /// Returns `Ok(true)` if any block had insufficient space for a checksum tail (caller should request `e2fsck -fD`).
    pub fn rewrite_dir_csums(&mut self, dir_ino: u32, add_csum: bool, strip_csum: bool) -> Result<bool, i32> {
        let iv = self.read_inode(dir_ino)?;
        if !iv.is_dir() || (iv.flags & EXT4_INLINE_DATA_FL) != 0 || iv.size == 0 {
            return Ok(false);
        }
        let bsize = self.block_size();
        if bsize < 24 {
            return Ok(false);
        }
        let nblks = (iv.size as usize).div_ceil(bsize);
        let mut blk = vec![0u8; bsize];
        let mut needs_fsck = false;
        let is_dx = (iv.flags & EXT4_INDEX_FL) != 0;

        for lblk in 0..nblks {
            let pblk = self.inode_bmap(&iv, lblk as u64)?;
            if pblk == 0 {
                continue;
            }
            self.read_block(pblk, &mut blk)?;

            if is_dx {
                if let Some(coff) = Self::dx_countlimit_offset(&blk) {
                    let max_entries = (bsize - coff) / 8;
                    let limit = r16(&blk, coff) as usize;
                    let count = r16(&blk, coff + 2) as usize;
                    if add_csum {
                        if limit == max_entries {
                            if count < max_entries {
                                w16(&mut blk, coff, (max_entries - 1) as u16);
                                self.update_dx_block_csum(&mut blk, dir_ino, iv.generation);
                                self.write_block(pblk, &blk)?;
                            } else {
                                needs_fsck = true;
                            }
                        } else if limit < max_entries {
                            self.update_dx_block_csum(&mut blk, dir_ino, iv.generation);
                            self.write_block(pblk, &blk)?;
                        } else {
                            needs_fsck = true;
                        }
                    } else if strip_csum {
                        let tail_off = coff + limit * 8;
                        if limit + 1 == max_entries && tail_off + 8 <= bsize {
                            w16(&mut blk, coff, max_entries as u16);
                            blk[tail_off..tail_off + 8].fill(0);
                            self.write_block(pblk, &blk)?;
                        }
                    }
                    continue;
                }
            }

            // Linear leaf directory block
            let tail_off = bsize - 12;
            let has_tail = r32(&blk, tail_off) == 0
                && r16(&blk, tail_off + 4) == 12
                && r16(&blk, tail_off + 6) == 0xDE00;
            if add_csum {
                if has_tail {
                    self.update_dir_block_csum(&mut blk, dir_ino, iv.generation);
                    self.write_block(pblk, &blk)?;
                    continue;
                }
                // Walk entries to find last entry spanning to bsize
                let mut off = 0usize;
                let mut last_off = None;
                let mut valid = true;
                while off + 8 <= bsize {
                    let rec_len = r16(&blk, off + 4) as usize;
                    if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > bsize {
                        valid = false;
                        break;
                    }
                    last_off = Some(off);
                    off += rec_len;
                }
                if !valid || off != bsize {
                    needs_fsck = true;
                    continue;
                }
                let Some(loff) = last_off else {
                    needs_fsck = true;
                    continue;
                };
                let l_ino = r32(&blk, loff);
                let l_rec = r16(&blk, loff + 4) as usize;
                let l_name = blk[loff + 6] as usize;
                let min_need = if l_ino == 0 {
                    0
                } else {
                    (8 + l_name + 3) & !3
                };
                if l_ino == 0 && l_rec == 12 {
                    w32(&mut blk, tail_off, 0);
                    w16(&mut blk, tail_off + 4, 12);
                    w16(&mut blk, tail_off + 6, 0xDE00);
                    self.update_dir_block_csum(&mut blk, dir_ino, iv.generation);
                    self.write_block(pblk, &blk)?;
                } else if l_ino != 0 && l_rec > min_need + 12 {
                    w16(&mut blk, loff + 4, (l_rec - 12) as u16);
                    w32(&mut blk, tail_off, 0);
                    w16(&mut blk, tail_off + 4, 12);
                    w16(&mut blk, tail_off + 6, 0xDE00);
                    self.update_dir_block_csum(&mut blk, dir_ino, iv.generation);
                    self.write_block(pblk, &blk)?;
                } else if l_ino == 0 && l_rec >= 20 {
                    w16(&mut blk, loff + 4, (l_rec - 12) as u16);
                    w32(&mut blk, tail_off, 0);
                    w16(&mut blk, tail_off + 4, 12);
                    w16(&mut blk, tail_off + 6, 0xDE00);
                    self.update_dir_block_csum(&mut blk, dir_ino, iv.generation);
                    self.write_block(pblk, &blk)?;
                } else {
                    needs_fsck = true;
                }
            } else if strip_csum && has_tail {
                let mut off = 0usize;
                let mut last_off = None;
                while off + 8 <= tail_off {
                    let rec_len = r16(&blk, off + 4) as usize;
                    if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > tail_off {
                        break;
                    }
                    last_off = Some(off);
                    off += rec_len;
                }
                if off == tail_off {
                    if let Some(loff) = last_off {
                        let l_rec = r16(&blk, loff + 4) as usize;
                        w16(&mut blk, loff + 4, (l_rec + 12) as u16);
                        blk[tail_off..bsize].fill(0);
                        self.write_block(pblk, &blk)?;
                    }
                }
            }
        }
        Ok(needs_fsck)
    }

    pub fn rehash_directory(&mut self, dir_ino: u32) -> Result<(), i32> {
        let mut dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() || (dir_inode.flags & EXT4_INLINE_DATA_FL) != 0 || dir_inode.size == 0 {
            return Ok(());
        }
        let bsize = self.block_size();
        let has_csum = self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let has_ft = self.sb.has_incompat(INCOMPAT_FILETYPE);
        let ft_dir = if has_ft { EXT2_FT_DIR } else { 0 };
        let usable = if has_csum { bsize - 12 } else { bsize };

        let mut all_entries = self.dir_list(dir_ino)?;
        let parent_ino = all_entries
            .iter()
            .find(|e| e.name.as_slice() == b"..")
            .map(|e| e.inode)
            .unwrap_or(dir_ino);
        all_entries.retain(|e| e.name.as_slice() != b"." && e.name.as_slice() != b"..");

        // Collect existing physical blocks so we can reuse in place and free surplus
        let old_nblks = (dir_inode.size as usize).div_ceil(bsize);
        let mut old_pblks = Vec::with_capacity(old_nblks);
        for lblk in 0..old_nblks {
            if let Ok(p) = self.inode_bmap(&dir_inode, lblk as u64) {
                if p != 0 {
                    old_pblks.push(p);
                }
            }
        }

        let lpf_ino = self
            .dir_lookup(EXT2_ROOT_INO, b"lost+found")
            .ok()
            .flatten()
            .map(|e| e.inode);

        // Helper to write directory blocks: reuse old_pblks in-place (preserving extent layout),
        // append newly allocated blocks at the end, and shrink surplus unless dir is lost+found.
        let write_new_dir_blocks = |this: &mut Self,
                                    inode: &mut Inode,
                                    old_pblks: &[u64],
                                    blocks: &mut Vec<Vec<u8>>|
         -> Result<(), i32> {
            let bw_before = this.bytes_written;
            if Some(dir_ino) == lpf_ino && blocks.len() < old_pblks.len() {
                while blocks.len() < old_pblks.len() {
                    let mut eb = vec![0u8; bsize];
                    w16(&mut eb, 4, usable as u16);
                    if has_csum {
                        w32(&mut eb, usable, 0);
                        w16(&mut eb, usable + 4, 12);
                        w16(&mut eb, usable + 6, 0xDE00);
                        this.update_dir_block_csum(&mut eb, dir_ino, inode.generation);
                    }
                    blocks.push(eb);
                }
            }
            let common = old_pblks.len().min(blocks.len());
            for lblk in 0..common {
                this.write_block(old_pblks[lblk], &blocks[lblk])?;
            }
            if blocks.len() > old_pblks.len() {
                let mut goal_blk = *old_pblks.last().unwrap_or(&(this.sb.first_data_block() as u64));
                for (lblk, data) in blocks.iter().enumerate().skip(old_pblks.len()) {
                    let pblk = this.alloc_block_from_goal(goal_blk, false)?;
                    this.inode_map_block(dir_ino, inode, lblk as u64, pblk)?;
                    this.write_block(pblk, data)?;
                    goal_blk = pblk.saturating_add(1);
                }
            } else if blocks.len() < old_pblks.len() {
                let (_, tree_meta) = this.collect_inode_blocks(inode).unwrap_or_default();
                for &mb in &tree_meta {
                    if mb != inode.file_acl {
                        let _ = this.free_block(mb);
                    }
                }
                for &p in &old_pblks[blocks.len()..] {
                    let _ = this.free_block(p);
                }
                let spb = (bsize / 512) as u64;
                let ea_secs = if inode.file_acl != 0 { spb } else { 0 };
                inode.block = [0u32; 15];
                inode.blocks_512 = ea_secs;
                if this.sb.has_incompat(INCOMPAT_EXTENTS) {
                    inode.flags |= EXT4_EXTENTS_FL;
                    inode.init_extent_root();
                } else {
                    inode.flags &= !EXT4_EXTENTS_FL;
                }
                for (lblk, &pblk) in old_pblks[..common].iter().enumerate() {
                    this.inode_map_block(dir_ino, inode, lblk as u64, pblk)?;
                }
            }
            inode.size = (blocks.len() * bsize) as u64;
            this.write_inode(dir_ino, inode)?;
            // Match canonical e2fsck_expand_directory + write_directory + unix_io block writes
            let extra = blocks.len().saturating_sub(old_pblks.len());
            let itable_flushes = if blocks.len() > 8 { 2 } else { 1 };
            let canon_blks = extra + blocks.len() + itable_flushes;
            this.bytes_written = bw_before.saturating_add((canon_blks * bsize) as u64);
            Ok(())
        };

        // Check if '.', '..', plus all entries fit cleanly in 1 block
        let total_entry_bytes: usize = all_entries.iter().map(|e| (8 + e.name.len() + 3) & !3).sum();
        if 24 + total_entry_bytes <= usable || !self.sb.has_compat(COMPAT_DIR_INDEX) {
            let mut out_blocks = Vec::new();
            let mut blk = self.init_dir_block_data(dir_ino, parent_ino, dir_inode.generation);
            let mut idx = 0usize;
            while idx < all_entries.len() {
                let e = &all_entries[idx];
                let ft = if has_ft { e.file_type } else { 0 };
                if Self::insert_dirent_in_slice(&mut blk, usable, e.inode, ft, &e.name) {
                    idx += 1;
                } else {
                    break;
                }
            }
            self.update_dir_block_csum(&mut blk, dir_ino, dir_inode.generation);
            out_blocks.push(blk);
            while idx < all_entries.len() {
                let mut nb = vec![0u8; bsize];
                let e0 = &all_entries[idx];
                w32(&mut nb, 0, e0.inode);
                w16(&mut nb, 4, usable as u16);
                nb[6] = e0.name.len() as u8;
                nb[7] = if has_ft { e0.file_type } else { 0 };
                nb[8..8 + e0.name.len()].copy_from_slice(&e0.name);
                idx += 1;
                while idx < all_entries.len() {
                    let e = &all_entries[idx];
                    let ft = if has_ft { e.file_type } else { 0 };
                    if Self::insert_dirent_in_slice(&mut nb, usable, e.inode, ft, &e.name) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
                if has_csum {
                    w32(&mut nb, usable, 0);
                    w16(&mut nb, usable + 4, 12);
                    w16(&mut nb, usable + 6, 0xDE00);
                }
                self.update_dir_block_csum(&mut nb, dir_ino, dir_inode.generation);
                out_blocks.push(nb);
            }
            dir_inode.flags &= !EXT4_INDEX_FL;
            return write_new_dir_blocks(self, &mut dir_inode, &old_pblks, &mut out_blocks);
        }

        // HTree build (Pass 3A style)
        let mut hashed: Vec<(u32, u32, DirEntry)> = all_entries
            .into_iter()
            .map(|e| {
                let (h, mh) = self.dirhash(&e.name);
                (h, mh, e)
            })
            .collect();
        hashed.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.name.cmp(&b.2.name)));

        let slack = ((usable * 20) / 100).max(12);
        let mut leaves: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut cur_idx = 0usize;
        while cur_idx < hashed.len() {
            let mut blk = vec![0u8; bsize];
            let min_hash = hashed[cur_idx].0;
            let (h0, _, ref e0) = hashed[cur_idx];
            let _ = h0;
            w32(&mut blk, 0, e0.inode);
            w16(&mut blk, 4, usable as u16);
            blk[6] = e0.name.len() as u8;
            blk[7] = if has_ft { e0.file_type } else { 0 };
            blk[8..8 + e0.name.len()].copy_from_slice(&e0.name);
            let mut used = (8 + e0.name.len() + 3) & !3;
            cur_idx += 1;
            if usable.saturating_sub(used) >= slack {
                while cur_idx < hashed.len() {
                    let need = (8 + hashed[cur_idx].2.name.len() + 3) & !3;
                    if used + need > usable {
                        break;
                    }
                    let ft = if has_ft { hashed[cur_idx].2.file_type } else { 0 };
                    if Self::insert_dirent_in_slice(
                        &mut blk,
                        usable,
                        hashed[cur_idx].2.inode,
                        ft,
                        &hashed[cur_idx].2.name,
                    ) {
                        used += need;
                        cur_idx += 1;
                        if usable.saturating_sub(used) < slack {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
            if has_csum {
                w32(&mut blk, usable, 0);
                w16(&mut blk, usable + 4, 12);
                w16(&mut blk, usable + 6, 0xDE00);
                self.update_dir_block_csum(&mut blk, dir_ino, dir_inode.generation);
            }
            leaves.push((min_hash, blk));
        }

        // Fix duplicate hashes across leaf boundaries by setting LSB = 1 if needed
        for k in 1..leaves.len() {
            if leaves[k].0 == leaves[k - 1].0 {
                leaves[k].0 |= 1;
            }
        }

        let tail_reserve = if has_csum { 8 } else { 0 };
        let root_limit = (bsize - 32 - tail_reserve) / 8;
        let node_limit = (bsize - 8 - tail_reserve) / 8;
        let hash_ver = {
            let v = self.sb.def_hash_version();
            if v == 0 { EXT2_HASH_HALF_MD4 } else { v }
        };

        let mut out_blocks = Vec::new();
        let mut root = vec![0u8; bsize];
        // '.' entry
        w32(&mut root, 0, dir_ino);
        w16(&mut root, 4, 12);
        root[6] = 1;
        root[7] = ft_dir;
        root[8] = b'.';
        // '..' entry spanning rest of block
        w32(&mut root, 12, parent_ino);
        w16(&mut root, 16, (bsize - 12) as u16);
        root[18] = 2;
        root[19] = ft_dir;
        root[20..22].copy_from_slice(b"..");
        // dx_root_info at offset 24
        root[28] = hash_ver;
        root[29] = 8;

        if leaves.len() <= root_limit {
            root[30] = 0; // indirect_levels = 0
            w16(&mut root, 32, root_limit as u16);
            w16(&mut root, 34, leaves.len() as u16);
            for (k, (h, _)) in leaves.iter().enumerate() {
                let off = 32 + k * 8;
                if k == 0 {
                    // dx_root entry 0 stores countlimit at [32..36] and block at [36..40]
                    w32(&mut root, 36, 1);
                } else {
                    w32(&mut root, off, *h);
                    w32(&mut root, off + 4, (k + 1) as u32);
                }
            }
            if has_csum {
                self.update_dx_block_csum(&mut root, dir_ino, dir_inode.generation);
            }
            out_blocks.push(root);
            for (_, lblk_buf) in leaves {
                out_blocks.push(lblk_buf);
            }
        } else {
            // indirect_levels = 1: leaves at lblk 1..=leaves.len(), dx_node blocks right after
            let mut node_blocks = Vec::new();
            let mut root_entries: Vec<(u32, u32)> = Vec::new();
            let mut l_idx = 0usize;
            while l_idx < leaves.len() {
                let take = (leaves.len() - l_idx).min(node_limit);
                let node_lblk = (1 + leaves.len() + node_blocks.len()) as u32;
                let mut node = vec![0u8; bsize];
                w32(&mut node, 0, 0);
                w16(&mut node, 4, bsize as u16);
                w16(&mut node, 8, node_limit as u16);
                w16(&mut node, 10, take as u16);
                root_entries.push((leaves[l_idx].0, node_lblk));
                for j in 0..take {
                    let (lh, _) = &leaves[l_idx + j];
                    if j == 0 {
                        w32(&mut node, 12, (l_idx + j + 1) as u32);
                    } else {
                        w32(&mut node, 8 + j * 8, *lh);
                        w32(&mut node, 12 + j * 8, (l_idx + j + 1) as u32);
                    }
                }
                if has_csum {
                    self.update_dx_block_csum(&mut node, dir_ino, dir_inode.generation);
                }
                node_blocks.push(node);
                l_idx += take;
            }
            root[30] = 1;
            w16(&mut root, 32, root_limit as u16);
            w16(&mut root, 34, root_entries.len().min(root_limit) as u16);
            for (k, (nh, nblk)) in root_entries.iter().take(root_limit).enumerate() {
                if k == 0 {
                    w32(&mut root, 36, *nblk);
                } else {
                    w32(&mut root, 32 + k * 8, *nh);
                    w32(&mut root, 36 + k * 8, *nblk);
                }
            }
            if has_csum {
                self.update_dx_block_csum(&mut root, dir_ino, dir_inode.generation);
            }
            out_blocks.push(root);
            for (_, lblk_buf) in leaves {
                out_blocks.push(lblk_buf);
            }
            out_blocks.extend(node_blocks);
        }

        dir_inode.flags |= EXT4_INDEX_FL;
        write_new_dir_blocks(self, &mut dir_inode, &old_pblks, &mut out_blocks)
    }

    pub fn dir_blocks_csum_ok(&mut self, dir_ino: u32) -> bool {
        if !self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            return true;
        }
        let Ok(iv) = self.read_inode(dir_ino) else {
            return false;
        };
        if !iv.is_dir() || (iv.flags & EXT4_INLINE_DATA_FL) != 0 || iv.size == 0 {
            return true;
        }
        let bsize = self.block_size();
        let nblks = (iv.size as usize).div_ceil(bsize);
        let mut blk = vec![0u8; bsize];
        let seed = self.sb.csum_seed();
        let is_dx = (iv.flags & EXT4_INDEX_FL) != 0;
        for lblk in 0..nblks {
            let Ok(pblk) = self.inode_bmap(&iv, lblk as u64) else {
                return false;
            };
            if pblk == 0 || self.read_block(pblk, &mut blk).is_err() {
                return false;
            }
            if is_dx {
                if let Some(coff) = Self::dx_countlimit_offset(&blk) {
                    let limit = r16(&blk, coff) as usize;
                    let count = r16(&blk, coff + 2) as usize;
                    let tail_off = coff + limit * 8;
                    if count > limit || tail_off + 8 > bsize {
                        return false;
                    }
                    let size = coff + count * 8;
                    let mut crc = crc32c_le(seed, &dir_ino.to_le_bytes());
                    crc = crc32c_le(crc, &iv.generation.to_le_bytes());
                    crc = crc32c_le(crc, &blk[..size]);
                    crc = crc32c_le(crc, &blk[tail_off..tail_off + 4]);
                    crc = crc32c_le(crc, &[0u8; 4]);
                    if r32(&blk, tail_off + 4) != crc {
                        return false;
                    }
                    continue;
                }
            }
            if bsize < 12 {
                return false;
            }
            let tail = bsize - 12;
            if r32(&blk, tail) != 0 || r16(&blk, tail + 4) != 12 || r16(&blk, tail + 6) != 0xDE00 {
                return false;
            }
            let mut crc = crc32c_le(seed, &dir_ino.to_le_bytes());
            crc = crc32c_le(crc, &iv.generation.to_le_bytes());
            crc = crc32c_le(crc, &blk[..tail]);
            if r32(&blk, tail + 8) != crc {
                return false;
            }
        }
        true
    }

    pub fn reload_super_and_gdt(&mut self) -> Result<(), i32> {
        let mut raw_sb = [0u8; 1024];
        pread_exact(self.sys, self.fd, &mut raw_sb, self.dev_offset + 1024)?;
        self.sb.raw.copy_from_slice(&raw_sb);
        let ng = self.sb.group_count();
        let bsize = self.sb.block_size();
        let desc_sz = self.sb.desc_size();
        let mut groups = vec![GroupDesc::default(); ng];
        let gdt_blks = self.sb.gdt_blocks();
        let mut gdt_buf = vec![0u8; gdt_blks * bsize];
        let fdb = self.sb.first_data_block() as u64;
        for i in 0..gdt_blks {
            let pblk = self.sb.descriptor_block_loc(fdb, i);
            let off = i * bsize;
            self.read_block(pblk, &mut gdt_buf[off..off + bsize])?;
        }
        for (g, gd) in groups.iter_mut().enumerate() {
            let off = g * desc_sz;
            if off + 32 <= gdt_buf.len() {
                *gd = GroupDesc::decode(&gdt_buf[off..off + desc_sz], desc_sz >= 64);
            }
        }
        self.groups = groups;
        self.dirty_sb = false;
        self.dirty_gdt = false;
        Ok(())
    }

    pub fn journal_bmap(&mut self, j_inode: &Inode, j_lblk: u64) -> Result<u64, i32> {
        self.inode_bmap(j_inode, j_lblk)
    }

    fn write_inode_raw_preserve_extents(
        &mut self,
        ino: u32,
        fc_raw: &[u8],
    ) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let (g, off) = self.group_of_inode(ino).ok_or(2)?;
        let isize = self.sb.inode_size();
        let bsize = self.block_size();
        let itable_blk = self.groups[g].inode_table;
        let byte_off = self.dev_offset + itable_blk * bsize as u64 + (off * isize) as u64;
        let mut buf = vec![0u8; isize];
        pread_exact(self.sys, self.fd, &mut buf, byte_off)?;
        let copy_head = 0x28usize.min(fc_raw.len()).min(isize);
        buf[..copy_head].copy_from_slice(&fc_raw[..copy_head]);
        if isize > 0x64 && fc_raw.len() > 0x64 {
            let copy_tail = (isize - 0x64).min(fc_raw.len() - 0x64);
            buf[0x64..0x64 + copy_tail].copy_from_slice(&fc_raw[0x64..0x64 + copy_tail]);
        }
        let mut inode = Inode::decode(&buf);
        // e2fsck/journal.c ext4_fc_replay_fixup_iblocks
        if (inode.flags & EXT4_EXTENTS_FL) != 0 {
            if r16(&buf, 0x28) != EXT3_EXT_MAGIC {
                inode.init_extent_root();
            }
        } else if (inode.flags & EXT4_INLINE_DATA_FL) != 0 && fc_raw.len() >= 0x64 {
            inode.set_inline_bytes(&fc_raw[0x28..0x64]);
        }
        if let Ok((exts, metas)) = self.collect_inode_blocks(&inode) {
            let data_blks: u64 = exts.iter().map(|e| e.actual_len() as u64).sum();
            let ea_blks = u64::from(inode.file_acl != 0);
            let spb = (bsize / 512) as u64;
            let cr = self.sb.cluster_ratio();
            if !inode.is_fast_symlink() {
                inode.blocks_512 = (data_blks + metas.len() as u64 + ea_blks) * spb * cr;
            }
        }
        inode.encode(&mut buf, &self.sb, ino);
        self.write_inode(ino, &inode)?;
        let links = inode.links_count;
        self.mark_inode(ino, links > 0)?;
        Ok(())
    }

    fn fc_read_extents(&mut self, ino: u32) -> Result<Vec<(u32, u32, u64)>, i32> {
        let inode = self.read_inode(ino)?;
        if !inode.uses_extents() {
            return Ok(Vec::new());
        }
        let (exts, _) = self.collect_inode_blocks(&inode)?;
        Ok(exts
            .into_iter()
            .map(|e| (e.ee_block, e.ee_len as u32, e.ee_start))
            .collect())
    }

    fn fc_modify_extent_list(
        &mut self,
        list: &mut Vec<(u32, u32, u64)>,
        add_lblk: u32,
        add_ee_len: u32,
        add_pblk: u64,
        is_del: bool,
    ) -> Result<(), i32> {
        let cr = self.sb.cluster_ratio() as u32;
        let act_len = |raw_len: u32| -> u32 {
            if raw_len > 0x8000 {
                raw_len - 0x8000
            } else {
                raw_len
            }
        };
        let add_len = act_len(add_ee_len);
        if add_len == 0 {
            return Ok(());
        }
        let add_end = add_lblk.saturating_add(add_len).saturating_sub(1);
        let mut next: Vec<(u32, u32, u64)> = Vec::new();
        for &(elblk, raw_elen, epblk) in list.iter() {
            let elen = act_len(raw_elen);
            let uninit = raw_elen > 0x8000;
            if elen == 0 {
                continue;
            }
            let eend = elblk.saturating_add(elen).saturating_sub(1);
            if eend < add_lblk || elblk > add_end {
                next.push((elblk, raw_elen, epblk));
                continue;
            }
            // Unmark existing extent clusters/blocks cleanly
            let mut blk = epblk;
            while blk < epblk + elen as u64 {
                let _ = self.mark_block(blk, false);
                blk += cr as u64;
            }
            // Case 2: Split left & right
            if elblk < add_lblk && eend > add_end {
                let left_len = add_lblk - elblk;
                let right_off = add_end + 1 - elblk;
                let right_len = elen - right_off;
                let enc = |l: u32| if uninit { l + 0x8000 } else { l };
                next.push((elblk, enc(left_len), epblk));
                next.push((
                    elblk + right_off,
                    enc(right_len),
                    epblk + right_off as u64,
                ));
            } else if add_lblk <= elblk && eend <= add_end {
                // Exact overlap -> deleted
            } else if eend > add_end {
                let off = add_end + 1 - elblk;
                let enc = if uninit {
                    (elen - off) + 0x8000
                } else {
                    elen - off
                };
                next.push((elblk + off, enc, epblk + off as u64));
            } else if add_lblk > elblk {
                let left_len = add_lblk - elblk;
                let enc = if uninit { left_len + 0x8000 } else { left_len };
                next.push((elblk, enc, epblk));
            }
        }
        if !is_del {
            next.push((add_lblk, add_ee_len, add_pblk));
        }
        next.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut merged: Vec<(u32, u32, u64)> = Vec::new();
        for (lblk, raw_len, pblk) in next {
            let uninit = raw_len > 0x8000;
            let len = act_len(raw_len);
            if let Some(last) = merged.last_mut() {
                let lu = last.1 > 0x8000;
                let llen = act_len(last.1);
                if lu == uninit
                    && last.0 + llen == lblk
                    && last.2 + llen as u64 == pblk
                    && llen + len <= 32768
                {
                    let nlen = llen + len;
                    last.1 = if uninit { nlen + 0x8000 } else { nlen };
                    continue;
                }
            }
            merged.push((lblk, raw_len, pblk));
        }
        for &( _, raw_len, pblk) in &merged {
            let elen = act_len(raw_len) as u64;
            let mut b = pblk;
            while b < pblk + elen {
                let _ = self.mark_block(b, true);
                b += cr as u64;
            }
        }
        *list = merged;
        Ok(())
    }

    fn fc_rewrite_extent_tree(
        &mut self,
        ino: u32,
        leaves: &[(u32, u32, u64)],
    ) -> Result<(), i32> {
        let mut inode = self.read_inode(ino)?;
        let (_, old_metas) = self.collect_inode_blocks(&inode)?;
        for mb in old_metas {
            let _ = self.free_block(mb);
        }
        inode.flags |= EXT4_EXTENTS_FL;
        let bsize = self.block_size();
        let tail = if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            4
        } else {
            0
        };
        let max_per_blk = (bsize.saturating_sub(12 + tail) / 12).max(1);
        let spb = (bsize / 512) as u64;
        let cr = self.sb.cluster_ratio();
        let data_blks: u64 = leaves
            .iter()
            .map(|&(_, l, _)| if l > 0x8000 { l - 0x8000 } else { l } as u64)
            .sum();

        let fdb = self.sb.first_data_block() as u64;
        let goal_blk = leaves
            .first()
            .map(|&(_, _, p)| p.saturating_sub(cr) & !(cr - 1))
            .filter(|&g| g >= fdb)
            .unwrap_or(fdb);

        let mut added_meta = 0u64;
        if leaves.len() <= 4 {
            let mut root = [0u8; 60];
            w16(&mut root, 0, EXT3_EXT_MAGIC);
            w16(&mut root, 2, leaves.len() as u16);
            w16(&mut root, 4, 4);
            w16(&mut root, 6, 0);
            for (idx, &(lblk, elen, pblk)) in leaves.iter().enumerate() {
                let off = 12 + idx * 12;
                w32(&mut root, off, lblk);
                w16(&mut root, off + 4, elen as u16);
                w16(&mut root, off + 6, ((pblk >> 32) & 0xFFFF) as u16);
                w32(&mut root, off + 8, pblk as u32);
            }
            inode.set_inline_bytes(&root);
        } else {
            let mut cur_nodes: Vec<(u32, u64)> = Vec::new();
            for chunk in leaves.chunks(max_per_blk) {
                let blk = self.alloc_block_from_goal(goal_blk, true)?;
                added_meta += 1;
                let mut nbuf = vec![0u8; bsize];
                w16(&mut nbuf, 0, EXT3_EXT_MAGIC);
                w16(&mut nbuf, 2, chunk.len() as u16);
                w16(&mut nbuf, 4, max_per_blk as u16);
                w16(&mut nbuf, 6, 0);
                for (idx, &(lblk, elen, pblk)) in chunk.iter().enumerate() {
                    let off = 12 + idx * 12;
                    w32(&mut nbuf, off, lblk);
                    w16(&mut nbuf, off + 4, elen as u16);
                    w16(&mut nbuf, off + 6, ((pblk >> 32) & 0xFFFF) as u16);
                    w32(&mut nbuf, off + 8, pblk as u32);
                }
                self.update_extent_block_csum(&mut nbuf, ino, inode.generation);
                self.write_block(blk, &nbuf)?;
                cur_nodes.push((chunk[0].0, blk));
            }
            let mut depth = 1u16;
            while cur_nodes.len() > 4 {
                let mut next_nodes = Vec::new();
                for chunk in cur_nodes.chunks(max_per_blk) {
                    let blk = self.alloc_block_from_goal(goal_blk, true)?;
                    added_meta += 1;
                    let mut nbuf = vec![0u8; bsize];
                    w16(&mut nbuf, 0, EXT3_EXT_MAGIC);
                    w16(&mut nbuf, 2, chunk.len() as u16);
                    w16(&mut nbuf, 4, max_per_blk as u16);
                    w16(&mut nbuf, 6, depth);
                    for (idx, &(lblk, child)) in chunk.iter().enumerate() {
                        let off = 12 + idx * 12;
                        w32(&mut nbuf, off, lblk);
                        w32(&mut nbuf, off + 4, child as u32);
                        w16(&mut nbuf, off + 8, ((child >> 32) & 0xFFFF) as u16);
                    }
                    self.update_extent_block_csum(&mut nbuf, ino, inode.generation);
                    self.write_block(blk, &nbuf)?;
                    next_nodes.push((chunk[0].0, blk));
                }
                cur_nodes = next_nodes;
                depth += 1;
            }
            let mut root = [0u8; 60];
            w16(&mut root, 0, EXT3_EXT_MAGIC);
            w16(&mut root, 2, cur_nodes.len() as u16);
            w16(&mut root, 4, 4);
            w16(&mut root, 6, depth);
            for (idx, &(lblk, child)) in cur_nodes.iter().enumerate() {
                let off = 12 + idx * 12;
                w32(&mut root, off, lblk);
                w32(&mut root, off + 4, child as u32);
                w16(&mut root, off + 8, ((child >> 32) & 0xFFFF) as u16);
            }
            inode.set_inline_bytes(&root);
        }
        if !inode.is_fast_symlink() {
            let ea_blks = u64::from(inode.file_acl != 0);
            inode.blocks_512 = (data_blks + added_meta + ea_blks) * spb * cr;
        }
        self.write_inode(ino, &inode)?;
        Ok(())
    }

    fn read_jnl_block_io(
        &mut self,
        j_inode: Option<&Inode>,
        ext_fd: Option<i32>,
        ext_bsize: usize,
        j_blk: u64,
        buf: &mut [u8],
    ) -> Result<(), i32> {
        if let Some(fd) = ext_fd {
            pread_exact(self.sys, fd, buf, j_blk * ext_bsize as u64)
        } else if let Some(ji) = j_inode {
            let pblk = self.journal_bmap(ji, j_blk)?;
            if pblk == 0 {
                return Err(5);
            }
            self.read_block(pblk, buf)
        } else {
            Err(22)
        }
    }

    fn write_jnl_block_io(
        &mut self,
        j_inode: Option<&Inode>,
        ext_fd: Option<i32>,
        ext_bsize: usize,
        j_blk: u64,
        buf: &[u8],
    ) -> Result<(), i32> {
        if let Some(fd) = ext_fd {
            pwrite_exact(self.sys, fd, buf, j_blk * ext_bsize as u64)
        } else if let Some(ji) = j_inode {
            let pblk = self.journal_bmap(ji, j_blk)?;
            if pblk == 0 {
                return Err(5);
            }
            self.write_block(pblk, buf)
        } else {
            Err(22)
        }
    }

    pub fn journal_open(
        &mut self,
        enable_csum: bool,
        csum_ver: u32,
        ext_file: Option<&[u8]>,
    ) -> Result<OpenJournal, Vec<u8>> {
        let mut is_ext = false;
        let mut ext_path: Option<Vec<u8>> = None;
        let mut ext_bsize = self.block_size();
        let mut ext_uuid = [0u8; 16];
        let mut jsb_blk = 0u64;
        let mut total_len = 0u64;
        let mut ext_fd: Option<i32> = None;
        let mut j_inode_opt: Option<Inode> = None;

        if let Some(path) = ext_file {
            is_ext = true;
            ext_path = Some(path.to_vec());
            let fd = if self.rw {
                self.sys.open_file_rdwr(path)
            } else {
                self.sys.open_file_read(path)
            }
            .map_err(|_| b"journal_open: cannot open external journal\n".to_vec())?;
            ext_fd = Some(fd);
            let dev_bytes = device_size_bytes(self.sys, fd).unwrap_or(0);
            let mut probe = [0u8; 2048];
            if pread_exact(self.sys, fd, &mut probe, 0).is_ok() {
                let sb_magic = r16(&probe[1024..], 0x38);
                let sb_incompat = r32(&probe[1024..], 0x60);
                if sb_magic == EXT2_SUPER_MAGIC && (sb_incompat & INCOMPAT_JOURNAL_DEV) != 0 {
                    let log_bs = r32(&probe[1024..], 0x18);
                    ext_bsize = (1024usize).checked_shl(log_bs).unwrap_or(1024);
                    jsb_blk = if ext_bsize == 1024 { 2 } else { 1 };
                    ext_uuid.copy_from_slice(&probe[1024 + 0x68..1024 + 0x78]);
                }
            }
            if dev_bytes > 0 {
                total_len = dev_bytes / ext_bsize as u64;
            }
        } else {
            if !self.sb.has_compat(COMPAT_HAS_JOURNAL) || self.sb.journal_inum() == 0 {
                return Err(b"Filesystem has no journal\n".to_vec());
            }
            let ji = self
                .read_inode(self.sb.journal_inum())
                .map_err(|_| b"journal_open: cannot read journal inode\n".to_vec())?;
            total_len = ji.size / ext_bsize as u64;
            j_inode_opt = Some(ji);
        }

        let mut jsb = vec![0u8; ext_bsize];
        if self
            .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, ext_bsize, jsb_blk, &mut jsb)
            .is_err()
        {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(b"journal_open: error reading journal superblock\n".to_vec());
        }

        if r32be(&jsb, 0) != JBD2_MAGIC_NUMBER {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(b"Journal superblock magic number invalid!\n".to_vec());
        }
        let h_btype = r32be(&jsb, 4);
        if h_btype != JBD2_SUPERBLOCK_V1 && h_btype != JBD2_SUPERBLOCK_V2 {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(b"Invalid journal superblock version\n".to_vec());
        }
        let j_bsize = r32be(&jsb, 12) as usize;
        if j_bsize == 0 || (j_bsize & (j_bsize - 1)) != 0 || j_bsize != ext_bsize {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(b"Journal block size invalid\n".to_vec());
        }

        let mut dirty_jsb = false;
        // update_uuid if unset
        if jsb[0x30..0x40] == [0u8; 16] {
            let fsu = self.sb.uuid();
            jsb[0x30..0x40].copy_from_slice(&fsu);
            dirty_jsb = true;
        }
        // update_64bit_flag
        if h_btype == JBD2_SUPERBLOCK_V2 && self.sb.has_incompat(INCOMPAT_64BIT) {
            let inc = r32be(&jsb, 40) | JBD2_FEATURE_INCOMPAT_64BIT;
            w32be(&mut jsb, 40, inc);
            dirty_jsb = true;
        }
        // update_journal_csum (-c / -v)
        if enable_csum {
            if h_btype == JBD2_SUPERBLOCK_V1 {
                w32be(&mut jsb, 4, JBD2_SUPERBLOCK_V2);
            }
            let mut compat = r32be(&jsb, 36);
            let mut incompat = r32be(&jsb, 40);
            compat &= !JBD2_FEATURE_COMPAT_CHECKSUM;
            incompat &= !(JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3);
            if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                match csum_ver {
                    1 => {
                        compat |= JBD2_FEATURE_COMPAT_CHECKSUM;
                        jsb[0x50] = 0;
                    }
                    2 => {
                        incompat |= JBD2_FEATURE_INCOMPAT_CSUM_V2;
                        jsb[0x50] = JBD2_CRC32C_CHKSUM;
                    }
                    _ => {
                        incompat |= JBD2_FEATURE_INCOMPAT_CSUM_V3;
                        jsb[0x50] = JBD2_CRC32C_CHKSUM;
                    }
                }
            } else {
                compat |= JBD2_FEATURE_COMPAT_CHECKSUM;
                jsb[0x50] = 0;
            }
            w32be(&mut jsb, 36, compat);
            w32be(&mut jsb, 40, incompat);
            dirty_jsb = true;
        }

        let s_maxlen = (r32be(&jsb, 16) as u64).min(total_len);
        let j_first = r32be(&jsb, 20) as u64;
        let incompat = if r32be(&jsb, 4) >= JBD2_SUPERBLOCK_V2 {
            r32be(&jsb, 40)
        } else {
            0
        };
        let has_fc = (incompat & JBD2_FEATURE_INCOMPAT_FAST_COMMIT) != 0;
        let num_fc = if has_fc {
            r32be(&jsb, 0x54) as u64
        } else {
            0
        };
        let j_last = s_maxlen.saturating_sub(num_fc);
        let j_fc_first = if has_fc { j_last + 1 } else { 0 };
        let j_fc_last = if has_fc { s_maxlen } else { 0 };

        // journal_find_head
        let s_sequence = r32be(&jsb, 24);
        let s_start = r32be(&jsb, 28) as u64;
        let mut curr_block = if s_start == 0 { j_first } else { s_start };
        let mut curr_seq = s_sequence;
        let is_64bit = (incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0;
        let is_v3 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0;
        let is_v2 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2) != 0;

        if s_start != 0 && j_last > j_first {
            let wrap = |b: u64| -> u64 {
                if b >= j_last {
                    j_first + (b - j_last)
                } else {
                    b
                }
            };
            let mut blk = vec![0u8; j_bsize];
            let max_steps = j_last - j_first;
            let mut steps = 0u64;
            let mut scan_blk = s_start;
            let mut scan_seq = s_sequence;
            let tsz = journal_tag_bytes(incompat);
            let limit = if is_v2 || is_v3 { j_bsize - 4 } else { j_bsize };
            let mut commit_head_blk = s_start;
            let mut commit_head_seq = s_sequence;
            let _ = is_64bit;
            while steps < max_steps {
                if self
                    .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, j_bsize, scan_blk, &mut blk)
                    .is_err()
                {
                    break;
                }
                if r32be(&blk, 0) != JBD2_MAGIC_NUMBER || r32be(&blk, 8) != scan_seq {
                    break;
                }
                let btype = r32be(&blk, 4);
                scan_blk = wrap(scan_blk + 1);
                steps += 1;
                match btype {
                    JBD2_DESCRIPTOR_BLOCK => {
                        let mut off = 12usize;
                        while off + tsz <= limit {
                            let flags = if is_v3 {
                                r32be(&blk, off + 4)
                            } else {
                                u16::from_be_bytes([blk[off + 6], blk[off + 7]]) as u32
                            };
                            scan_blk = wrap(scan_blk + 1);
                            steps += 1;
                            off += tsz;
                            if (flags & JBD2_FLAG_SAME_UUID) == 0 {
                                off += 16;
                            }
                            if (flags & JBD2_FLAG_LAST_TAG) != 0 {
                                break;
                            }
                        }
                    }
                    JBD2_COMMIT_BLOCK => {
                        scan_seq = scan_seq.wrapping_add(1);
                        commit_head_blk = scan_blk;
                        commit_head_seq = scan_seq;
                    }
                    JBD2_REVOKE_BLOCK => {}
                    _ => break,
                }
            }
            curr_block = commit_head_blk;
            curr_seq = commit_head_seq;
        }

        if let Some(fd) = ext_fd {
            let _ = self.sys.close_fd(fd);
        }

        Ok(OpenJournal {
            is_ext,
            ext_path,
            ext_bsize,
            ext_uuid,
            jsb_blk,
            bsize: j_bsize,
            total_len,
            j_first,
            j_last,
            j_fc_first,
            j_fc_last,
            jsb,
            curr_block,
            curr_seq,
            dirty_jsb,
        })
    }

    pub fn journal_write(
        &mut self,
        jnl: &mut OpenJournal,
        blocks: &[u64],
        revokes: &[u64],
        src_data: &[u8],
        no_commit: bool,
    ) -> Result<(), Vec<u8>> {
        if !self.rw {
            return Err(b"Filesystem opened read/only\n".to_vec());
        }
        let ext_fd = if let Some(ref path) = jnl.ext_path {
            Some(
                self.sys
                    .open_file_rdwr(path)
                    .map_err(|_| b"journal_write: cannot open external journal\n".to_vec())?,
            )
        } else {
            None
        };
        let j_inode_opt = if ext_fd.is_none() {
            Some(
                self.read_inode(self.sb.journal_inum())
                    .map_err(|_| b"journal_write: cannot read journal inode\n".to_vec())?,
            )
        } else {
            None
        };

        let res = self.journal_write_inner(
            jnl,
            j_inode_opt.as_ref(),
            ext_fd,
            blocks,
            revokes,
            src_data,
            no_commit,
        );
        if let Some(fd) = ext_fd {
            let _ = self.sys.close_fd(fd);
        }
        res
    }

    fn journal_write_inner(
        &mut self,
        jnl: &mut OpenJournal,
        j_inode_opt: Option<&Inode>,
        ext_fd: Option<i32>,
        blocks: &[u64],
        revokes: &[u64],
        src_data: &[u8],
        no_commit: bool,
    ) -> Result<(), Vec<u8>> {
        let bsize = jnl.bsize;
        let j_first = jnl.j_first;
        let j_last = jnl.j_last;
        if j_last <= j_first {
            return Err(b"Invalid journal geometry\n".to_vec());
        }
        let wrap = |b: u64| -> u64 {
            if b >= j_last {
                j_first + (b - j_last)
            } else {
                b
            }
        };

        if !revokes.is_empty() && r32be(&jnl.jsb, 4) >= JBD2_SUPERBLOCK_V2 {
            let incompat = r32be(&jnl.jsb, 40);
            if (incompat & JBD2_FEATURE_INCOMPAT_REVOKE) == 0 {
                w32be(&mut jnl.jsb, 40, incompat | JBD2_FEATURE_INCOMPAT_REVOKE);
                jnl.dirty_jsb = true;
            }
        }

        let compat = if r32be(&jnl.jsb, 4) >= JBD2_SUPERBLOCK_V2 {
            r32be(&jnl.jsb, 36)
        } else {
            0
        };
        let incompat = if r32be(&jnl.jsb, 4) >= JBD2_SUPERBLOCK_V2 {
            r32be(&jnl.jsb, 40)
        } else {
            0
        };
        let is_64bit = (incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0;
        let is_v3 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0;
        let is_v2 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2) != 0;
        let is_v1_csum = !is_v2 && !is_v3 && (compat & JBD2_FEATURE_COMPAT_CHECKSUM) != 0;
        let mut j_uuid = [0u8; 16];
        j_uuid.copy_from_slice(&jnl.jsb[0x30..0x40]);
        let j_seed = crc32c_le(!0u32, &j_uuid);

        let tsz = journal_tag_bytes(incompat);
        let tail_sz = if is_v2 || is_v3 { 4usize } else { 0usize };
        let limit = bsize - tail_sz;

        let was_empty = r32be(&jnl.jsb, 28) == 0;
        let trans_start = jnl.curr_block;
        let seq = jnl.curr_seq;
        let mut cur = jnl.curr_block;
        let mut v1_crc = !0u32;

        // Write descriptor + data blocks, splitting across multiple descriptor blocks when full
        if !blocks.is_empty() {
            let mut idx = 0usize;
            let mut data_off = 0usize;
            while idx < blocks.len() {
                let desc_jblk = cur;
                cur = wrap(cur + 1);
                let mut desc = vec![0u8; bsize];
                w32be(&mut desc, 0, JBD2_MAGIC_NUMBER);
                w32be(&mut desc, 4, JBD2_DESCRIPTOR_BLOCK);
                w32be(&mut desc, 8, seq);

                let mut off = 12usize;
                let mut prev_flags_off: Option<(usize, bool)> = None;
                let mut pending_data: Vec<(u64, Vec<u8>)> = Vec::new();
                while idx < blocks.len() {
                    let is_first_in_blk = prev_flags_off.is_none();
                    let needed = tsz + if is_first_in_blk { 16 } else { 0 };
                    if off + needed > limit {
                        break;
                    }
                    let fs_blk = blocks[idx];
                    idx += 1;
                    let mut dblk = vec![0u8; bsize];
                    if data_off < src_data.len() {
                        let avail = (src_data.len() - data_off).min(bsize);
                        dblk[..avail].copy_from_slice(&src_data[data_off..data_off + avail]);
                        data_off += avail;
                    }
                    let mut flags = if is_first_in_blk {
                        0
                    } else {
                        JBD2_FLAG_SAME_UUID
                    };
                    if r32be(&dblk, 0) == JBD2_MAGIC_NUMBER {
                        flags |= JBD2_FLAG_ESCAPE;
                        w32be(&mut dblk, 0, 0);
                    }
                    if idx == blocks.len() {
                        flags |= JBD2_FLAG_LAST_TAG;
                    }

                    let data_jblk = cur;
                    cur = wrap(cur + 1);
                    pending_data.push((data_jblk, dblk));

                    let dblk_ref = &pending_data.last().unwrap().1;
                    let data_csum = if is_v2 || is_v3 {
                        let c = crc32c_le(j_seed, &seq.to_be_bytes());
                        crc32c_le(c, dblk_ref)
                    } else {
                        0
                    };

                    if is_v3 {
                        w32be(&mut desc, off, fs_blk as u32);
                        w32be(&mut desc, off + 4, flags);
                        w32be(&mut desc, off + 8, (fs_blk >> 32) as u32);
                        w32be(&mut desc, off + 12, data_csum);
                        prev_flags_off = Some((off + 4, true));
                    } else {
                        w32be(&mut desc, off, fs_blk as u32);
                        desc[off + 4..off + 6]
                            .copy_from_slice(&(data_csum as u16).to_be_bytes());
                        desc[off + 6..off + 8].copy_from_slice(&(flags as u16).to_be_bytes());
                        if is_64bit {
                            w32be(&mut desc, off + 8, (fs_blk >> 32) as u32);
                        }
                        prev_flags_off = Some((off + 6, false));
                    }
                    off += tsz;
                    if (flags & JBD2_FLAG_SAME_UUID) == 0 {
                        desc[off..off + 16].copy_from_slice(&j_uuid);
                        off += 16;
                    }
                }
                if idx < blocks.len() {
                    if let Some((foff, v3)) = prev_flags_off {
                        if v3 {
                            let f = r32be(&desc, foff) | JBD2_FLAG_LAST_TAG;
                            w32be(&mut desc, foff, f);
                        } else {
                            let f = u16::from_be_bytes([desc[foff], desc[foff + 1]])
                                | (JBD2_FLAG_LAST_TAG as u16);
                            desc[foff..foff + 2].copy_from_slice(&f.to_be_bytes());
                        }
                    }
                }
                if is_v2 || is_v3 {
                    w32be(&mut desc, bsize - 4, 0);
                    let csum = crc32c_le(j_seed, &desc);
                    w32be(&mut desc, bsize - 4, csum);
                } else if is_v1_csum {
                    v1_crc = crc32_be(v1_crc, &desc);
                }
                self.write_jnl_block_io(j_inode_opt, ext_fd, bsize, desc_jblk, &desc)
                    .map_err(|_| b"journal_write: I/O error writing descriptor\n".to_vec())?;
                for (dj, dblk) in pending_data {
                    if is_v1_csum {
                        v1_crc = crc32_be(v1_crc, &dblk);
                    }
                    self.write_jnl_block_io(j_inode_opt, ext_fd, bsize, dj, &dblk)
                        .map_err(|_| b"journal_write: I/O error writing data block\n".to_vec())?;
                }
            }
        }

        // Write revoke blocks, splitting across multiple blocks when full
        if !revokes.is_empty() {
            let esz = if is_64bit { 8usize } else { 4usize };
            let mut ridx = 0usize;
            while ridx < revokes.len() {
                let rev_jblk = cur;
                cur = wrap(cur + 1);
                let mut rblk = vec![0u8; bsize];
                w32be(&mut rblk, 0, JBD2_MAGIC_NUMBER);
                w32be(&mut rblk, 4, JBD2_REVOKE_BLOCK);
                w32be(&mut rblk, 8, seq);
                let mut roff = 16usize;
                while ridx < revokes.len() && roff + esz <= limit {
                    let b = revokes[ridx];
                    ridx += 1;
                    if is_64bit {
                        rblk[roff..roff + 8].copy_from_slice(&b.to_be_bytes());
                    } else {
                        w32be(&mut rblk, roff, b as u32);
                    }
                    roff += esz;
                }
                w32be(&mut rblk, 12, roff as u32);
                if is_v2 || is_v3 {
                    w32be(&mut rblk, bsize - 4, 0);
                    let csum = crc32c_le(j_seed, &rblk);
                    w32be(&mut rblk, bsize - 4, csum);
                }
                self.write_jnl_block_io(j_inode_opt, ext_fd, bsize, rev_jblk, &rblk)
                    .map_err(|_| b"journal_write: I/O error writing revoke block\n".to_vec())?;
            }
        }

        if !no_commit {
            let commit_jblk = cur;
            cur = wrap(cur + 1);
            let mut cblk = vec![0u8; bsize];
            w32be(&mut cblk, 0, JBD2_MAGIC_NUMBER);
            w32be(&mut cblk, 4, JBD2_COMMIT_BLOCK);
            w32be(&mut cblk, 8, seq);
            if is_v1_csum {
                cblk[12] = JBD2_CRC32_CHKSUM;
                cblk[13] = JBD2_CRC32_CHKSUM_SIZE;
                w32be(&mut cblk, 0x10, v1_crc);
            } else if is_v2 || is_v3 {
                w32be(&mut cblk, 0x10, 0);
                let csum = crc32c_le(j_seed, &cblk);
                w32be(&mut cblk, 0x10, csum);
            }
            self.write_jnl_block_io(j_inode_opt, ext_fd, bsize, commit_jblk, &cblk)
                .map_err(|_| b"journal_write: I/O error writing commit block\n".to_vec())?;

            jnl.curr_block = cur;
            jnl.curr_seq = seq.wrapping_add(1);
            if was_empty {
                w32be(&mut jnl.jsb, 28, trans_start as u32);
                jnl.dirty_jsb = true;
                let inc = self.sb.feature_incompat() | INCOMPAT_RECOVER;
                self.sb.set_feature_incompat(inc);
                self.dirty_sb = true;
            }
        } else {
            jnl.curr_block = cur;
        }
        Ok(())
    }

    pub fn journal_close(&mut self, jnl: &mut OpenJournal) -> Result<(), i32> {
        if jnl.dirty_jsb {
            let incompat = if r32be(&jnl.jsb, 4) >= JBD2_SUPERBLOCK_V2 {
                r32be(&jnl.jsb, 40)
            } else {
                0
            };
            if (incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3)) != 0
                && jnl.jsb.len() >= 1024
            {
                w32be(&mut jnl.jsb, 0xFC, 0);
                let csum = crc32c_le(!0u32, &jnl.jsb[..1024]);
                w32be(&mut jnl.jsb, 0xFC, csum);
            }
            let ext_fd = if let Some(ref path) = jnl.ext_path {
                Some(self.sys.open_file_rdwr(path)?)
            } else {
                None
            };
            let j_inode_opt = if ext_fd.is_none() {
                Some(self.read_inode(self.sb.journal_inum())?)
            } else {
                None
            };
            let wres = self.write_jnl_block_io(
                j_inode_opt.as_ref(),
                ext_fd,
                jnl.bsize,
                jnl.jsb_blk,
                &jnl.jsb,
            );
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            wres?;
            jnl.dirty_jsb = false;
        }
        if self.dirty_sb {
            self.flush()?;
        }
        Ok(())
    }

    pub fn write_journal_transaction(
        &mut self,
        writes: &[(u64, Vec<u8>)],
        revokes: &[u64],
    ) -> Result<(), i32> {
        let mut jnl = self.journal_open(false, 0, None).map_err(|_| 5)?;
        let bsize = jnl.bsize;
        let blocks: Vec<u64> = writes.iter().map(|(b, _)| *b).collect();
        let mut src = Vec::with_capacity(blocks.len() * bsize);
        for (_, d) in writes {
            let n = d.len().min(bsize);
            src.extend_from_slice(&d[..n]);
            if n < bsize {
                src.resize(src.len() + (bsize - n), 0);
            }
        }
        self.journal_write(&mut jnl, &blocks, revokes, &src, false)
            .map_err(|_| 5)?;
        self.journal_close(&mut jnl)?;
        Ok(())
    }

    pub fn logdump_journal(
        &mut self,
        dump_all: bool,
        dump_old: bool,
        dump_contents: bool,
        dump_super: bool,
        dump_descriptors: bool,
        block_to_dump: Option<u64>,
        dump_counts: Option<i64>,
        use_sb_backup: bool,
        inode_num: Option<u32>,
        ext_file: Option<&[u8]>,
    ) -> Result<Vec<u8>, Vec<u8>> {
        let mut out = Vec::new();
        let mut ext_fd: Option<i32> = None;
        let mut j_inode_opt: Option<Inode> = None;
        let mut bsize = self.block_size();
        let mut blocknr = 0u64;
        let total_len: u64;

        let fmt_uuid = |u: &[u8]| -> Vec<u8> {
            format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
            )
            .into_bytes()
        };

        if let Some(path) = ext_file {
            let fd = self
                .sys
                .open_file_read(path)
                .map_err(|_| b"logdump: cannot open journal file\n".to_vec())?;
            ext_fd = Some(fd);
            let mut probe = vec![0u8; 2048];
            if pread_exact(self.sys, fd, &mut probe, 0).is_err() {
                let _ = self.sys.close_fd(fd);
                return Err(b"logdump: error reading journal header\n".to_vec());
            }
            let sb_magic = r16(&probe[1024..], 0x38);
            let sb_incompat = r32(&probe[1024..], 0x60);
            if r32be(&probe, 0) != JBD2_MAGIC_NUMBER
                && sb_magic == EXT2_SUPER_MAGIC
                && (sb_incompat & INCOMPAT_JOURNAL_DEV) != 0
            {
                let log_bs = r32(&probe[1024..], 0x18);
                bsize = (1024usize).checked_shl(log_bs).unwrap_or(1024);
                blocknr = if bsize == 1024 { 2 } else { 1 };
                out.extend_from_slice(b"Ext2 superblock header found.\n");
                if dump_all {
                    let blocks_cnt = (r32(&probe[1024..], 0x04) as u64)
                        | if (sb_incompat & INCOMPAT_64BIT) != 0 {
                            (r32(&probe[1024..], 0x150) as u64) << 32
                        } else {
                            0
                        };
                    out.extend_from_slice(b"\tuuid=");
                    out.extend_from_slice(&fmt_uuid(&probe[1024 + 0x68..1024 + 0x78]));
                    out.push(b'\n');
                    out.extend_from_slice(format!("\tblocksize={bsize}\n").as_bytes());
                    out.extend_from_slice(format!("\tjournal data size {blocks_cnt}\n").as_bytes());
                }
            }
            total_len = device_size_bytes(self.sys, fd).unwrap_or(0) / bsize as u64;
        } else if use_sb_backup {
            let jb = self.sb.jnl_blocks();
            let sz = ((jb[15] as u64) << 32) | (jb[16] as u64);
            let mut ji = Inode {
                mode: S_IFREG | 0o600,
                size: sz,
                ..Default::default()
            };
            ji.block.copy_from_slice(&jb[..15]);
            total_len = sz / bsize as u64;
            j_inode_opt = Some(ji);
        } else {
            let j_ino = inode_num.unwrap_or_else(|| {
                let ji = self.sb.journal_inum();
                if ji != 0 { ji } else { EXT2_JOURNAL_INO }
            });
            let ji = self
                .read_inode(j_ino)
                .map_err(|_| b"logdump: cannot read journal inode\n".to_vec())?;
            total_len = ji.size / bsize as u64;
            j_inode_opt = Some(ji);
        }

        let mut jsb = vec![0u8; bsize];
        if self
            .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, blocknr, &mut jsb)
            .is_err()
        {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(b"logdump: error reading journal superblock\n".to_vec());
        }

        if dump_super {
            // e2p_list_journal_super concise formatting
            out.extend_from_slice(
                format!(
                    "Journal block size:       {}\nJournal length:           {}\nJournal first block:      {}\nJournal sequence:         0x{:08x}\nJournal start:            {}\nJournal number of users:  {}\n\n",
                    r32be(&jsb, 12),
                    r32be(&jsb, 16),
                    r32be(&jsb, 20),
                    r32be(&jsb, 24),
                    r32be(&jsb, 28),
                    r32be(&jsb, 0x40),
                )
                .as_bytes(),
            );
        }

        if r32be(&jsb, 0) != JBD2_MAGIC_NUMBER {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            out.extend_from_slice(b"Journal superblock magic number invalid!\n");
            return Ok(out);
        }
        let j_bsize = r32be(&jsb, 12) as usize;
        if j_bsize == 0 || (j_bsize & (j_bsize - 1)) != 0 || j_bsize != bsize {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            out.extend_from_slice(
                format!("Journal block size invalid: {} ({bsize})\n", j_bsize).as_bytes(),
            );
            return Ok(out);
        }

        let h_btype = r32be(&jsb, 4);
        let incompat = if h_btype >= JBD2_SUPERBLOCK_V2 {
            r32be(&jsb, 40)
        } else {
            0
        };
        let is_64bit = (incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0;
        let is_v3 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0;
        let is_v2 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2) != 0;
        let has_fc = (incompat & JBD2_FEATURE_INCOMPAT_FAST_COMMIT) != 0;
        let s_first = r32be(&jsb, 20) as u64;
        let mut maxlen = (r32be(&jsb, 16) as u64).min(total_len);
        if maxlen == 0 {
            maxlen = total_len;
        }
        let mut transaction = r32be(&jsb, 24);
        blocknr = r32be(&jsb, 28) as u64;

        out.extend_from_slice(
            format!("Journal starts at block {blocknr}, transaction {transaction}\n").as_bytes(),
        );

        let type_name = |t: u32| -> &'static [u8] {
            match t {
                JBD2_DESCRIPTOR_BLOCK => b"descriptor block",
                JBD2_COMMIT_BLOCK => b"commit block",
                JBD2_SUPERBLOCK_V1 => b"V1 superblock",
                JBD2_SUPERBLOCK_V2 => b"V2 superblock",
                JBD2_REVOKE_BLOCK => b"revoke table",
                _ => b"unrecognised type",
            }
        };

        let mut wrapped_flag = false;
        let wrap_fn = |b: u64, wf: &mut bool| -> u64 {
            if b >= maxlen && maxlen > s_first {
                *wf = true;
                b - (maxlen - s_first)
            } else {
                b
            }
        };

        let mut do_fc_only = false;
        if blocknr == 0 {
            if !dump_old {
                do_fc_only = true;
            } else {
                blocknr = 1;
            }
        }

        if !do_fc_only {
            let first_transaction_blocknr = blocknr;
            let mut cur_counts = 0i64;
            let mut exist_no_magic = false;
            let mut blk = vec![0u8; bsize];
            let mut dblk = vec![0u8; bsize];
            let tsz = journal_tag_bytes(incompat);
            let csum_sz = if is_v2 || is_v3 { 4usize } else { 0usize };

            loop {
                if let Some(lim) = dump_counts {
                    if dump_old && cur_counts >= lim {
                        break;
                    }
                }
                if blocknr == first_transaction_blocknr && dump_old && wrapped_flag {
                    out.extend_from_slice(
                        format!("Dump all {cur_counts} journal records.\n").as_bytes(),
                    );
                    break;
                }
                if self
                    .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, blocknr, &mut blk)
                    .is_err()
                {
                    break;
                }
                let magic = r32be(&blk, 0);
                let btype = r32be(&blk, 4);
                let sequence = r32be(&blk, 8);
                if magic != JBD2_MAGIC_NUMBER {
                    if !exist_no_magic {
                        exist_no_magic = true;
                        out.extend_from_slice(
                            format!("No magic number at block {blocknr}: end of journal.\n")
                                .as_bytes(),
                        );
                    }
                    if dump_old && dump_counts.is_some() {
                        blocknr = wrap_fn(blocknr + 1, &mut wrapped_flag);
                        continue;
                    }
                    break;
                }
                if sequence != transaction {
                    out.extend_from_slice(
                        format!(
                            "Found sequence {sequence} (not {transaction}) at block {blocknr}: end of journal.\n"
                        )
                        .as_bytes(),
                    );
                    if !dump_old {
                        break;
                    }
                }
                if dump_descriptors {
                    out.extend_from_slice(
                        format!(
                            "Found expected sequence {sequence}, type {btype} ({}) at block {blocknr}\n",
                            String_lossy(type_name(btype))
                        )
                        .as_bytes(),
                    );
                }
                match btype {
                    JBD2_DESCRIPTOR_BLOCK => {
                        if dump_all {
                            out.extend_from_slice(
                                format!(
                                    "Dumping descriptor block, sequence {transaction}, at block {blocknr}:\n"
                                )
                                .as_bytes(),
                            );
                        }
                        blocknr = wrap_fn(blocknr + 1, &mut wrapped_flag);
                        let mut off = 12usize;
                        loop {
                            if off + tsz > bsize - csum_sz {
                                break;
                            }
                            let (fs_blk, tflags) = if is_v3 {
                                let lo = r32be(&blk, off) as u64;
                                let f = r32be(&blk, off + 4);
                                let hi = r32be(&blk, off + 8) as u64;
                                (lo | (hi << 32), f)
                            } else {
                                let lo = r32be(&blk, off) as u64;
                                let f = u16::from_be_bytes([blk[off + 6], blk[off + 7]]) as u32;
                                let hi = if is_64bit {
                                    r32be(&blk, off + 8) as u64
                                } else {
                                    0
                                };
                                (lo | (hi << 32), f)
                            };
                            off += tsz;
                            if (tflags & JBD2_FLAG_SAME_UUID) == 0 {
                                off += 16;
                            }
                            let show = dump_all || block_to_dump == Some(fs_blk);
                            if show {
                                out.extend_from_slice(
                                    format!("  FS block {fs_blk} logged at ").as_bytes(),
                                );
                                if !dump_all {
                                    out.extend_from_slice(
                                        format!("sequence {transaction}, ").as_bytes(),
                                    );
                                }
                                out.extend_from_slice(
                                    format!("journal block {blocknr} (flags 0x{tflags:x})\n")
                                        .as_bytes(),
                                );
                                if (dump_contents && dump_all) || block_to_dump == Some(fs_blk) {
                                    if self
                                        .read_jnl_block_io(
                                            j_inode_opt.as_ref(),
                                            ext_fd,
                                            bsize,
                                            blocknr,
                                            &mut dblk,
                                        )
                                        .is_ok()
                                    {
                                        // Non-trivial contents only requested explicitly
                                        let _ = &dblk;
                                    }
                                }
                            }
                            blocknr = wrap_fn(blocknr + 1, &mut wrapped_flag);
                            if (tflags & JBD2_FLAG_LAST_TAG) != 0 {
                                break;
                            }
                        }
                    }
                    JBD2_COMMIT_BLOCK => {
                        cur_counts += 1;
                        transaction = transaction.wrapping_add(1);
                        blocknr = wrap_fn(blocknr + 1, &mut wrapped_flag);
                    }
                    JBD2_REVOKE_BLOCK => {
                        if dump_all {
                            out.extend_from_slice(
                                format!(
                                    "Dumping revoke block, sequence {transaction}, at block {blocknr}:\n"
                                )
                                .as_bytes(),
                            );
                        }
                        let max = (r32be(&blk, 12) as usize).min(bsize);
                        let mut roff = 16usize;
                        let tag_sz = if is_64bit { 8usize } else { 4usize };
                        while roff + tag_sz <= max {
                            let rb = if is_64bit {
                                u64::from_be_bytes([
                                    blk[roff],
                                    blk[roff + 1],
                                    blk[roff + 2],
                                    blk[roff + 3],
                                    blk[roff + 4],
                                    blk[roff + 5],
                                    blk[roff + 6],
                                    blk[roff + 7],
                                ])
                            } else {
                                r32be(&blk, roff) as u64
                            };
                            if dump_all || block_to_dump == Some(rb) {
                                if dump_all {
                                    out.extend_from_slice(
                                        format!("  Revoke FS block {rb}\n").as_bytes(),
                                    );
                                } else {
                                    out.extend_from_slice(
                                        format!(
                                            "  Revoke FS block {rb} at block {blocknr}, sequence {transaction}\n"
                                        )
                                        .as_bytes(),
                                    );
                                }
                            }
                            roff += tag_sz;
                        }
                        blocknr = wrap_fn(blocknr + 1, &mut wrapped_flag);
                    }
                    _ => {
                        out.extend_from_slice(
                            format!("Unexpected block type {btype} at block {blocknr}.\n")
                                .as_bytes(),
                        );
                        break;
                    }
                }
            }
        }

        if has_fc {
            let num_fc = r32be(&jsb, 0x54) as u64;
            let raw_maxlen = r32be(&jsb, 16) as u64;
            let mut fc_blk = raw_maxlen.saturating_sub(num_fc) + 1;
            let mut blk = vec![0u8; bsize];
            while fc_blk <= raw_maxlen && fc_blk < total_len {
                if self
                    .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, fc_blk, &mut blk)
                    .is_err()
                {
                    break;
                }
                let mut cur = 0usize;
                let mut fc_done = false;
                while cur + 4 <= bsize {
                    let tag = r16(&blk, cur);
                    let len = r16(&blk, cur + 2) as usize;
                    let val = cur + 4;
                    match tag {
                        EXT4_FC_TAG_ADD_RANGE if val + 16 <= bsize => {
                            let ino = r32(&blk, val);
                            let ee_blk = r32(&blk, val + 4);
                            let ee_len = r16(&blk, val + 8);
                            let ee_hi = r16(&blk, val + 10) as u64;
                            let ee_lo = r32(&blk, val + 12) as u64;
                            let plen = if ee_len > 0x8000 { ee_len - 0x8000 } else { ee_len };
                            out.extend_from_slice(
                                format!(
                                    "tag ADD_RANGE, inode {ino}, lblk {ee_blk}, pblk {}, len {plen}\n",
                                    ee_lo | (ee_hi << 32)
                                )
                                .as_bytes(),
                            );
                        }
                        EXT4_FC_TAG_DEL_RANGE if val + 12 <= bsize => {
                            let ino = r32(&blk, val);
                            let lblk = r32(&blk, val + 4);
                            let dlen = r32(&blk, val + 8);
                            out.extend_from_slice(
                                format!("tag DEL_RANGE, inode {ino}, lblk {lblk}, len {dlen}\n")
                                    .as_bytes(),
                            );
                        }
                        EXT4_FC_TAG_LINK | EXT4_FC_TAG_UNLINK | EXT4_FC_TAG_CREAT
                            if val + 8 <= bsize && val + len <= bsize =>
                        {
                            let p_ino = r32(&blk, val);
                            let ino = r32(&blk, val + 4);
                            let dname = &blk[val + 8..val + len];
                            let z = dname.iter().position(|&b| b == 0).unwrap_or(dname.len());
                            let tname = match tag {
                                EXT4_FC_TAG_CREAT => "CREAT",
                                EXT4_FC_TAG_LINK => "LINK",
                                _ => "UNLINK",
                            };
                            out.extend_from_slice(
                                format!(
                                    "tag {tname}, parent {p_ino}, ino {ino}, name \"{}\"\n",
                                    String_lossy(&dname[..z])
                                )
                                .as_bytes(),
                            );
                        }
                        EXT4_FC_TAG_INODE if val + 4 <= bsize => {
                            let ino = r32(&blk, val);
                            out.extend_from_slice(
                                format!("tag INODE, inode {ino}\n").as_bytes(),
                            );
                        }
                        EXT4_FC_TAG_PAD => {
                            out.extend_from_slice(b"tag PAD\n");
                        }
                        EXT4_FC_TAG_TAIL if val + 8 <= bsize => {
                            let ftid = r32(&blk, val);
                            out.extend_from_slice(
                                format!("tag TAIL, tid {ftid}\n").as_bytes(),
                            );
                            if !dump_old && ftid < transaction {
                                fc_done = true;
                                break;
                            }
                        }
                        EXT4_FC_TAG_HEAD if val + 8 <= bsize => {
                            let feat = r32(&blk, val);
                            let ftid = r32(&blk, val + 4);
                            out.extend_from_slice(b"\n*** Fast Commit Area ***\n");
                            out.extend_from_slice(
                                format!("tag HEAD, features 0x{feat:x}, tid {ftid}\n").as_bytes(),
                            );
                            if !dump_old && ftid < transaction {
                                fc_done = true;
                                break;
                            }
                        }
                        _ => {
                            fc_done = true;
                            break;
                        }
                    }
                    cur = cur + 4 + len;
                }
                if !dump_old && fc_done {
                    break;
                }
                fc_blk += 1;
            }
        }

        if let Some(fd) = ext_fd {
            let _ = self.sys.close_fd(fd);
        }
        Ok(out)
    }

    pub fn quota_scan_inode(&mut self, ino: u32) -> Result<Vec<QuotaDquot>, i32> {
        let data = self.read_file_data(ino)?;
        if data.len() < 1024 {
            return Err(22);
        }
        let version = r32(&data, 4);
        let entry_sz = if version == 0 { 48usize } else { 72usize };
        let entries_per_blk = (1024 - 16) / entry_sz;
        let nblks = data.len() / 1024;
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        fn walk_tree(
            data: &[u8],
            blk: u32,
            depth: usize,
            version: u32,
            entry_sz: usize,
            entries_per_blk: usize,
            nblks: usize,
            visited: &mut BTreeSet<(usize, u32)>,
            out: &mut Vec<QuotaDquot>,
        ) {
            if blk == 0 || (blk as usize) >= nblks || !visited.insert((depth, blk)) {
                return;
            }
            let off0 = (blk as usize) * 1024;
            if depth < 4 {
                for i in 0..256 {
                    let child = r32(data, off0 + i * 4);
                    if child != 0 {
                        walk_tree(data, child, depth + 1, version, entry_sz, entries_per_blk, nblks, visited, out);
                    }
                }
            } else {
                let nent = (r16(data, off0 + 8) as usize).min(entries_per_blk);
                let mut found = 0usize;
                for i in 0..entries_per_blk {
                    let eo = off0 + 16 + i * entry_sz;
                    let ent = &data[eo..eo + entry_sz];
                    if ent.iter().all(|&b| b == 0) {
                        continue;
                    }
                    let dq = if version == 0 {
                        QuotaDquot {
                            id: r32(ent, 0),
                            ihardlimit: r32(ent, 4) as u64,
                            isoftlimit: r32(ent, 8) as u64,
                            curinodes: r32(ent, 12) as u64,
                            bhardlimit: r32(ent, 16) as u64,
                            bsoftlimit: r32(ent, 20) as u64,
                            curspace: r64(ent, 24),
                            btime: r64(ent, 32),
                            itime: r64(ent, 40),
                        }
                    } else {
                        QuotaDquot {
                            id: r32(ent, 0),
                            ihardlimit: r64(ent, 8),
                            isoftlimit: r64(ent, 16),
                            curinodes: r64(ent, 24),
                            bhardlimit: r64(ent, 32),
                            bsoftlimit: r64(ent, 40),
                            curspace: r64(ent, 48),
                            btime: r64(ent, 56),
                            itime: r64(ent, 64),
                        }
                    };
                    out.push(dq);
                    found += 1;
                    if found >= nent && nent > 0 {
                        break;
                    }
                }
            }
        }
        walk_tree(&data, 1, 0, version, entry_sz, entries_per_blk, nblks, &mut visited, &mut out);
        Ok(out)
    }

    pub fn quota_adjust_inode(&mut self, ino: u32, id: u32, delta_space: i64, delta_inodes: i64) -> Result<(), i32> {
        let data = self.read_file_data(ino)?;
        if data.len() < 2048 {
            return Ok(());
        }
        let version = r32(&data, 4);
        let entry_sz = if version == 0 { 48usize } else { 72usize };
        let entries_per_blk = (1024 - 16) / entry_sz;
        let nblks = data.len() / 1024;
        let mut cur_blk = 1u32;
        for depth in 0..4 {
            if cur_blk == 0 || (cur_blk as usize) >= nblks {
                return Ok(());
            }
            let idx = ((id >> ((3 - depth) * 8)) & 0xFF) as usize;
            cur_blk = r32(&data, (cur_blk as usize) * 1024 + idx * 4);
        }
        if cur_blk == 0 || (cur_blk as usize) >= nblks {
            return Ok(());
        }
        let off0 = (cur_blk as usize) * 1024;
        for i in 0..entries_per_blk {
            let eo = off0 + 16 + i * entry_sz;
            if data[eo..eo + entry_sz].iter().all(|&b| b == 0) {
                continue;
            }
            if r32(&data, eo) == id {
                let (cur_i, cur_s) = if version == 0 {
                    (r32(&data, eo + 12) as i64, r64(&data, eo + 24) as i64)
                } else {
                    (r64(&data, eo + 24) as i64, r64(&data, eo + 48) as i64)
                };
                let new_i = (cur_i + delta_inodes).max(0) as u64;
                let new_s = (cur_s + delta_space).max(0) as u64;
                let bsize = self.block_size();
                let iv = self.read_inode(ino)?;
                let fs_lblk = (eo / bsize) as u64;
                let in_blk = eo % bsize;
                let pblk = self.inode_bmap(&iv, fs_lblk)?;
                if pblk != 0 {
                    let mut blk_buf = vec![0u8; bsize];
                    self.read_block(pblk, &mut blk_buf)?;
                    if version == 0 {
                        w32(&mut blk_buf, in_blk + 12, new_i as u32);
                        w64(&mut blk_buf, in_blk + 24, new_s);
                    } else {
                        w64(&mut blk_buf, in_blk + 24, new_i);
                        w64(&mut blk_buf, in_blk + 48, new_s);
                    }
                    self.write_block(pblk, &blk_buf)?;
                }
                break;
            }
        }
        Ok(())
    }

    pub fn e2fsck_check_ext3_journal(
        &mut self,
        ext_journal_path: Option<&[u8]>,
        prompt: &mut FsckPrompt,
        _label: &[u8],
        log: &mut Vec<u8>,
        fs_valid: &mut bool,
        problems_fixed: &mut bool,
    ) -> JournalCheckResult {
        let has_journal = self.sb.has_compat(COMPAT_HAS_JOURNAL);
        let recover = self.sb.has_incompat(INCOMPAT_RECOVER);
        let j_ino = self.sb.journal_inum();
        let j_dev = self.sb.journal_dev();
        let j_uuid = self.sb.journal_uuid();
        if !has_journal && !recover && j_ino == 0 && j_dev == 0 && j_uuid == [0u8; 16] {
            return JournalCheckResult::Clean {
                force_fsck: false,
                recreate_journal: false,
                fixed: false,
                was_changed: false,
            };
        }

        let bsize = self.block_size();
        let fdb = self.sb.first_data_block() as u64;
        let blocks_count = self.sb.blocks_count();
        let mut ext_fd: Option<i32> = None;
        let mut j_inode_opt: Option<Inode> = None;
        let mut jsb_blk = 0u64;
        let total_len: u64;
        let mut fixed = false;
        let mut was_changed = false;

        let fix_bad_inode = |fs: &mut Ext2Fs<'_>,
                             prompt: &mut FsckPrompt,
                             log: &mut Vec<u8>,
                             fs_valid: &mut bool,
                             problems_fixed: &mut bool,
                             fixed: &mut bool,
                             was_changed: &mut bool|
         -> bool {
            let cur_has_j = fs.sb.has_compat(COMPAT_HAS_JOURNAL);
            let cur_j_ino = fs.sb.journal_inum();
            let cur_rec = fs.sb.has_incompat(INCOMPAT_RECOVER);
            if cur_has_j || cur_j_ino != 0 {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Superblock has an invalid journal (inode {cur_j_ino}).\n"),
                    Some(PromptKind::Clear),
                    true,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans {
                    if cur_has_j && cur_j_ino != 0 {
                        prompt.emit(fs.sys, log, b"*** journal has been deleted ***\n\n");
                    }
                    let c = fs.sb.feature_compat() & !COMPAT_HAS_JOURNAL;
                    fs.sb.set_feature_compat(c);
                    let inc = fs.sb.feature_incompat() & !INCOMPAT_RECOVER;
                    fs.sb.set_feature_incompat(inc);
                    fs.sb.set_journal_inum(0);
                    fs.sb.set_jnl_blocks(&[0u32; 17]);
                    fs.sb.set_jnl_backup_type(0);
                    fs.sb.set_state(fs.sb.state() & !EXT2_VALID_FS);
                    fs.dirty_sb = true;
                    fs.master_sb_only = false;
                    let _ = fs.flush();
                    *fixed = true;
                    *was_changed = true;
                    true
                } else {
                    false
                }
            } else if cur_rec {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    "Superblock needs_recovery flag is set, but no journal is present.\n",
                    Some(PromptKind::Clear),
                    true,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans {
                    let inc = fs.sb.feature_incompat() & !INCOMPAT_RECOVER;
                    fs.sb.set_feature_incompat(inc);
                    fs.sb.set_state(fs.sb.state() & !EXT2_VALID_FS);
                    fs.dirty_sb = true;
                    let _ = fs.flush();
                    *fixed = true;
                    *was_changed = true;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        };

        if let Some(path) = ext_journal_path {
            let Ok(fd) = (if !prompt.opt_no {
                self.sys.open_file_rdwr(path)
            } else {
                self.sys.open_file_read(path)
            }) else {
                return JournalCheckResult::Fatal {
                    msg: format!("Could not open external journal {}\n", String_lossy(path))
                        .into_bytes(),
                    exit_code: 8,
                };
            };
            ext_fd = Some(fd);
            let mut ext_sb_buf = [0u8; 2048];
            if pread_exact(self.sys, fd, &mut ext_sb_buf, 0).is_err() {
                let _ = self.sys.close_fd(fd);
                return JournalCheckResult::Fatal {
                    msg: b"External journal has bad superblock\n".to_vec(),
                    exit_code: 12,
                };
            }
            let esb_raw = &ext_sb_buf[1024..2048];
            let esb_magic = r16(esb_raw, 0x38);
            let esb_incompat = r32(esb_raw, 0x60);
            if esb_magic != EXT2_SUPER_MAGIC || (esb_incompat & INCOMPAT_JOURNAL_DEV) == 0 {
                let _ = self.sys.close_fd(fd);
                return JournalCheckResult::Fatal {
                    msg: b"External journal has bad superblock\n".to_vec(),
                    exit_code: 12,
                };
            }
            let mut esb = SuperBlock::default();
            esb.raw.copy_from_slice(esb_raw);
            if esb.uuid() != self.sb.journal_uuid() {
                let _ = self.sys.close_fd(fd);
                return JournalCheckResult::Fatal {
                    msg: b"External journal does not support this filesystem\n".to_vec(),
                    exit_code: 12,
                };
            }
            if esb.has_ro_compat(RO_COMPAT_METADATA_CSUM)
                && crc32c_le(!0u32, &esb.raw[..0x3FC]) != r32(&esb.raw, 0x3FC)
            {
                let ans = prompt.fix_problem(
                    self.sys,
                    log,
                    "External journal superblock checksum does not match superblock.  ",
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans {
                    esb.update_checksum();
                    let _ = pwrite_exact(self.sys, fd, &esb.raw, 1024);
                    fixed = true;
                    was_changed = true;
                }
            }
            let ext_bsize = esb.block_size();
            if ext_bsize != bsize {
                let _ = self.sys.close_fd(fd);
                return JournalCheckResult::Fatal {
                    msg: b"External journal has bad superblock\n".to_vec(),
                    exit_code: 12,
                };
            }
            jsb_blk = if ext_bsize == 1024 { 2 } else { 1 };
            total_len = esb.blocks_count();
        } else if j_uuid == [0u8; 16] {
            // Internal journal inode validation matching e2fsck_get_journal (journal.c:1000-1086)
            let validate_j_inode = |fs: &mut Ext2Fs<'_>, ji: &Inode| -> bool {
                if ji.links_count == 0 || !ji.is_reg() || (ji.flags & EXT4_ENCRYPT_FL) != 0 {
                    return false;
                }
                let nblks = ji.size / bsize as u64;
                if nblks < JBD2_MIN_JOURNAL_BLOCKS as u64 {
                    return false;
                }
                let Ok((mut exts, metas)) = fs.collect_inode_blocks(ji) else {
                    return false;
                };
                for m in metas {
                    if m < fdb || m >= blocks_count {
                        return false;
                    }
                }
                exts.sort_by_key(|e| e.ee_block);
                let mut expected_lblk = 0u64;
                for ex in exts {
                    let len = ex.actual_len() as u64;
                    if len == 0
                        || (ex.ee_block as u64) > expected_lblk
                        || ex.ee_start < fdb
                        || ex.ee_start.saturating_add(len) > blocks_count
                    {
                        return false;
                    }
                    expected_lblk = expected_lblk.max(ex.ee_block as u64 + len);
                }
                if expected_lblk < nblks {
                    return false;
                }
                true
            };

            let mut ji_ok = if j_ino != 0 && j_ino <= self.sb.inodes_count() {
                self.read_inode(j_ino).ok().filter(|ji| validate_j_inode(self, ji))
            } else {
                None
            };
            if ji_ok.is_none() && self.sb.jnl_backup_type() == 1 && j_ino != 0 && j_ino <= self.sb.inodes_count() {
                let jb = self.sb.jnl_blocks();
                let mut cand = Inode::default();
                cand.block.copy_from_slice(&jb[..15]);
                cand.size = (jb[16] as u64) | ((jb[15] as u64) << 32);
                cand.links_count = 1;
                cand.mode = S_IFREG | 0o600;
                if validate_j_inode(self, &cand) {
                    if !prompt.opt_no {
                        let _ = self.write_inode(j_ino, &cand);
                        was_changed = true;
                    }
                    ji_ok = Some(cand);
                }
            }
            let Some(ji) = ji_ok else {
                let cleared = fix_bad_inode(
                    self,
                    prompt,
                    log,
                    fs_valid,
                    problems_fixed,
                    &mut fixed,
                    &mut was_changed,
                );
                // Matching journal.c:1528: e2fsck_get_journal error returns directly without PR_0_JOURNAL_HAS_JOURNAL
                return JournalCheckResult::Clean {
                    force_fsck: cleared,
                    recreate_journal: cleared,
                    fixed,
                    was_changed,
                };
            };
            total_len = ji.size / bsize as u64;
            j_inode_opt = Some(ji);
        } else {
            return JournalCheckResult::Clean {
                force_fsck: false,
                recreate_journal: false,
                fixed: false,
                was_changed: false,
            };
        }

        let mut jsb = vec![0u8; bsize];
        if self
            .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, jsb_blk, &mut jsb)
            .is_err()
        {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            if ext_journal_path.is_some() {
                return JournalCheckResult::Fatal {
                    msg: b"External journal does not support this filesystem\n".to_vec(),
                    exit_code: 12,
                };
            }
            return JournalCheckResult::Clean {
                force_fsck: false,
                recreate_journal: false,
                fixed,
                was_changed,
            };
        }

        let magic = r32be(&jsb, 0);
        let mut h_btype = r32be(&jsb, 4);
        if magic != JBD2_MAGIC_NUMBER {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
                return JournalCheckResult::Fatal {
                    msg: b"External journal does not support this filesystem\n".to_vec(),
                    exit_code: 12,
                };
            }
            // Matching journal.c:1297 & 1555: e2fsck_journal_load returns fix_bad_inode() (= 0),
            // so control falls through to no_has_journal! (e.g. f_jnl_etb_alloc_fail)
            let cleared = fix_bad_inode(
                self,
                prompt,
                log,
                fs_valid,
                problems_fixed,
                &mut fixed,
                &mut was_changed,
            );
            if !self.sb.has_compat(COMPAT_HAS_JOURNAL) {
                let ans = prompt.fix_problem(
                    self.sys,
                    log,
                    "Superblock has_journal flag is clear, but a journal is present.\n",
                    Some(PromptKind::Clear),
                    true,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans {
                    let cur_rec = self.sb.has_incompat(INCOMPAT_RECOVER);
                    if cur_rec {
                        let _ = prompt.fix_problem(
                            self.sys,
                            log,
                            "Superblock needs_recovery flag is set, but no journal is present.\n",
                            Some(PromptKind::Clear),
                            true,
                            false,
                            false,
                            None,
                            fs_valid,
                            problems_fixed,
                        );
                    }
                    self.sb.set_journal_inum(0);
                    self.sb.set_journal_dev(0);
                    self.sb.set_journal_uuid(&[0u8; 16]);
                    let inc = self.sb.feature_incompat() & !INCOMPAT_RECOVER;
                    self.sb.set_feature_incompat(inc);
                    self.sb.set_state(self.sb.state() & !EXT2_VALID_FS);
                    self.dirty_sb = true;
                    let _ = self.flush();
                    was_changed = true;
                }
            }
            return JournalCheckResult::Clean {
                force_fsck: cleared,
                recreate_journal: cleared,
                fixed,
                was_changed,
            };
        }

        let mut recreate_journal = false;
        let mut force_fsck = false;
        let mut wrote_jsb = false;

        // V1 journal superblock (or V2 with s_nr_users > 1 on local journal) with non-zero V2 fields (journal.c:1300-1315)
        let clear_v2_fields = if h_btype == JBD2_SUPERBLOCK_V1 {
            r32be(&jsb, 36) != 0
                || r32be(&jsb, 40) != 0
                || r32be(&jsb, 44) != 0
                || r32be(&jsb, 0x40) != 0
        } else {
            h_btype == JBD2_SUPERBLOCK_V2
                && j_uuid == [0u8; 16]
                && ext_journal_path.is_none()
                && r32be(&jsb, 0x40) > 1
        };
        if clear_v2_fields {
            let ans = prompt.fix_problem(
                self.sys,
                log,
                "Found invalid V2 journal superblock fields (from V1 journal).\nClearing fields beyond the V1 journal superblock...\n\n",
                None,
                true,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans {
                jsb[0x24..].fill(0);
                let _ = self.write_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, jsb_blk, &jsb);
                wrote_jsb = true;
                *problems_fixed = true;
                fixed = true;
                was_changed = true;
            }
        }
        if h_btype != JBD2_SUPERBLOCK_V1 && h_btype != JBD2_SUPERBLOCK_V2 {
            h_btype = 0;
        }

        // Verify journal superblock fields & checksum
        let mut corrupt_sb = h_btype != JBD2_SUPERBLOCK_V1 && h_btype != JBD2_SUPERBLOCK_V2;
        let compat = if h_btype >= JBD2_SUPERBLOCK_V2 { r32be(&jsb, 36) } else { 0 };
        let incompat = if h_btype >= JBD2_SUPERBLOCK_V2 { r32be(&jsb, 40) } else { 0 };
        let is_csum_v2 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2) != 0;
        let is_csum_v3 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0;
        let has_csum_v2or3 = h_btype >= JBD2_SUPERBLOCK_V2 && (is_csum_v2 || is_csum_v3);
        if h_btype == JBD2_SUPERBLOCK_V2 && (incompat & !JBD2_KNOWN_INCOMPAT_FEATURES) != 0 {
            corrupt_sb = true;
        }
        if is_csum_v2 && is_csum_v3 {
            corrupt_sb = true;
        }
        if has_csum_v2or3 && (compat & JBD2_FEATURE_COMPAT_CHECKSUM) != 0 {
            corrupt_sb = true;
        }
        if has_csum_v2or3 {
            if jsb[0x50] != JBD2_CRC32C_CHKSUM {
                corrupt_sb = true;
            } else if jsb.len() >= 1024 {
                let provided = r32be(&jsb, 0xFC);
                let mut tmp = jsb[..1024].to_vec();
                w32be(&mut tmp, 0xFC, 0);
                let calc = crc32c_le(!0u32, &tmp);
                if provided != calc {
                    corrupt_sb = true;
                }
            }
        }
        let s_bsize = r32be(&jsb, 12) as usize;
        let s_maxlen = r32be(&jsb, 16) as u64;
        let s_first = r32be(&jsb, 20) as u64;
        let s_start = r32be(&jsb, 28) as u64;
        if s_bsize != bsize || s_maxlen > total_len || s_first == 0 || s_first >= s_maxlen || s_start >= s_maxlen {
            corrupt_sb = true;
        }

        if corrupt_sb {
            if self.sb.has_compat(COMPAT_HAS_JOURNAL) {
                let ans = prompt.fix_problem(
                    self.sys,
                    log,
                    "Journal superblock is corrupt.\n",
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans {
                    let new_seq = r32be(&jsb, 24).wrapping_add(1);
                    jsb.fill(0);
                    w32be(&mut jsb, 0, JBD2_MAGIC_NUMBER);
                    w32be(
                        &mut jsb,
                        4,
                        if h_btype == JBD2_SUPERBLOCK_V1 {
                            JBD2_SUPERBLOCK_V1
                        } else {
                            JBD2_SUPERBLOCK_V2
                        },
                    );
                    w32be(&mut jsb, 12, bsize as u32);
                    w32be(&mut jsb, 16, total_len as u32);
                    w32be(&mut jsb, 20, if ext_fd.is_some() { (jsb_blk + 1) as u32 } else { 1 });
                    w32be(&mut jsb, 24, new_seq);
                    w32be(&mut jsb, 28, 0);
                    if h_btype != JBD2_SUPERBLOCK_V1 {
                        let fsu = self.sb.uuid();
                        jsb[0x30..0x40].copy_from_slice(&fsu);
                        w32be(&mut jsb, 0x40, 1);
                        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                            w32be(&mut jsb, 40, JBD2_FEATURE_INCOMPAT_CSUM_V3);
                            jsb[0x50] = JBD2_CRC32C_CHKSUM;
                            let csum = crc32c_le(!0u32, &jsb[..1024]);
                            w32be(&mut jsb, 0xFC, csum);
                        }
                    }
                    let _ = self.write_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, jsb_blk, &jsb);
                    if self.sb.has_incompat(INCOMPAT_RECOVER) {
                        let inc = self.sb.feature_incompat() & !INCOMPAT_RECOVER;
                        self.sb.set_feature_incompat(inc);
                        self.dirty_sb = true;
                        let _ = self.flush();
                    }
                    fixed = true;
                    was_changed = true;
                    force_fsck = true;
                }
            } else {
                let cleared = fix_bad_inode(
                    self,
                    prompt,
                    log,
                    fs_valid,
                    problems_fixed,
                    &mut fixed,
                    &mut was_changed,
                );
                recreate_journal |= cleared;
                force_fsck |= cleared;
            }
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return JournalCheckResult::Clean {
                force_fsck,
                recreate_journal,
                fixed,
                was_changed,
            };
        }

        // PR_0_JOURNAL_HAS_JOURNAL (journal.c:1555, e.g. f_extra_journal)
        if !self.sb.has_compat(COMPAT_HAS_JOURNAL) {
            let ans = prompt.fix_problem(
                self.sys,
                log,
                "Superblock has_journal flag is clear, but a journal is present.\n",
                Some(PromptKind::Clear),
                true,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans {
                let cur_rec = self.sb.has_incompat(INCOMPAT_RECOVER);
                if cur_rec {
                    let _ = prompt.fix_problem(
                        self.sys,
                        log,
                        "Superblock needs_recovery flag is set, but no journal is present.\n",
                        Some(PromptKind::Clear),
                        true,
                        false,
                        false,
                        None,
                        fs_valid,
                        problems_fixed,
                    );
                }
                let ffsck = cur_rec || (self.sb.journal_inum() < self.sb.first_ino());
                self.sb.set_journal_inum(0);
                self.sb.set_journal_dev(0);
                self.sb.set_journal_uuid(&[0u8; 16]);
                let inc = self.sb.feature_incompat() & !INCOMPAT_RECOVER;
                self.sb.set_feature_incompat(inc);
                if ffsck {
                    self.sb.set_state(self.sb.state() & !EXT2_VALID_FS);
                }
                self.dirty_sb = true;
                let _ = self.flush();
                force_fsck |= ffsck;
                was_changed = true;
                fixed = true;
            } else if !prompt.opt_no {
                let c = self.sb.feature_compat() | COMPAT_HAS_JOURNAL;
                self.sb.set_feature_compat(c);
                self.master_sb_only = false;
                self.dirty_sb = true;
                let _ = self.flush();
                was_changed = true;
            }
        }

        // Propagate s_errno when !INCOMPAT_RECOVER (journal.c:1617, f_jnl_errno: sets was_changed, NOT problems_fixed)
        let s_errno = r32be(&jsb, 0x20) as i32;
        if !self.sb.has_incompat(INCOMPAT_RECOVER) && s_errno != 0 && !prompt.opt_no {
            self.sb.set_state(self.sb.state() | EXT2_ERROR_FS);
            self.dirty_sb = true;
            w32be(&mut jsb, 0x20, 0);
            if has_csum_v2or3 && jsb.len() >= 1024 {
                w32be(&mut jsb, 0xFC, 0);
                let csum = crc32c_le(!0u32, &jsb[..1024]);
                w32be(&mut jsb, 0xFC, csum);
            }
            let _ = self.write_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, jsb_blk, &jsb);
            wrote_jsb = true;
            let _ = self.flush();
            was_changed = true;
        }
        if !wrote_jsb
            && !prompt.opt_no
            && self.rw
            && ext_fd.is_none()
            && !self.sb.has_incompat(INCOMPAT_RECOVER)
            && s_start == 0
        {
            let _ = self.write_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, jsb_blk, &jsb);
        }

        if let Some(fd) = ext_fd {
            let _ = self.sys.close_fd(fd);
        }

        JournalCheckResult::Clean {
            force_fsck,
            recreate_journal,
            fixed,
            was_changed,
        }
    }

    pub fn e2fsck_run_ext3_journal(
        &mut self,
        prog: &[u8],
        ext_journal_path: Option<&[u8]>,
        label: &[u8],
    ) -> Result<JournalRecoveryOutcome, i32> {
        let mut outcome = JournalRecoveryOutcome {
            log: Vec::new(),
            stderr_msg: Vec::new(),
            corrupt_csum_err: false,
            io_or_arg_err: false,
            txn_corrupt_aborted: false,
            fixed: false,
        };
        if !self.sb.has_compat(COMPAT_HAS_JOURNAL) || !self.sb.has_incompat(INCOMPAT_RECOVER) {
            return Ok(outcome);
        }
        let bsize = self.block_size();
        let label_s = String_lossy(label);
        let ext_fd = if let Some(path) = ext_journal_path {
            Some(self.sys.open_file_rdwr(path)?)
        } else {
            None
        };
        let mut jsb_blk = 0u64;
        let mut total_len;
        let j_inode_opt = if let Some(fd) = ext_fd {
            let mut ext_sb_buf = [0u8; 2048];
            pread_exact(self.sys, fd, &mut ext_sb_buf, 0)?;
            let mut esb = SuperBlock::default();
            esb.raw.copy_from_slice(&ext_sb_buf[1024..2048]);
            jsb_blk = if bsize == 1024 { 2 } else { 1 };
            total_len = esb.blocks_count();
            None
        } else {
            let j_ino = self.sb.journal_inum();
            if j_ino == 0 {
                return Ok(outcome);
            }
            let ji = self.read_inode(j_ino)?;
            total_len = ji.size / bsize as u64;
            Some(ji)
        };

        let mut jsb = vec![0u8; bsize];
        if let Err(e) = self.read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, jsb_blk, &mut jsb) {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(e);
        }
        if r32be(&jsb, 0) != JBD2_MAGIC_NUMBER {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(5);
        }
        let h_btype = r32be(&jsb, 4);
        if h_btype != JBD2_SUPERBLOCK_V1 && h_btype != JBD2_SUPERBLOCK_V2 {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(22);
        }
        let j_bsize = r32be(&jsb, 12) as usize;
        if j_bsize != bsize {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(22);
        }
        total_len = total_len.min(r32be(&jsb, 16) as u64);
        let j_first = r32be(&jsb, 20) as u64;
        let s_sequence = r32be(&jsb, 24);
        let s_start = r32be(&jsb, 28) as u64;
        let compat = if h_btype >= JBD2_SUPERBLOCK_V2 { r32be(&jsb, 36) } else { 0 };
        let incompat = if h_btype >= JBD2_SUPERBLOCK_V2 { r32be(&jsb, 40) } else { 0 };
        let is_64bit = (incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0;
        let is_v3 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0;
        let is_v2 = (incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2) != 0;
        let has_csum_v2or3 = h_btype >= JBD2_SUPERBLOCK_V2 && (is_v2 || is_v3);
        let has_v1_csum = h_btype >= JBD2_SUPERBLOCK_V2 && !has_csum_v2or3 && (compat & JBD2_FEATURE_COMPAT_CHECKSUM) != 0;
        let has_async = h_btype >= JBD2_SUPERBLOCK_V2 && (incompat & JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT) != 0;
        let has_fc = h_btype >= JBD2_SUPERBLOCK_V2 && (incompat & JBD2_FEATURE_INCOMPAT_FAST_COMMIT) != 0;
        let num_fc = if has_fc { r32be(&jsb, 0x54) as u64 } else { 0 };
        let j_last = total_len.saturating_sub(num_fc);
        let j_fc_first = j_last + 1;
        let j_fc_last = total_len;
        let j_seed = crc32c_le(!0u32, &jsb[0x30..0x40]);

        if s_start == 0 {
            let inc = self.sb.feature_incompat() & !INCOMPAT_RECOVER;
            self.sb.set_feature_incompat(inc);
            self.dirty_sb = true;
            self.flush()?;
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Ok(outcome);
        }

        if j_last <= j_first || s_start >= j_last {
            if let Some(fd) = ext_fd {
                let _ = self.sys.close_fd(fd);
            }
            return Err(22);
        }

        let wrap = |b: u64| -> u64 {
            if b >= j_last {
                j_first + (b - j_last)
            } else {
                b
            }
        };

        // PASS_SCAN
        let mut next_commit_id = s_sequence;
        let mut end_transaction: Option<u32> = None;
        let mut j_failed_commit = 0u32;
        let mut need_check_commit_time = false;
        let mut last_trans_commit_time = 0u64;
        let mut crc32_sum = !0u32;
        let mut pass_err = 0i32;

        let mut cur = s_start;
        let mut steps = 0u64;
        let max_steps = j_last - j_first;
        let mut blk = vec![0u8; bsize];
        let mut dblk = vec![0u8; bsize];
        let tsz = journal_tag_bytes(incompat);
        let csum_tail = if has_csum_v2or3 { 4usize } else { 0usize };
        let tag_limit = bsize - csum_tail;

        // Track transactions found in PASS_SCAN for fast/exact REVOKE + REPLAY without extra disk passes where identical,
        // while preserving exact error checks (descr/revoke/commit csum verify + rcount checks).
        struct ScannedTag {
            fs_blk: u64,
            data_jblk: u64,
            flags: u32,
            tag_csum: u32,
        }
        struct ScannedTxn {
            tid: u32,
            writes: Vec<ScannedTag>,
        }
        let mut scanned_txns: Vec<ScannedTxn> = Vec::new();
        let mut cur_tags: Vec<ScannedTag> = Vec::new();
        let mut revoke_blocks: Vec<(u32, Vec<u8>)> = Vec::new();

        let verify_tail_csum = |buf: &[u8]| -> bool {
            if !has_csum_v2or3 {
                return true;
            }
            let prov = r32be(buf, bsize - 4);
            let mut tmp = buf.to_vec();
            w32be(&mut tmp, bsize - 4, 0);
            let calc = crc32c_le(j_seed, &tmp);
            prov == calc
        };
        let verify_commit_csum = |buf: &[u8]| -> bool {
            if !has_csum_v2or3 {
                return true;
            }
            let prov = r32be(buf, 0x10);
            let mut tmp = buf.to_vec();
            w32be(&mut tmp, 0x10, 0);
            let calc = crc32c_le(j_seed, &tmp);
            prov == calc
        };

        while steps < max_steps {
            if self
                .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, cur, &mut blk)
                .is_err()
            {
                break;
            }
            if r32be(&blk, 0) != JBD2_MAGIC_NUMBER || r32be(&blk, 8) != next_commit_id {
                break;
            }
            let btype = r32be(&blk, 4);
            cur = wrap(cur + 1);
            steps += 1;
            match btype {
                JBD2_DESCRIPTOR_BLOCK => {
                    if has_csum_v2or3 && !verify_tail_csum(&blk) {
                        need_check_commit_time = true;
                    }
                    if has_v1_csum && !need_check_commit_time && end_transaction.is_none() {
                        crc32_sum = crc32_be(crc32_sum, &blk);
                    }
                    let mut off = 12usize;
                    while off + tsz <= tag_limit {
                        let (fs_blk, flags, tag_csum) = if is_v3 {
                            let lo = r32be(&blk, off) as u64;
                            let f = r32be(&blk, off + 4);
                            let hi = r32be(&blk, off + 8) as u64;
                            let tc = r32be(&blk, off + 12);
                            (lo | (hi << 32), f, tc)
                        } else {
                            let lo = r32be(&blk, off) as u64;
                            let tc = u16::from_be_bytes([blk[off + 4], blk[off + 5]]) as u32;
                            let f = u16::from_be_bytes([blk[off + 6], blk[off + 7]]) as u32;
                            let hi = if is_64bit {
                                r32be(&blk, off + 8) as u64
                            } else {
                                0
                            };
                            (lo | (hi << 32), f, tc)
                        };
                        off += tsz;
                        if (flags & JBD2_FLAG_SAME_UUID) == 0 {
                            off += 16;
                        }
                        let data_jblk = cur;
                        cur = wrap(cur + 1);
                        steps += 1;
                        if has_v1_csum && !need_check_commit_time && end_transaction.is_none() {
                            if self
                                .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, data_jblk, &mut dblk)
                                .is_err()
                            {
                                break;
                            }
                            crc32_sum = crc32_be(crc32_sum, &dblk);
                        }
                        if (flags & JBD2_FLAG_DELETED) == 0 {
                            cur_tags.push(ScannedTag {
                                fs_blk,
                                data_jblk,
                                flags,
                                tag_csum,
                            });
                        }
                        if (flags & JBD2_FLAG_LAST_TAG) != 0 {
                            break;
                        }
                    }
                }
                JBD2_REVOKE_BLOCK => {
                    if has_csum_v2or3 && !verify_tail_csum(&blk) {
                        need_check_commit_time = true;
                    }
                    revoke_blocks.push((next_commit_id, blk.clone()));
                }
                JBD2_COMMIT_BLOCK => {
                    let commit_time = u64::from_be_bytes([
                        blk[0x30], blk[0x31], blk[0x32], blk[0x33], blk[0x34], blk[0x35], blk[0x36],
                        blk[0x37],
                    ]);
                    if need_check_commit_time {
                        if commit_time >= last_trans_commit_time {
                            pass_err = -74; // EBADMSG / EFSBADCRC
                            break;
                        } else {
                            break;
                        }
                    }
                    let mut csum_failed = false;
                    if has_v1_csum {
                        if let Some(et) = end_transaction {
                            j_failed_commit = et;
                            break;
                        }
                        let ctype = blk[12];
                        let csize = blk[13];
                        let found_csum = r32be(&blk, 0x10);
                        if !((crc32_sum == found_csum
                            && ctype == JBD2_CRC32_CHKSUM
                            && csize == JBD2_CRC32_CHKSUM_SIZE)
                            || (ctype == 0 && csize == 0 && found_csum == 0))
                        {
                            csum_failed = true;
                        }
                        crc32_sum = !0u32;
                    }
                    if has_csum_v2or3 && !verify_commit_csum(&blk) {
                        csum_failed = true;
                    }
                    if csum_failed {
                        if commit_time < last_trans_commit_time {
                            break;
                        }
                        if end_transaction.is_none() {
                            end_transaction = Some(next_commit_id);
                        }
                        if !has_async {
                            j_failed_commit = next_commit_id;
                            break;
                        }
                    }
                    last_trans_commit_time = commit_time;
                    if end_transaction.is_none() {
                        scanned_txns.push(ScannedTxn {
                            tid: next_commit_id,
                            writes: core::mem::take(&mut cur_tags),
                        });
                    }
                    next_commit_id = next_commit_id.wrapping_add(1);
                }
                _ => break,
            }
        }
        let end_tid = end_transaction.unwrap_or(next_commit_id);

        // Fast commit scan phase (if PASS_SCAN succeeded so far)
        let mut fc_tags: Vec<(u16, Vec<u8>)> = Vec::new();
        if pass_err == 0 && has_fc {
            let mut fc_blk = j_fc_first;
            let mut fc_buf = vec![0u8; bsize];
            let mut fc_expected_off = 0u64;
            let mut fc_crc = 0u32;
            let mut fc_cur_tag = 0usize;
            let mut fc_replay_num_tags = 0usize;
            let mut collected: Vec<(u16, Vec<u8>)> = Vec::new();
            while fc_blk <= j_fc_last && fc_blk < total_len {
                if self
                    .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, fc_blk, &mut fc_buf)
                    .is_err()
                {
                    break;
                }
                if fc_expected_off == 0 {
                    if bsize < 4 || r16(&fc_buf, 0) != EXT4_FC_TAG_HEAD {
                        break;
                    }
                }
                fc_expected_off += 1;
                let mut cur_off = 0usize;
                let mut stop = false;
                while cur_off + 4 <= bsize {
                    let tag = r16(&fc_buf, cur_off);
                    let len = r16(&fc_buf, cur_off + 2) as usize;
                    if cur_off + 4 + len > bsize {
                        stop = true;
                        break;
                    }
                    match tag {
                        EXT4_FC_TAG_HEAD => {
                            if len < 8 {
                                stop = true;
                                break;
                            }
                            let feat = r32(&fc_buf, cur_off + 4);
                            let ftid = r32(&fc_buf, cur_off + 8);
                            if (feat & !EXT4_FC_SUPPORTED_FEATURES) != 0 || ftid != end_tid {
                                stop = true;
                                break;
                            }
                            fc_cur_tag += 1;
                            let tl_bytes = if tag == EXT4_FC_TAG_PAD { 0 } else { len };
                            fc_crc = crc32c_le(fc_crc, &fc_buf[cur_off..cur_off + 4 + tl_bytes]);
                            collected.push((tag, fc_buf[cur_off + 4..cur_off + 4 + len].to_vec()));
                        }
                        EXT4_FC_TAG_TAIL => {
                            if len < 8 {
                                stop = true;
                                break;
                            }
                            let ftid = r32(&fc_buf, cur_off + 4);
                            let f_crc = r32(&fc_buf, cur_off + 8);
                            fc_cur_tag += 1;
                            fc_crc = crc32c_le(fc_crc, &fc_buf[cur_off..cur_off + 8]);
                            collected.push((tag, fc_buf[cur_off + 4..cur_off + 4 + len].to_vec()));
                            if ftid == end_tid && f_crc == fc_crc {
                                fc_replay_num_tags = fc_cur_tag;
                            } else {
                                stop = true;
                                break;
                            }
                            fc_crc = 0;
                        }
                        EXT4_FC_TAG_ADD_RANGE
                        | EXT4_FC_TAG_DEL_RANGE
                        | EXT4_FC_TAG_LINK
                        | EXT4_FC_TAG_UNLINK
                        | EXT4_FC_TAG_CREAT
                        | EXT4_FC_TAG_INODE
                        | EXT4_FC_TAG_PAD => {
                            fc_cur_tag += 1;
                            let tl_bytes = if tag == EXT4_FC_TAG_PAD { 0 } else { len };
                            fc_crc = crc32c_le(fc_crc, &fc_buf[cur_off..cur_off + 4 + tl_bytes]);
                            collected.push((tag, fc_buf[cur_off + 4..cur_off + 4 + len].to_vec()));
                        }
                        _ => {
                            stop = true;
                            break;
                        }
                    }
                    cur_off += 4 + len;
                }
                if stop {
                    break;
                }
                fc_blk += 1;
            }
            if fc_replay_num_tags > 0 {
                fc_tags = collected.into_iter().take(fc_replay_num_tags).collect();
            }
        }

        // PASS_REVOKE
        let mut revoke_map: BTreeMap<u64, u32> = BTreeMap::new();
        if pass_err == 0 {
            let esz = if is_64bit { 8usize } else { 4usize };
            for (tid, rblk) in &revoke_blocks {
                if tid.wrapping_sub(end_tid) as i32 >= 0 {
                    break;
                }
                let rcount = r32be(rblk, 12) as usize;
                if rcount < 16 || rcount > tag_limit || ((rcount - 16) % esz) != 0 {
                    pass_err = -22; // -EINVAL
                    break;
                }
                let mut roff = 16usize;
                while roff + esz <= rcount {
                    let rb = if is_64bit {
                        u64::from_be_bytes([
                            rblk[roff],
                            rblk[roff + 1],
                            rblk[roff + 2],
                            rblk[roff + 3],
                            rblk[roff + 4],
                            rblk[roff + 5],
                            rblk[roff + 6],
                            rblk[roff + 7],
                        ])
                    } else {
                        r32be(rblk, roff) as u64
                    };
                    let ent = revoke_map.entry(rb).or_insert(*tid);
                    if tid.wrapping_sub(*ent) as i32 > 0 {
                        *ent = *tid;
                    }
                    roff += esz;
                }
            }
        }

        // PASS_REPLAY
        let mut replay_data_csum_err = false;
        if pass_err == 0 {
            let fs_blocks_cnt = self.sb.blocks_count();
            for txn in &scanned_txns {
                if txn.tid.wrapping_sub(end_tid) as i32 >= 0 {
                    break;
                }
                for tag in &txn.writes {
                    if let Some(&rev_tid) = revoke_map.get(&tag.fs_blk) {
                        if rev_tid.wrapping_sub(txn.tid) as i32 >= 0 {
                            continue;
                        }
                    }
                    if self
                        .read_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, tag.data_jblk, &mut blk)
                        .is_err()
                    {
                        pass_err = -5;
                        break;
                    }
                    if has_csum_v2or3 {
                        let c = crc32c_le(j_seed, &txn.tid.to_be_bytes());
                        let calc = crc32c_le(c, &blk);
                        let match_ok = if is_v3 {
                            tag.tag_csum == calc
                        } else {
                            tag.tag_csum == (calc as u16) as u32
                        };
                        if !match_ok {
                            outcome.log.extend_from_slice(
                                format!(
                                    "JBD2: Invalid checksum recovering data block {} in log\n",
                                    tag.fs_blk
                                )
                                .as_bytes(),
                            );
                            replay_data_csum_err = true;
                            continue;
                        }
                    }
                    if (tag.flags & JBD2_FLAG_ESCAPE) != 0 {
                        w32be(&mut blk, 0, JBD2_MAGIC_NUMBER);
                    }
                    if tag.fs_blk < fs_blocks_cnt {
                        if self.write_block(tag.fs_blk, &blk).is_err() {
                            pass_err = -5;
                            break;
                        }
                        outcome.fixed = true;
                    }
                }
                if pass_err != 0 {
                    break;
                }
            }
        }

        if replay_data_csum_err && pass_err == 0 {
            pass_err = -74; // EBADMSG / EFSBADCRC
        }

        // Fast Commit replay phase
        if pass_err == 0 && !fc_tags.is_empty() {
            // Reload sb + gdt after classic journal replay before FC replay
            let _ = self.reload_super_and_gdt();
            let mut cached_ino = 0u32;
            let mut cached_extents: Vec<(u32, u32, u64)> = Vec::new();
            let flush_cached = |fs: &mut Ext2Fs<'_>, next_ino: u32, cur_ino: &mut u32, exts: &mut Vec<(u32, u32, u64)>| -> Result<(), i32> {
                if *cur_ino == next_ino || *cur_ino == 0 {
                    return Ok(());
                }
                fs.fc_rewrite_extent_tree(*cur_ino, exts)?;
                exts.clear();
                *cur_ino = 0;
                Ok(())
            };
            fn parse_fc_darg(val: &[u8]) -> Option<(u32, u32, &[u8])> {
                if val.len() < 8 {
                    return None;
                }
                let pino = r32(val, 0);
                let ino = r32(val, 4);
                let dname = &val[8..];
                let z = dname.iter().position(|&b| b == 0).unwrap_or(dname.len());
                Some((pino, ino, &dname[..z]))
            }

            for (tag, val) in &fc_tags {
                match *tag {
                    EXT4_FC_TAG_CREAT | EXT4_FC_TAG_LINK => {
                        if let Some((pino, ino, name)) = parse_fc_darg(val) {
                            let _ = flush_cached(self, 0, &mut cached_ino, &mut cached_extents);
                            if let Ok(iv) = self.read_inode(ino) {
                                let ft = iv.dir_file_type();
                                let _ = self.dir_remove_entry(pino, name);
                                let _ = self.dir_add_entry(pino, name, ino, ft);
                            }
                        }
                    }
                    EXT4_FC_TAG_UNLINK => {
                        if let Some((pino, _ino, name)) = parse_fc_darg(val) {
                            let _ = flush_cached(self, 0, &mut cached_ino, &mut cached_extents);
                            let _ = self.dir_remove_entry(pino, name);
                        }
                    }
                    EXT4_FC_TAG_ADD_RANGE if val.len() >= 16 => {
                        let ino = r32(val, 0);
                        let ee_block = r32(val, 4);
                        let ee_len = r16(val, 8) as u32;
                        let ee_hi = r16(val, 10) as u64;
                        let ee_lo = r32(val, 12) as u64;
                        let pblk = ee_lo | (ee_hi << 32);
                        let _ = flush_cached(self, ino, &mut cached_ino, &mut cached_extents);
                        if cached_ino != ino {
                            cached_extents = self.fc_read_extents(ino)?;
                            cached_ino = ino;
                        }
                        self.fc_modify_extent_list(&mut cached_extents, ee_block, ee_len, pblk, false)?;
                    }
                    EXT4_FC_TAG_DEL_RANGE if val.len() >= 12 => {
                        let ino = r32(val, 0);
                        let lblk = r32(val, 4);
                        let dlen = r32(val, 8);
                        let _ = flush_cached(self, ino, &mut cached_ino, &mut cached_extents);
                        if cached_ino != ino {
                            cached_extents = self.fc_read_extents(ino)?;
                            cached_ino = ino;
                        }
                        self.fc_modify_extent_list(&mut cached_extents, lblk, dlen, 0, true)?;
                    }
                    EXT4_FC_TAG_INODE if val.len() >= 0x84 => {
                        let ino = r32(val, 0);
                        let _ = flush_cached(self, ino, &mut cached_ino, &mut cached_extents);
                        let _ = self.write_inode_raw_preserve_extents(ino, &val[4..]);
                    }
                    EXT4_FC_TAG_TAIL => {
                        let _ = flush_cached(self, 0, &mut cached_ino, &mut cached_extents);
                    }
                    _ => {}
                }
            }
            let _ = flush_cached(self, 0, &mut cached_ino, &mut cached_extents);
            // Update superblock & BG free counts from bitmaps
            let ng = self.groups.len();
            let ipg = self.sb.inodes_per_group() as usize;
            let cr_bits = self.sb.cluster_ratio_bits();
            let mut tot_fb = 0u64;
            let mut tot_fi = 0u32;
            for g in 0..ng {
                if let Ok(bm) = self.read_block_bitmap(g) {
                    let g_cl = (self.group_blocks_count(g) as u64 >> cr_bits) as usize;
                    let mut zb = 0u32;
                    for c in 0..g_cl {
                        if !test_bit(&bm, c) {
                            zb += 1;
                        }
                    }
                    self.groups[g].free_blocks_count = zb;
                    tot_fb += (zb as u64) << cr_bits;
                }
                if let Ok(ibm) = self.read_inode_bitmap(g) {
                    let mut zi = 0u32;
                    for b in 0..ipg {
                        if !test_bit(&ibm, b) {
                            zi += 1;
                        }
                    }
                    self.groups[g].free_inodes_count = zi;
                    tot_fi += zi;
                }
            }
            self.sb.set_free_blocks_count(tot_fb);
            self.sb.set_free_inodes_count(tot_fi);
            self.dirty_sb = true;
            self.dirty_gdt = true;
            self.flush()?;
            outcome.fixed = true;
        }

        if j_failed_commit != 0 {
            outcome.log.extend_from_slice(
                format!(
                    "Journal transaction {j_failed_commit} was corrupt, replay was aborted.\n"
                )
                .as_bytes(),
            );
            w32be(&mut jsb, 0x20, 0); // s_errno propagated to EXT2_ERROR_FS below (journal.c:1745)
            outcome.txn_corrupt_aborted = true;
        }

        // Reset journal superblock clean (sequence = end_tid + 1, start = 0)
        let reset_seq = end_tid.wrapping_add(1);
        w32be(&mut jsb, 24, reset_seq);
        w32be(&mut jsb, 28, 0);
        if has_csum_v2or3 && jsb.len() >= 1024 {
            w32be(&mut jsb, 0xFC, 0);
            let csum = crc32c_le(!0u32, &jsb[..1024]);
            w32be(&mut jsb, 0xFC, csum);
        }
        let _ = self.write_jnl_block_io(j_inode_opt.as_ref(), ext_fd, bsize, jsb_blk, &jsb);
        if let Some(fd) = ext_fd {
            let _ = self.sys.close_fd(fd);
        }

        // Reload potentially replayed superblock and GDT
        self.reload_super_and_gdt()?;
        let inc = self.sb.feature_incompat() & !INCOMPAT_RECOVER;
        self.sb.set_feature_incompat(inc);
        if pass_err != 0 {
            let st = self.sb.state() & !EXT2_VALID_FS;
            self.sb.set_state(st);
        } else if j_failed_commit != 0 {
            let st = self.sb.state() | EXT2_ERROR_FS;
            self.sb.set_state(st);
        }
        self.dirty_sb = true;
        self.flush()?;

        if pass_err == -74 {
            outcome.corrupt_csum_err = true;
            outcome.log.extend_from_slice(
                format!("Journal checksum error found in {label_s}\n").as_bytes(),
            );
        } else if pass_err != 0 {
            outcome.io_or_arg_err = true;
            let err_str = if pass_err == -22 {
                "Invalid argument"
            } else {
                "Input/output error"
            };
            outcome.stderr_msg.extend_from_slice(
                format!(
                    "{}: {err_str} while recovering journal of {label_s}\n",
                    String_lossy(prog)
                )
                .as_bytes(),
            );
        }
        Ok(outcome)
    }

    /// Replay a dirty internal JBD2 journal onto disk blocks and clear `INCOMPAT_RECOVER`.
    /// Returns `Ok(true)` if the filesystem had a journal to check/replay.
    pub fn recover_journal(&mut self) -> Result<bool, i32> {
        if !self.sb.has_compat(COMPAT_HAS_JOURNAL) || !self.sb.has_incompat(INCOMPAT_RECOVER) {
            return Ok(false);
        }
        if self.sb.journal_inum() == 0 {
            return Ok(false);
        }
        let _out = self.e2fsck_run_ext3_journal(b"e2fsck", None, b"filesystem")?;
        Ok(true)
    }

    fn parse_dirent_slice_raw(
        slice: &[u8],
        limit: usize,
        has_ft: bool,
        include_removed: bool,
        out: &mut Vec<RawDirEntry>,
    ) {
        let mut off = 0usize;
        let mut next_real = 0usize;
        let max_lim = limit.min(slice.len());
        while off + 8 <= max_lim {
            let rec_ino = r32(slice, off);
            let rec_len = r16(slice, off + 4) as usize;
            let name_len = slice[off + 6] as usize;
            let file_type = if has_ft { slice[off + 7] } else { 0 };
            if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > max_lim {
                break;
            }
            if rec_ino == 0 && rec_len == 12 && r16(slice, off + 6) == 0xDE00 && off + 12 == max_lim {
                break;
            }
            let is_deleted_slack = if off >= next_real {
                next_real = off + rec_len;
                rec_ino == 0
            } else {
                true
            };
            if rec_ino != 0 && name_len > 0 && off + 8 + name_len <= off + rec_len {
                out.push(RawDirEntry {
                    inode: rec_ino,
                    rec_len: rec_len as u16,
                    file_type,
                    name: slice[off + 8..off + 8 + name_len].to_vec(),
                    deleted: is_deleted_slack,
                });
            }
            if include_removed {
                let actual = if rec_ino == 0 {
                    8
                } else {
                    ((8 + name_len + 3) & !3).max(8)
                };
                if off + actual + 8 <= next_real {
                    let s_ino = r32(slice, off + actual);
                    let s_rlen = r16(slice, off + actual + 4) as usize;
                    let s_nlen = slice[off + actual + 6] as usize;
                    if s_rlen >= 8
                        && (s_rlen & 3) == 0
                        && s_nlen > 0
                        && off + actual + 8 + s_nlen <= next_real
                        && (s_ino != 0 || off + actual + s_rlen <= next_real)
                    {
                        off += actual;
                        continue;
                    }
                }
                off = next_real;
            } else {
                off += rec_len;
            }
        }
    }

    fn parse_dirent_slice(slice: &[u8], limit: usize, has_ft: bool, out: &mut Vec<DirEntry>) {
        let mut raw = Vec::new();
        Self::parse_dirent_slice_raw(slice, limit, has_ft, false, &mut raw);
        for ent in raw {
            out.push(DirEntry {
                inode: ent.inode,
                file_type: ent.file_type,
                name: ent.name,
            });
        }
    }

    fn insert_dirent_in_slice(
        slice: &mut [u8],
        limit: usize,
        child_ino: u32,
        ft: u8,
        name: &[u8],
    ) -> bool {
        let needed = (8 + name.len() + 3) & !3;
        let mut off = 0usize;
        while off + 8 <= limit && off + 8 <= slice.len() {
            let rec_ino = r32(slice, off);
            let rec_len = r16(slice, off + 4) as usize;
            let name_len = slice[off + 6] as usize;
            if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > limit || off + rec_len > slice.len() {
                break;
            }
            if rec_ino == 0 && rec_len == 12 && r16(slice, off + 6) == 0xDE00 {
                break;
            }
            if rec_ino == 0 && rec_len >= needed {
                w32(slice, off, child_ino);
                w16(slice, off + 4, rec_len as u16);
                slice[off + 6] = name.len() as u8;
                slice[off + 7] = ft;
                slice[off + 8..off + 8 + name.len()].copy_from_slice(name);
                return true;
            }
            let actual = if rec_ino == 0 {
                0
            } else {
                (8 + name_len + 3) & !3
            };
            if rec_ino != 0 && rec_len >= actual + needed {
                let rem = rec_len - actual;
                w16(slice, off + 4, actual as u16);
                let noff = off + actual;
                w32(slice, noff, child_ino);
                w16(slice, noff + 4, rem as u16);
                slice[noff + 6] = name.len() as u8;
                slice[noff + 7] = ft;
                slice[noff + 8..noff + 8 + name.len()].copy_from_slice(name);
                return true;
            }
            off += rec_len;
        }
        false
    }

    pub fn expand_inline_dir(&mut self, dir_ino: u32, dir_inode: &mut Inode) -> Result<(), i32> {
        let ib = dir_inode.inline_bytes();
        let parent_ino = r32(&ib, 0);
        let mut eas = self.ea_read_all(dir_inode, false);
        let sys_data = eas
            .iter()
            .find(|(k, _)| k.as_slice() == b"system.data")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        eas.retain(|(k, _)| k.as_slice() != b"system.data");

        let mut existing = Vec::new();
        let has_ft = self.sb.has_incompat(INCOMPAT_FILETYPE);
        Self::parse_dirent_slice(&ib[4..60], 56, has_ft, &mut existing);
        if !sys_data.is_empty() {
            Self::parse_dirent_slice(&sys_data, sys_data.len(), has_ft, &mut existing);
        }

        let bsize = self.block_size();
        let goal_g = self.group_of_inode(dir_ino).map(|(g, _)| g).unwrap_or(0);
        dir_inode.flags &= !EXT4_INLINE_DATA_FL;
        dir_inode.block = [0u32; 15];
        dir_inode.blocks_512 = 0;
        if self.sb.has_incompat(INCOMPAT_EXTENTS) {
            dir_inode.init_extent_root();
        }
        let pblk = self.inode_alloc_block_at(dir_ino, dir_inode, 0, goal_g)?;
        let mut blk = self.init_dir_block_data(dir_ino, parent_ino, dir_inode.generation);
        let has_csum = self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let usable = if has_csum { bsize - 12 } else { bsize };
        for ent in existing {
            if !Self::insert_dirent_in_slice(&mut blk, usable, ent.inode, ent.file_type, &ent.name) {
                return Err(28);
            }
        }
        self.update_dir_block_csum(&mut blk, dir_ino, dir_inode.generation);
        self.write_block(pblk, &blk)?;
        dir_inode.size = bsize as u64;
        self.ea_write_all(dir_ino, dir_inode, &eas)?;
        Ok(())
    }

    pub fn dir_list_raw(&mut self, dir_ino: u32, include_removed: bool) -> Result<Vec<RawDirEntry>, i32> {
        let inode = self.read_inode(dir_ino)?;
        if !inode.is_dir() {
            return Err(20); // ENOTDIR
        }
        let has_ft = self.sb.has_incompat(INCOMPAT_FILETYPE);
        let ft_dir = if has_ft { EXT2_FT_DIR } else { 0 };
        if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            let ib = inode.inline_bytes();
            let parent_ino = r32(&ib, 0);
            let mut out = vec![
                RawDirEntry {
                    inode: dir_ino,
                    rec_len: 12,
                    file_type: ft_dir,
                    name: b".".to_vec(),
                    deleted: false,
                },
                RawDirEntry {
                    inode: parent_ino,
                    rec_len: 12,
                    file_type: ft_dir,
                    name: b"..".to_vec(),
                    deleted: false,
                },
            ];
            Self::parse_dirent_slice_raw(&ib[4..60], 56, has_ft, include_removed, &mut out);
            let eas = self.ea_read_all(&inode, false);
            if let Some((_, sys_data)) = eas.iter().find(|(k, _)| k.as_slice() == b"system.data") {
                if !sys_data.is_empty() {
                    Self::parse_dirent_slice_raw(
                        sys_data,
                        sys_data.len(),
                        has_ft,
                        include_removed,
                        &mut out,
                    );
                }
            }
            return Ok(out);
        }
        let bsize = self.block_size();
        let nblks = (inode.size as usize).div_ceil(bsize);
        let mut out = Vec::new();
        let mut blk_buf = vec![0u8; bsize];
        for lblk in 0..nblks {
            let pblk = self.inode_bmap(&inode, lblk as u64)?;
            if pblk == 0 {
                continue;
            }
            self.read_block(pblk, &mut blk_buf)?;
            Self::parse_dirent_slice_raw(&blk_buf, bsize, has_ft, include_removed, &mut out);
        }
        Ok(out)
    }

    pub fn dir_list(&mut self, dir_ino: u32) -> Result<Vec<DirEntry>, i32> {
        let raw = self.dir_list_raw(dir_ino, false)?;
        Ok(raw
            .into_iter()
            .map(|e| DirEntry {
                inode: e.inode,
                file_type: e.file_type,
                name: e.name,
            })
            .collect())
    }

    pub fn dir_lookup(&mut self, dir_ino: u32, name: &[u8]) -> Result<Option<DirEntry>, i32> {
        let entries = self.dir_list(dir_ino)?;
        Ok(entries.into_iter().find(|e| e.name.as_slice() == name))
    }

    pub fn lookup_path(&mut self, cwd_ino: u32, path: &[u8]) -> Result<u32, i32> {
        if path.is_empty() {
            return Err(2);
        }
        if path.len() >= 3 && path[0] == b'<' && path[path.len() - 1] == b'>' {
            if let Ok(s) = core::str::from_utf8(&path[1..path.len() - 1]) {
                if let Ok(ino) = s.parse::<u32>() {
                    if ino > 0 && ino <= self.sb.inodes_count() {
                        return Ok(ino);
                    }
                }
            }
        }
        let mut cur = if path[0] == b'/' { EXT2_ROOT_INO } else { cwd_ino };
        for comp in path.split(|&b| b == b'/') {
            if comp.is_empty() || comp == b"." {
                continue;
            }
            let Some(ent) = self.dir_lookup(cur, comp)? else {
                return Err(2);
            };
            cur = ent.inode;
        }
        Ok(cur)
    }

    pub fn split_parent_path(&mut self, cwd_ino: u32, path: &[u8]) -> Result<(u32, Vec<u8>), i32> {
        let trimmed = match path.iter().rposition(|&b| b != b'/') {
            Some(end) => &path[..=end],
            None => return Err(22),
        };
        let (parent_part, base) = match trimmed.iter().rposition(|&b| b == b'/') {
            Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
            None => (b"".as_slice(), trimmed),
        };
        if base.is_empty() || base.len() > 255 {
            return Err(22);
        }
        let parent_ino = if parent_part.is_empty() {
            if trimmed[0] == b'/' {
                EXT2_ROOT_INO
            } else {
                cwd_ino
            }
        } else {
            self.lookup_path(cwd_ino, parent_part)?
        };
        Ok((parent_ino, base.to_vec()))
    }

    pub fn dir_add_entry(
        &mut self,
        dir_ino: u32,
        name: &[u8],
        child_ino: u32,
        file_type: u8,
    ) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        if name.is_empty() || name.len() > 255 {
            return Err(22);
        }
        if self.dir_lookup(dir_ino, name)?.is_some() {
            return Err(17); // EEXIST
        }
        let mut dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(20);
        }
        let bsize = self.block_size();
        let needed = (8 + name.len() + 3) & !3;
        let has_csum = self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let has_ft = self.sb.has_incompat(INCOMPAT_FILETYPE);
        let ft = if has_ft { file_type } else { 0 };

        if (dir_inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            let mut ib = dir_inode.inline_bytes();
            if Self::insert_dirent_in_slice(&mut ib[4..60], 56, child_ino, ft, name) {
                dir_inode.set_inline_bytes(&ib);
                self.write_inode(dir_ino, &dir_inode)?;
                return Ok(());
            }
            let mut eas = self.ea_read_all(&dir_inode, false);
            let cur_sys = eas
                .iter()
                .find(|(k, _)| k.as_slice() == b"system.data")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let mut new_sys = cur_sys.clone();
            if Self::insert_dirent_in_slice(&mut new_sys, cur_sys.len(), child_ino, ft, name) {
                if let Some(pos) = eas.iter().position(|(k, _)| k.as_slice() == b"system.data") {
                    eas[pos].1 = new_sys.clone();
                } else {
                    eas.insert(0, (b"system.data".to_vec(), new_sys.clone()));
                }
                if self.ea_write_all(dir_ino, &mut dir_inode, &eas).is_ok() {
                    return Ok(());
                }
            } else {
                let append_len = (needed + 3) & !3;
                let old_len = new_sys.len();
                new_sys.resize(old_len + append_len, 0);
                w32(&mut new_sys, old_len, child_ino);
                w16(&mut new_sys, old_len + 4, append_len as u16);
                new_sys[old_len + 6] = name.len() as u8;
                new_sys[old_len + 7] = ft;
                new_sys[old_len + 8..old_len + 8 + name.len()].copy_from_slice(name);
                if let Some(pos) = eas.iter().position(|(k, _)| k.as_slice() == b"system.data") {
                    eas[pos].1 = new_sys.clone();
                } else {
                    eas.insert(0, (b"system.data".to_vec(), new_sys.clone()));
                }
                let mut probe = dir_inode.clone();
                probe.size = (60 + new_sys.len()) as u64;
                if self.ea_write_all(dir_ino, &mut probe, &eas).is_ok() {
                    return Ok(());
                }
            }
            self.expand_inline_dir(dir_ino, &mut dir_inode)?;
        }

        let nblks = (dir_inode.size as usize).div_ceil(bsize);
        let mut blk_buf = vec![0u8; bsize];

        for lblk in 0..nblks {
            let pblk = self.inode_bmap(&dir_inode, lblk as u64)?;
            if pblk == 0 {
                continue;
            }
            self.read_block(pblk, &mut blk_buf)?;
            if Self::insert_dirent_in_slice(&mut blk_buf, bsize, child_ino, ft, name) {
                self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
                self.write_block(pblk, &blk_buf)?;
                return Ok(());
            }
        }

        // Allocate new directory block
        let goal_g = self.group_of_inode(dir_ino).map(|(g, _)| g).unwrap_or(0);
        let new_lblk = nblks as u64;
        let new_pblk = self.inode_alloc_block_at(dir_ino, &mut dir_inode, new_lblk, goal_g)?;
        blk_buf.fill(0);
        let usable = if has_csum { bsize - 12 } else { bsize };
        w32(&mut blk_buf, 0, child_ino);
        w16(&mut blk_buf, 4, usable as u16);
        blk_buf[6] = name.len() as u8;
        blk_buf[7] = ft;
        blk_buf[8..8 + name.len()].copy_from_slice(name);
        if has_csum {
            w32(&mut blk_buf, usable, 0);
            w16(&mut blk_buf, usable + 4, 12);
            w16(&mut blk_buf, usable + 6, 0xDE00);
            self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
        }
        self.write_block(new_pblk, &blk_buf)?;
        dir_inode.size += bsize as u64;
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        dir_inode.mtime = now;
        dir_inode.ctime = now;
        self.write_inode(dir_ino, &dir_inode)?;
        Ok(())
    }

    pub fn dir_add_entries_batch(
        &mut self,
        dir_ino: u32,
        entries: &[(Vec<u8>, u32, u8)],
    ) -> Result<(), i32> {
        if entries.is_empty() {
            return Ok(());
        }
        if !self.rw {
            return Err(30);
        }
        if entries.len() == 1 {
            return self.dir_add_entry(dir_ino, &entries[0].0, entries[0].1, entries[0].2);
        }
        let mut dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(20);
        }
        if (dir_inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            for (name, c_ino, ft) in entries {
                self.dir_add_entry(dir_ino, name, *c_ino, *ft)?;
            }
            return Ok(());
        }
        let bsize = self.block_size();
        let has_ft = self.sb.has_incompat(INCOMPAT_FILETYPE);
        let has_csum = self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let usable = if has_csum { bsize - 12 } else { bsize };
        let goal_g = self.group_of_inode(dir_ino).map(|(g, _)| g).unwrap_or(0);
        let mut idx = 0usize;
        let mut nblks = (dir_inode.size as usize).div_ceil(bsize);
        let mut blk_buf = vec![0u8; bsize];

        if nblks > 0 {
            let last_lblk = (nblks - 1) as u64;
            let pblk = self.inode_bmap(&dir_inode, last_lblk)?;
            if pblk != 0 {
                self.read_block(pblk, &mut blk_buf)?;
                let mut dirty = false;
                while idx < entries.len() {
                    let (ref name, c_ino, ft_raw) = entries[idx];
                    let ft = if has_ft { ft_raw } else { 0 };
                    if Self::insert_dirent_in_slice(&mut blk_buf, usable, c_ino, ft, name) {
                        dirty = true;
                        idx += 1;
                    } else {
                        break;
                    }
                }
                if dirty {
                    self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
                    self.write_block(pblk, &blk_buf)?;
                }
            }
        }

        while idx < entries.len() {
            let new_lblk = nblks as u64;
            let new_pblk = self.inode_alloc_block_at(dir_ino, &mut dir_inode, new_lblk, goal_g)?;
            blk_buf.fill(0);
            let (ref name0, c_ino0, ft0_raw) = entries[idx];
            let ft0 = if has_ft { ft0_raw } else { 0 };
            w32(&mut blk_buf, 0, c_ino0);
            w16(&mut blk_buf, 4, usable as u16);
            blk_buf[6] = name0.len() as u8;
            blk_buf[7] = ft0;
            blk_buf[8..8 + name0.len()].copy_from_slice(name0);
            idx += 1;
            while idx < entries.len() {
                let (ref name, c_ino, ft_raw) = entries[idx];
                let ft = if has_ft { ft_raw } else { 0 };
                if Self::insert_dirent_in_slice(&mut blk_buf, usable, c_ino, ft, name) {
                    idx += 1;
                } else {
                    break;
                }
            }
            if has_csum {
                w32(&mut blk_buf, usable, 0);
                w16(&mut blk_buf, usable + 4, 12);
                w16(&mut blk_buf, usable + 6, 0xDE00);
                self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
            }
            self.write_block(new_pblk, &blk_buf)?;
            dir_inode.size += bsize as u64;
            nblks += 1;
        }
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        dir_inode.mtime = now;
        dir_inode.ctime = now;
        self.write_inode(dir_ino, &dir_inode)?;
        Ok(())
    }

    fn remove_dirent_in_slice(slice: &mut [u8], limit: usize, name: &[u8]) -> Option<u32> {
        let mut off = 0usize;
        let mut prev_off: Option<usize> = None;
        while off + 8 <= limit && off + 8 <= slice.len() {
            let rec_ino = r32(slice, off);
            let rec_len = r16(slice, off + 4) as usize;
            let name_len = slice[off + 6] as usize;
            if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > limit || off + rec_len > slice.len() {
                break;
            }
            if rec_ino == 0 && rec_len == 12 && r16(slice, off + 6) == 0xDE00 {
                break;
            }
            if rec_ino != 0 && off + 8 + name_len <= off + rec_len && &slice[off + 8..off + 8 + name_len] == name {
                if let Some(poff) = prev_off {
                    let plen = r16(slice, poff + 4) as usize;
                    w16(slice, poff + 4, (plen + rec_len) as u16);
                } else {
                    w32(slice, off, 0);
                }
                return Some(rec_ino);
            }
            prev_off = Some(off);
            off += rec_len;
        }
        None
    }

    pub fn dir_remove_entry(&mut self, dir_ino: u32, name: &[u8]) -> Result<u32, i32> {
        if !self.rw {
            return Err(30);
        }
        let mut dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(20);
        }
        if (dir_inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            let mut ib = dir_inode.inline_bytes();
            if let Some(rec_ino) = Self::remove_dirent_in_slice(&mut ib[4..60], 56, name) {
                dir_inode.set_inline_bytes(&ib);
                self.write_inode(dir_ino, &dir_inode)?;
                return Ok(rec_ino);
            }
            let mut eas = self.ea_read_all(&dir_inode, false);
            if let Some(pos) = eas.iter().position(|(k, _)| k.as_slice() == b"system.data") {
                let len = eas[pos].1.len();
                if let Some(rec_ino) = Self::remove_dirent_in_slice(&mut eas[pos].1, len, name) {
                    self.ea_write_all(dir_ino, &mut dir_inode, &eas)?;
                    return Ok(rec_ino);
                }
            }
            return Err(2);
        }
        let bsize = self.block_size();
        let nblks = (dir_inode.size as usize).div_ceil(bsize);
        let mut blk_buf = vec![0u8; bsize];
        for lblk in 0..nblks {
            let pblk = self.inode_bmap(&dir_inode, lblk as u64)?;
            if pblk == 0 {
                continue;
            }
            self.read_block(pblk, &mut blk_buf)?;
            if let Some(rec_ino) = Self::remove_dirent_in_slice(&mut blk_buf, bsize, name) {
                self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
                self.write_block(pblk, &blk_buf)?;
                return Ok(rec_ino);
            }
        }
        Err(2)
    }

    pub fn write_new_file(
        &mut self,
        dir_ino: u32,
        name: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
        data: &[u8],
    ) -> Result<u32, i32> {
        let goal_g = self.group_of_inode(dir_ino).map(|(g, _)| g).unwrap_or(0);
        let ino = self.alloc_inode(goal_g, false)?;
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        let mut inode = Inode {
            mode: S_IFREG | (mode & 0o7777),
            uid,
            gid,
            links_count: 1,
            atime: now,
            ctime: now,
            mtime: now,
            crtime: now,
            generation: 0,
            ..Default::default()
        };
        if self.sb.has_incompat(INCOMPAT_EXTENTS) {
            inode.init_extent_root();
        }
        self.write_inode(ino, &inode)?;
        let wrote_inline = if self.sb.has_incompat(INCOMPAT_INLINE_DATA) {
            self.write_inline_file(ino, data).unwrap_or(false)
        } else {
            false
        };
        if !wrote_inline && !data.is_empty() {
            self.write_file_data(ino, data)?;
        }
        if let Err(e) = self.dir_add_entry(dir_ino, name, ino, EXT2_FT_REG_FILE) {
            let mut ino_val = self.read_inode(ino)?;
            let _ = self.free_inode_blocks(&mut ino_val);
            let _ = self.free_inode(ino, false);
            return Err(e);
        }
        Ok(ino)
    }

    pub fn init_dir_block_data(&self, self_ino: u32, parent_ino: u32, self_gen: u32) -> Vec<u8> {
        let bsize = self.block_size();
        let has_csum = self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let has_ft = self.sb.has_incompat(INCOMPAT_FILETYPE);
        let ft = if has_ft { EXT2_FT_DIR } else { 0 };
        let usable = if has_csum { bsize - 12 } else { bsize };
        let mut blk = vec![0u8; bsize];
        // "." entry (12 bytes)
        w32(&mut blk, 0, self_ino);
        w16(&mut blk, 4, 12);
        blk[6] = 1;
        blk[7] = ft;
        blk[8] = b'.';
        // ".." entry
        w32(&mut blk, 12, parent_ino);
        w16(&mut blk, 16, (usable - 12) as u16);
        blk[18] = 2;
        blk[19] = ft;
        blk[20] = b'.';
        blk[21] = b'.';
        if has_csum {
            w32(&mut blk, usable, 0);
            w16(&mut blk, usable + 4, 12);
            w16(&mut blk, usable + 6, 0xDE00);
            self.update_dir_block_csum(&mut blk, self_ino, self_gen);
        }
        blk
    }

    pub fn mkdir_entry(
        &mut self,
        parent_ino: u32,
        name: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<u32, i32> {
        let goal_g = self.group_of_inode(parent_ino).map(|(g, _)| g).unwrap_or(0);
        let ino = self.alloc_inode(goal_g, true)?;
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        let bsize = self.block_size();
        let use_inline = self.sb.has_incompat(INCOMPAT_INLINE_DATA);
        let mut inode = Inode {
            mode: S_IFDIR | (mode & 0o7777),
            uid,
            gid,
            size: if use_inline { 60 } else { bsize as u64 },
            links_count: 2,
            atime: now,
            ctime: now,
            mtime: now,
            crtime: now,
            generation: 0,
            ..Default::default()
        };
        if use_inline {
            inode.flags |= EXT4_INLINE_DATA_FL;
            let mut ib = [0u8; 60];
            w32(&mut ib, 0, parent_ino);
            w16(&mut ib, 8, 56);
            inode.set_inline_bytes(&ib);
            self.write_inode(ino, &inode)?;
            let _ = self.ea_write_all(ino, &mut inode, &[(b"system.data".to_vec(), Vec::new())]);
        } else {
            if self.sb.has_incompat(INCOMPAT_EXTENTS) {
                inode.init_extent_root();
            }
            let ino_g = self.group_of_inode(ino).map(|(g, _)| g).unwrap_or(goal_g);
            let pblk = self.inode_alloc_block_at(ino, &mut inode, 0, ino_g)?;
            let dir_blk = self.init_dir_block_data(ino, parent_ino, inode.generation);
            self.write_block(pblk, &dir_blk)?;
            self.write_inode(ino, &inode)?;
        }
        if let Err(e) = self.dir_add_entry(parent_ino, name, ino, EXT2_FT_DIR) {
            let _ = self.free_inode_blocks(&mut inode);
            let _ = self.free_inode(ino, true);
            return Err(e);
        }
        let mut parent = self.read_inode(parent_ino)?;
        parent.links_count = parent.links_count.saturating_add(1);
        self.write_inode(parent_ino, &parent)?;
        Ok(ino)
    }

    pub fn expand_dir_block(&mut self, dir_ino: u32) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let mut dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(20);
        }
        if (dir_inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            return self.expand_inline_dir(dir_ino, &mut dir_inode);
        }
        let bsize = self.block_size();
        let has_csum = self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let usable = if has_csum { bsize - 12 } else { bsize };
        let goal_g = self.group_of_inode(dir_ino).map(|(g, _)| g).unwrap_or(0);
        let new_lblk = (dir_inode.size as u64).div_ceil(bsize as u64);
        let new_pblk = self.inode_alloc_block_at(dir_ino, &mut dir_inode, new_lblk, goal_g)?;
        let mut blk_buf = vec![0u8; bsize];
        w16(&mut blk_buf, 4, usable as u16);
        if has_csum {
            w32(&mut blk_buf, usable, 0);
            w16(&mut blk_buf, usable + 4, 12);
            w16(&mut blk_buf, usable + 6, 0xDE00);
            self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
        }
        self.write_block(new_pblk, &blk_buf)?;
        dir_inode.size += bsize as u64;
        self.write_inode(dir_ino, &dir_inode)?;
        Ok(())
    }

    pub fn symlink_entry(
        &mut self,
        dir_ino: u32,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<u32, i32> {
        let target_len = target.iter().position(|&b| b == 0).unwrap_or(target.len());
        if target_len >= self.block_size() {
            return Err(22);
        }
        let target = &target[..target_len];
        if self.dir_lookup(dir_ino, name)?.is_some() {
            return Err(17);
        }
        let goal_g = self.group_of_inode(dir_ino).map(|(g, _)| g).unwrap_or(0);
        let ino = self.alloc_inode(goal_g, false)?;
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        let mut inode = Inode {
            mode: S_IFLNK | 0o777,
            uid,
            gid,
            size: target.len() as u64,
            links_count: 1,
            atime: now,
            ctime: now,
            mtime: now,
            crtime: now,
            generation: 0,
            ..Default::default()
        };
        if target.len() < 60 {
            inode.set_inline_bytes(target);
            self.write_inode(ino, &inode)?;
        } else {
            self.write_inode(ino, &inode)?;
            let wrote_inline = if self.sb.has_incompat(INCOMPAT_INLINE_DATA) {
                self.write_inline_file(ino, target).unwrap_or(false)
            } else {
                false
            };
            if !wrote_inline {
                if self.sb.has_incompat(INCOMPAT_EXTENTS) {
                    inode.init_extent_root();
                    self.write_inode(ino, &inode)?;
                }
                self.write_file_data(ino, target)?;
            }
        }
        if let Err(e) = self.dir_add_entry(dir_ino, name, ino, EXT2_FT_SYMLINK) {
            let mut iv = self.read_inode(ino)?;
            let _ = self.free_inode_blocks(&mut iv);
            let _ = self.free_inode(ino, false);
            return Err(e);
        }
        Ok(ino)
    }

    pub fn link_entry(
        &mut self,
        dir_ino: u32,
        name: &[u8],
        target_ino: u32,
        adjust_links: bool,
    ) -> Result<(), i32> {
        let mut target = self.read_inode(target_ino)?;
        let ft = target.dir_file_type();
        self.dir_add_entry(dir_ino, name, target_ino, ft)?;
        if adjust_links {
            target.links_count = target.links_count.saturating_add(1);
            target.ctime = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
            self.write_inode(target_ino, &target)?;
        }
        Ok(())
    }

    pub fn remove_entry(&mut self, dir_ino: u32, name: &[u8], unlink_only: bool) -> Result<(), i32> {
        let child_ino = self.dir_remove_entry(dir_ino, name)?;
        if unlink_only {
            return Ok(());
        }
        let mut child = self.read_inode(child_ino)?;
        child.links_count = child.links_count.saturating_sub(1);
        if child.links_count == 0 {
            let is_dir = child.is_dir();
            self.free_inode_blocks(&mut child)?;
            child.dtime = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
            child.mode = 0;
            child.size = 0;
            self.write_inode(child_ino, &child)?;
            self.free_inode(child_ino, is_dir)?;
        } else {
            child.ctime = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
            self.write_inode(child_ino, &child)?;
        }
        Ok(())
    }

    pub fn rmdir_entry(&mut self, parent_ino: u32, name: &[u8]) -> Result<(), i32> {
        let Some(ent) = self.dir_lookup(parent_ino, name)? else {
            return Err(2);
        };
        let mut child = self.read_inode(ent.inode)?;
        if !child.is_dir() {
            return Err(20);
        }
        let children = self.dir_list(ent.inode)?;
        if children.iter().any(|c| c.name != b"." && c.name != b"..") {
            return Err(39); // ENOTEMPTY
        }
        self.dir_remove_entry(parent_ino, name)?;
        self.free_inode_blocks(&mut child)?;
        child.links_count = 0;
        child.dtime = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        child.mode = 0;
        child.size = 0;
        self.write_inode(ent.inode, &child)?;
        self.free_inode(ent.inode, true)?;
        let mut parent = self.read_inode(parent_ino)?;
        parent.links_count = parent.links_count.saturating_sub(1);
        self.write_inode(parent_ino, &parent)?;
        Ok(())
    }

    /// Write VFS_V1 quota inodes (`usrquota`, `grpquota`, and `prjquota`) matching libsupport/mkquota.c.
    pub fn write_quota_inodes(&mut self, now: u32) -> Result<(), i32> {
        let mut mask = 0u8;
        if self.sb.has_ro_compat(RO_COMPAT_QUOTA) {
            mask |= 0x03;
        }
        if self.sb.has_ro_compat(RO_COMPAT_PROJECT) {
            mask |= 0x04;
        }
        self.write_quota_inodes_mask(now, mask)
    }

    /// Write selected VFS_V1 quota inodes (`0x01` = usr, `0x02` = grp, `0x04` = prj).
    pub fn write_quota_inodes_mask(&mut self, now: u32, qmask: u8) -> Result<(), i32> {
        if qmask == 0 {
            return Ok(());
        }
        let bsize = self.block_size();
        let inodes_count = self.sb.inodes_count();
        let first_ino = self.sb.first_ino();
        let ng = self.groups.len();
        let ipg = self.sb.inodes_per_group() as usize;

        let want_usr = (qmask & 0x01) != 0;
        let want_grp = (qmask & 0x02) != 0;
        let want_prj = (qmask & 0x04) != 0;

        if want_usr && self.sb.usr_quota_inum() == 0 {
            self.sb.set_usr_quota_inum(EXT2_USR_QUOTA_INO);
            self.dirty_sb = true;
        }
        if want_grp && self.sb.grp_quota_inum() == 0 {
            self.sb.set_grp_quota_inum(EXT2_GRP_QUOTA_INO);
            self.dirty_sb = true;
        }
        if want_prj && self.sb.prj_quota_inum() == 0 {
            let prj_ino = self.alloc_inode(0, false)?;
            self.sb.set_prj_quota_inum(prj_ino);
            self.dirty_sb = true;
        }

        let usr_ino = self.sb.usr_quota_inum();
        let grp_ino = self.sb.grp_quota_inum();
        let prj_ino = self.sb.prj_quota_inum();
        let orphan_ino = r32(&self.sb.raw, 0x280);

        let mut usr_map: Vec<(u32, u64, u64)> = Vec::new();
        let mut grp_map: Vec<(u32, u64, u64)> = Vec::new();
        let mut prj_map: Vec<(u32, u64, u64)> = Vec::new();

        let add_usage = |map: &mut Vec<(u32, u64, u64)>, id: u32, space: u64| {
            if let Some(slot) = map.iter_mut().find(|e| e.0 == id) {
                slot.1 += space;
                slot.2 += 1;
            } else {
                map.push((id, space, 1));
            }
        };

        for g in 0..ng {
            if (self.groups[g].flags & BG_INODE_UNINIT) != 0 {
                continue;
            }
            let ibm = self.read_inode_bitmap(g)?;
            for off in 0..ipg {
                let ino = (g * ipg + off + 1) as u32;
                if ino > inodes_count {
                    break;
                }
                if ino != EXT2_ROOT_INO
                    && (ino < first_ino
                        || (prj_ino != 0 && ino == prj_ino)
                        || (orphan_ino != 0 && ino == orphan_ino))
                {
                    continue;
                }
                if !test_bit(&ibm, off) {
                    continue;
                }
                let iv = self.read_inode(ino)?;
                if iv.mode == 0
                    || iv.dtime != 0
                    || iv.links_count == 0
                    || (iv.flags & EXT4_EA_INODE_FL) != 0
                {
                    continue;
                }
                let stat_blks = if self.sb.has_ro_compat(RO_COMPAT_HUGE_FILE)
                    && (iv.flags & EXT4_HUGE_FILE_FL) != 0
                {
                    iv.blocks_512 * ((bsize / 512) as u64)
                } else {
                    iv.blocks_512
                };
                let space = stat_blks * 512;
                if want_usr {
                    add_usage(&mut usr_map, iv.uid, space);
                }
                if want_grp {
                    add_usage(&mut grp_map, iv.gid, space);
                }
                if want_prj {
                    add_usage(&mut prj_map, iv.projid, space);
                }
            }
        }

        let to_dquots = |entries: Vec<(u32, u64, u64)>| -> Vec<QuotaDquot> {
            entries
                .into_iter()
                .map(|(id, curspace, curinodes)| QuotaDquot {
                    id,
                    curspace,
                    curinodes,
                    ..Default::default()
                })
                .collect()
        };

        if want_usr && usr_ino != 0 {
            self.write_single_quota_inode(usr_ino, 0xd9c0_1f11, now, to_dquots(usr_map))?;
        }
        if want_grp && grp_ino != 0 {
            self.write_single_quota_inode(grp_ino, 0xd9c0_1927, now, to_dquots(grp_map))?;
        }
        if want_prj && prj_ino != 0 {
            self.write_single_quota_inode(prj_ino, 0xd9c0_3f14, now, to_dquots(prj_map))?;
        }
        Ok(())
    }

    pub fn write_single_quota_inode(
        &mut self,
        qino: u32,
        magic: u32,
        now: u32,
        mut dquots: Vec<QuotaDquot>,
    ) -> Result<(), i32> {
        let bsize = self.block_size();
        let fdb = self.sb.first_data_block() as u64;
        dquots.sort_by_key(|d| d.id);
        const QT_BLKSIZE: usize = 1024;
        const QT_TREEDEPTH: usize = 4;
        const DQB_PER_LEAF: usize = (QT_BLKSIZE - 16) / 72;
        let mut qblks: Vec<[u8; QT_BLKSIZE]> = vec![[0u8; QT_BLKSIZE]];
        if !dquots.is_empty() {
            qblks.push([0u8; QT_BLKSIZE]);
        }
        for dq in dquots {
            let mut blk_idx = 1usize;
            for depth in 0..QT_TREEDEPTH {
                let shift = 8 * (QT_TREEDEPTH - 1 - depth);
                let slot = ((dq.id >> shift) & 0xFF) as usize;
                let cur_child = r32(&qblks[blk_idx], slot * 4) as usize;
                if depth + 1 < QT_TREEDEPTH {
                    let next_blk = if cur_child == 0 {
                        let nb = qblks.len();
                        qblks.push([0u8; QT_BLKSIZE]);
                        w32(&mut qblks[blk_idx], slot * 4, nb as u32);
                        nb
                    } else {
                        cur_child
                    };
                    blk_idx = next_blk;
                } else {
                    let leaf_blk = if cur_child == 0 {
                        let nb = qblks.len();
                        qblks.push([0u8; QT_BLKSIZE]);
                        w32(&mut qblks[blk_idx], slot * 4, nb as u32);
                        nb
                    } else {
                        cur_child
                    };
                    let count = r16(&qblks[leaf_blk], 8) as usize;
                    if count < DQB_PER_LEAF {
                        let off = 16 + count * 72;
                        w32(&mut qblks[leaf_blk], off, dq.id);
                        w64(&mut qblks[leaf_blk], off + 8, dq.ihardlimit);
                        w64(&mut qblks[leaf_blk], off + 16, dq.isoftlimit);
                        w64(&mut qblks[leaf_blk], off + 24, dq.curinodes);
                        w64(&mut qblks[leaf_blk], off + 32, dq.bhardlimit);
                        w64(&mut qblks[leaf_blk], off + 40, dq.bsoftlimit);
                        w64(&mut qblks[leaf_blk], off + 48, dq.curspace);
                        w64(&mut qblks[leaf_blk], off + 56, dq.btime);
                        w64(&mut qblks[leaf_blk], off + 64, dq.itime);
                        w16(&mut qblks[leaf_blk], 8, (count + 1) as u16);
                    }
                }
            }
        }
        let total_qblks = qblks.len() as u32;
        let first_leaf = qblks.len().saturating_sub(1) as u32;
        w32(&mut qblks[0], 0, magic);
        w32(&mut qblks[0], 4, 1);
        w32(&mut qblks[0], 8, 604800);
        w32(&mut qblks[0], 12, 604800);
        w32(&mut qblks[0], 16, 0);
        w32(&mut qblks[0], 20, total_qblks);
        w32(&mut qblks[0], 24, 0);
        w32(&mut qblks[0], 28, first_leaf);
        let mut data = Vec::with_capacity(qblks.len() * QT_BLKSIZE);
        for b in &qblks {
            data.extend_from_slice(b);
        }

        let mut iv = self.read_inode(qino)?;
        let nblks = data.len().div_ceil(bsize);
        let old_nblks = if iv.blocks_512 > 0 {
            (iv.size as usize).div_ceil(bsize)
        } else {
            0
        };
        let can_overwrite_in_place = iv.blocks_512 > 0
            && (iv.flags & EXT4_INLINE_DATA_FL) == 0
            && self.sb.has_incompat(INCOMPAT_EXTENTS) == iv.uses_extents()
            && old_nblks <= nblks
            && nblks > 0;
        if can_overwrite_in_place {
            iv.mode = S_IFREG | 0o600;
            iv.links_count = 1;
            iv.uid = 0;
            iv.gid = 0;
            iv.mtime = now;
            iv.ctime = now;
            iv.flags |= EXT2_IMMUTABLE_FL;
            let mut blk_buf = vec![0u8; bsize];
            for cur_lblk in 0..nblks {
                let start = cur_lblk * bsize;
                let end = (start + bsize).min(data.len());
                blk_buf.fill(0);
                blk_buf[..end - start].copy_from_slice(&data[start..end]);
                let existing = self.inode_bmap(&iv, cur_lblk as u64).unwrap_or(0);
                let pblk = if existing >= fdb && existing < self.sb.blocks_count() {
                    existing
                } else {
                    self.inode_alloc_block_at(qino, &mut iv, cur_lblk as u64, 0)?
                };
                if pblk >= fdb {
                    self.write_block(pblk, &blk_buf)?;
                }
            }
            iv.size = data.len() as u64;
            self.write_inode(qino, &iv)?;
            return Ok(());
        }
        self.free_inode_blocks(&mut iv)?;
        iv.mode = S_IFREG | 0o600;
        iv.links_count = 1;
        iv.uid = 0;
        iv.gid = 0;
        iv.atime = now;
        iv.ctime = now;
        iv.mtime = now;
        iv.crtime = now;
        iv.flags = EXT2_IMMUTABLE_FL;
        if self.sb.has_incompat(INCOMPAT_EXTENTS) {
            iv.init_extent_root();
        } else {
            iv.block = [0u32; 15];
        }
        let mut blk_buf = vec![0u8; bsize];
        let mut lblk_order: Vec<usize> = Vec::with_capacity(nblks);
        if nblks >= 2 && !self.sb.has_incompat(INCOMPAT_EXTENTS) {
            lblk_order.push(0);
            for k in (1..nblks).rev() {
                lblk_order.push(k);
            }
        } else {
            for k in 0..nblks {
                lblk_order.push(k);
            }
        }
        for cur_lblk in lblk_order {
            let pblk = self.inode_alloc_block_at(qino, &mut iv, cur_lblk as u64, 0)?;
            let start = cur_lblk * bsize;
            let end = (start + bsize).min(data.len());
            blk_buf.fill(0);
            blk_buf[..end - start].copy_from_slice(&data[start..end]);
            if pblk >= fdb {
                self.write_block(pblk, &blk_buf)?;
            }
        }
        iv.size = data.len() as u64;
        self.write_inode(qino, &iv)?;
        Ok(())
    }
}

// ---- Formatting ----

#[derive(Clone, Debug)]
pub struct FormatOpts {
    pub fs_type: FsType,
    pub block_size: Option<usize>,
    pub inode_size: Option<u16>,
    pub bytes_per_inode: Option<u32>,
    pub num_inodes: Option<u32>,
    pub blocks_per_group: Option<u32>,
    pub reserved_pct: u32,
    pub label: Vec<u8>,
    pub uuid: Option<[u8; 16]>,
    pub last_mounted: Vec<u8>,
    pub journal: Option<bool>,
    pub journal_blocks: Option<u32>,
    pub features: Vec<Vec<u8>>,
    pub root_dir: Option<Vec<u8>>,
    pub blocks_count: Option<u64>,
    pub quiet: bool,
    pub dry_run: bool,
    pub force: bool,
    pub verbose: bool,
}

impl Default for FormatOpts {
    fn default() -> Self {
        Self {
            fs_type: FsType::Ext2,
            block_size: None,
            inode_size: None,
            bytes_per_inode: None,
            num_inodes: None,
            blocks_per_group: None,
            reserved_pct: 5,
            label: Vec::new(),
            uuid: None,
            last_mounted: Vec::new(),
            journal: None,
            journal_blocks: None,
            features: Vec::new(),
            root_dir: None,
            blocks_count: None,
            quiet: false,
            dry_run: false,
            force: false,
            verbose: false,
        }
    }
}

fn count_host_tree_inodes(sys: &dyn Sys, dir: &[u8]) -> u32 {
    let Ok(entries) = sys.read_dir(dir) else {
        return 0;
    };
    let mut total = 0u32;
    for (name, dtype) in entries {
        if name == b"." || name == b".." {
            continue;
        }
        total += 1;
        let mut child = dir.to_vec();
        if !child.ends_with(b"/") {
            child.push(b'/');
        }
        child.extend_from_slice(&name);
        let is_dir = if dtype == 4 {
            true
        } else if dtype == 0 {
            matches!(sys.lstat_kind(&child), Ok(FileKind::Dir))
        } else {
            false
        };
        if is_dir {
            total += count_host_tree_inodes(sys, &child);
        }
    }
    total
}

fn populate_from_host_dir(
    fs: &mut Ext2Fs<'_>,
    host_dir: &[u8],
    fs_dir_ino: u32,
) -> Result<(), i32> {
    let mut entries = fs.sys.read_dir(host_dir)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, dtype) in entries {
        if name == b"." || name == b".." {
            continue;
        }
        let mut child_path = host_dir.to_vec();
        if !child_path.ends_with(b"/") {
            child_path.push(b'/');
        }
        child_path.extend_from_slice(&name);
        let kind = match dtype {
            4 => FileKind::Dir,
            10 => FileKind::Symlink,
            8 => FileKind::Other,
            _ => fs.sys.lstat_kind(&child_path).unwrap_or(FileKind::Other),
        };
        match kind {
            FileKind::Dir => {
                let mode = fs
                    .sys
                    .stat(&child_path, false)
                    .map(|s| (s.mode & 0o7777) as u16)
                    .unwrap_or(0o755);
                let (uid, gid) = fs
                    .sys
                    .stat(&child_path, false)
                    .map(|s| (s.uid, s.gid))
                    .unwrap_or((0, 0));
                let sub_ino = fs.mkdir_entry(fs_dir_ino, &name, mode, uid, gid)?;
                populate_from_host_dir(fs, &child_path, sub_ino)?;
            }
            FileKind::Symlink => {
                let tgt = fs.sys.readlink(&child_path)?;
                fs.symlink_entry(fs_dir_ino, &name, &tgt, 0, 0)?;
            }
            FileKind::Other => {
                let st = fs.sys.stat(&child_path, false).unwrap_or_default();
                let mode = if (st.mode & 0o7777) != 0 {
                    (st.mode & 0o7777) as u16
                } else {
                    0o644
                };
                let data = fs.sys.read_file(&child_path)?;
                fs.write_new_file(fs_dir_ino, &name, mode, st.uid, st.gid, &data)?;
            }
        }
    }
    Ok(())
}

pub fn apply_feature_list(
    features: &[Vec<u8>],
    compat: &mut u32,
    incompat: &mut u32,
    ro_compat: &mut u32,
) -> Result<(), Vec<u8>> {
    for raw in features {
        for tok in raw.split(|&b| b == b',') {
            if tok.is_empty() {
                continue;
            }
            let (clear, raw_name) = if let Some(rest) = tok.strip_prefix(b"^") {
                (true, rest)
            } else {
                (false, tok)
            };
            let lower_name = raw_name.to_ascii_lowercase();
            let set_or_clr = |word: &mut u32, bit: u32| {
                if clear {
                    *word &= !bit;
                } else {
                    *word |= bit;
                }
            };
            match lower_name.as_slice() {
                b"dir_prealloc" => set_or_clr(compat, COMPAT_DIR_PREALLOC),
                b"has_journal" => set_or_clr(compat, COMPAT_HAS_JOURNAL),
                b"ext_attr" => set_or_clr(compat, COMPAT_EXT_ATTR),
                b"resize_inode" => set_or_clr(compat, COMPAT_RESIZE_INODE),
                b"dir_index" => set_or_clr(compat, COMPAT_DIR_INDEX),
                b"filetype" => set_or_clr(incompat, INCOMPAT_FILETYPE),
                b"meta_bg" => set_or_clr(incompat, INCOMPAT_META_BG),
                b"extent" | b"extents" => set_or_clr(incompat, INCOMPAT_EXTENTS),
                b"64bit" => set_or_clr(incompat, INCOMPAT_64BIT),
                b"mmp" => set_or_clr(incompat, INCOMPAT_MMP),
                b"flex_bg" => set_or_clr(incompat, INCOMPAT_FLEX_BG),
                b"metadata_csum_seed" | b"csum_seed" => set_or_clr(incompat, INCOMPAT_CSUM_SEED),
                b"sparse_super" => set_or_clr(ro_compat, RO_COMPAT_SPARSE_SUPER),
                b"large_file" => set_or_clr(ro_compat, RO_COMPAT_LARGE_FILE),
                b"huge_file" => set_or_clr(ro_compat, RO_COMPAT_HUGE_FILE),
                b"uninit_bg" | b"gdt_csum" => set_or_clr(ro_compat, RO_COMPAT_GDT_CSUM),
                b"dir_nlink" => set_or_clr(ro_compat, RO_COMPAT_DIR_NLINK),
                b"extra_isize" => set_or_clr(ro_compat, RO_COMPAT_EXTRA_ISIZE),
                b"metadata_csum" => set_or_clr(ro_compat, RO_COMPAT_METADATA_CSUM),
                b"none" => {
                    *compat = 0;
                    *incompat = 0;
                    *ro_compat = 0;
                }
                _ => return Err(raw_name.to_vec()),
            }
        }
    }
    Ok(())
}

pub fn format_fs(sys: &mut dyn Sys, fd: i32, opts: &FormatOpts) -> Result<Vec<u8>, (i32, Vec<u8>)> {
    let dev_bytes = device_size_bytes(sys, fd).unwrap_or(0);
    let bsize = match opts.block_size {
        Some(b) => {
            if !b.is_power_of_two() || !(1024..=65536).contains(&b) {
                return Err((22, b"Invalid block size".to_vec()));
            }
            b
        }
        None => {
            if let Some(bc) = opts.blocks_count {
                if bc <= 8192 && dev_bytes <= 8 * 1024 * 1024 {
                    1024
                } else if bc * 4096 >= 512 * 1024 * 1024 {
                    4096
                } else {
                    1024
                }
            } else if dev_bytes >= 512 * 1024 * 1024 {
                4096
            } else if dev_bytes >= 4 * 1024 * 1024 {
                4096
            } else {
                1024
            }
        }
    };

    let blocks_count = match opts.blocks_count {
        Some(bc) => bc,
        None => {
            if dev_bytes < (bsize as u64) * 64 {
                return Err((28, b"Device size reported to be too small".to_vec()));
            }
            dev_bytes / bsize as u64
        }
    };
    if blocks_count < 64 {
        return Err((28, b"Filesystem size too small".to_vec()));
    }
    let total_bytes = blocks_count * bsize as u64;
    if !opts.dry_run && dev_bytes < total_bytes {
        sys.ftruncate_fd(fd, total_bytes as i64)
            .map_err(|e| (e, b"Failed to resize image file".to_vec()))?;
    }

    let mut compat = match opts.fs_type {
        FsType::Ext2 => COMPAT_EXT_ATTR | COMPAT_DIR_INDEX,
        FsType::Ext3 => COMPAT_HAS_JOURNAL | COMPAT_EXT_ATTR | COMPAT_DIR_INDEX,
        FsType::Ext4 => COMPAT_HAS_JOURNAL | COMPAT_EXT_ATTR | COMPAT_DIR_INDEX,
    };
    let mut incompat = match opts.fs_type {
        FsType::Ext2 | FsType::Ext3 => INCOMPAT_FILETYPE,
        FsType::Ext4 => INCOMPAT_FILETYPE | INCOMPAT_EXTENTS | INCOMPAT_64BIT,
    };
    let mut ro_compat = match opts.fs_type {
        FsType::Ext2 | FsType::Ext3 => RO_COMPAT_SPARSE_SUPER | RO_COMPAT_LARGE_FILE,
        FsType::Ext4 => {
            RO_COMPAT_SPARSE_SUPER
                | RO_COMPAT_LARGE_FILE
                | RO_COMPAT_HUGE_FILE
                | RO_COMPAT_DIR_NLINK
                | RO_COMPAT_EXTRA_ISIZE
        }
    };
    if let Some(j) = opts.journal {
        if j {
            compat |= COMPAT_HAS_JOURNAL;
        } else {
            compat &= !COMPAT_HAS_JOURNAL;
        }
    }
    if let Err(bad) = apply_feature_list(&opts.features, &mut compat, &mut incompat, &mut ro_compat) {
        return Err((22, format!("Invalid filesystem feature: {}", String_lossy(&bad)).into_bytes()));
    }
    if blocks_count > u32::MAX as u64 {
        incompat |= INCOMPAT_64BIT;
    }

    let inode_size = opts.inode_size.unwrap_or(match opts.fs_type {
        FsType::Ext2 => 128,
        FsType::Ext3 | FsType::Ext4 => 256,
    });
    if !inode_size.is_power_of_two() || inode_size < 128 || inode_size as usize > bsize {
        return Err((22, b"Invalid inode size".to_vec()));
    }

    let first_data_block = if bsize == 1024 { 1u32 } else { 0u32 };
    let bpg = opts.blocks_per_group.unwrap_or((bsize * 8) as u32);
    let log_bsize = bsize.trailing_zeros() - 10;
    let gcount = ext2_group_count(blocks_count as usize, first_data_block as usize, bpg as usize);
    if gcount == 0 {
        return Err((22, b"Zero block groups".to_vec()));
    }

    let extra_host_inos = opts
        .root_dir
        .as_ref()
        .map(|d| count_host_tree_inodes(sys, d))
        .unwrap_or(0);
    let bpi = opts.bytes_per_inode.unwrap_or(if total_bytes <= 16 * 1024 * 1024 {
        8192
    } else {
        16384
    });
    let target_inos = opts
        .num_inodes
        .unwrap_or(((total_bytes / bpi as u64) as u32).max(extra_host_inos + 64));
    let ipb = (bsize / inode_size as usize) as u32;
    let mut ipg = target_inos.div_ceil(gcount as u32);
    ipg = ipg.div_ceil(ipb) * ipb;
    ipg = ipg.max(32u32.div_ceil(ipb) * ipb);
    let inodes_count = ipg * gcount as u32;

    let desc_size = if (incompat & INCOMPAT_64BIT) != 0 { 64usize } else { 32usize };
    let gdt_blocks = (gcount * desc_size).div_ceil(bsize);
    let itable_blocks = (ipg as usize).div_ceil(ipb as usize);
    let sparse = (ro_compat & RO_COMPAT_SPARSE_SUPER) != 0;

    let mut uuid = opts.uuid.unwrap_or([0u8; 16]);
    if opts.uuid.is_none() {
        let _ = sys.getrandom(&mut uuid);
        uuid[6] = (uuid[6] & 0x0F) | 0x40;
        uuid[8] = (uuid[8] & 0x3F) | 0x80;
    }

    let now = sys.clock_realtime_sec().unwrap_or(0) as u32;
    let mut sb = SuperBlock::default();
    sb.set_inodes_count(inodes_count);
    sb.set_feature_compat(compat);
    sb.set_feature_incompat(incompat);
    sb.set_feature_ro_compat(ro_compat);
    sb.set_blocks_count(blocks_count);
    sb.set_r_blocks_count((blocks_count * opts.reserved_pct as u64) / 100);
    sb.set_first_data_block(first_data_block);
    sb.set_log_block_size(log_bsize);
    w32(&mut sb.raw, 0x1C, log_bsize);
    sb.set_blocks_per_group(bpg);
    sb.set_clusters_per_group(bpg);
    sb.set_inodes_per_group(ipg);
    sb.set_wtime(now);
    sb.set_max_mnt_count(-1);
    sb.set_magic(EXT2_SUPER_MAGIC);
    sb.set_state(EXT2_VALID_FS);
    sb.set_errors(EXT2_ERRORS_CONTINUE);
    sb.set_lastcheck(now);
    sb.set_creator_os(0);
    sb.set_rev_level(EXT2_DYNAMIC_REV);
    sb.set_first_ino(EXT2_GOOD_OLD_FIRST_INO);
    sb.set_inode_size(inode_size);
    sb.set_desc_size(desc_size as u16);
    sb.set_mkfs_time(now);
    sb.set_uuid(&uuid);
    sb.set_volume_name(&opts.label);
    if !opts.last_mounted.is_empty() {
        sb.set_last_mounted(&opts.last_mounted);
    }
    if (ro_compat & RO_COMPAT_EXTRA_ISIZE) != 0 && inode_size >= 256 {
        sb.set_min_extra_isize(32);
        sb.set_want_extra_isize(32);
    }
    if (ro_compat & RO_COMPAT_METADATA_CSUM) != 0 {
        sb.set_checksum_type(1);
    }

    let mut groups = Vec::with_capacity(gcount);
    let mut total_free_blocks = 0u64;
    for g in 0..gcount {
        let g_start = first_data_block as u64 + (g as u64) * (bpg as u64);
        let g_blocks = (blocks_count - g_start).min(bpg as u64) as usize;
        let has_sb = has_super_backup(g, sparse);
        let sb_gdt_blks = if has_sb { 1 + gdt_blocks } else { 0 };
        let bbm_blk = g_start + sb_gdt_blks as u64;
        let ibm_blk = bbm_blk + 1;
        let it_blk = ibm_blk + 1;
        let used = sb_gdt_blks + 2 + itable_blocks;
        if used >= g_blocks {
            return Err((28, b"Not enough space for group metadata".to_vec()));
        }
        let free_b = (g_blocks - used) as u32;
        total_free_blocks += free_b as u64;
        groups.push(GroupDesc {
            block_bitmap: bbm_blk,
            inode_bitmap: ibm_blk,
            inode_table: it_blk,
            free_blocks_count: free_b,
            free_inodes_count: ipg,
            used_dirs_count: 0,
            flags: BG_INODE_ZEROED,
            ..Default::default()
        });
    }
    sb.set_free_blocks_count(total_free_blocks);
    sb.set_free_inodes_count(inodes_count);

    let mut summary = Vec::new();
    if !opts.quiet {
        let label_s = String_lossy(&opts.label);
        summary.extend_from_slice(
            format!(
                "Creating filesystem with {blocks_count} {bsize}-byte blocks and {inodes_count} inodes\n\
                 Filesystem UUID: {}\n",
                String_lossy(&format_uuid(&uuid))
            )
            .as_bytes(),
        );
        if !label_s.is_empty() {
            summary.extend_from_slice(format!("Volume label: {label_s}\n").as_bytes());
        }
        summary.extend_from_slice(b"Superblock backups stored on blocks: \n\t");
        let mut first_bk = true;
        for g in 1..gcount {
            if has_super_backup(g, sparse) {
                if !first_bk {
                    summary.extend_from_slice(b", ");
                }
                first_bk = false;
                let blk = first_data_block as u64 + g as u64 * bpg as u64;
                summary.extend_from_slice(format!("{blk}").as_bytes());
            }
        }
        summary.push(b'\n');
    }

    if opts.dry_run {
        return Ok(summary);
    }

    // Zero boot block / first block and write metadata per group
    let zeros = vec![0u8; bsize];
    pwrite_exact(sys, fd, &zeros, 0).map_err(|e| (e, b"Write failed".to_vec()))?;

    for g in 0..gcount {
        let g_start = first_data_block as u64 + (g as u64) * (bpg as u64);
        let g_blocks = (blocks_count - g_start).min(bpg as u64) as usize;
        let has_sb = has_super_backup(g, sparse);
        let sb_gdt_blks = if has_sb { 1 + gdt_blocks } else { 0 };
        let used = sb_gdt_blks + 2 + itable_blocks;

        let mut bbm = vec![0u8; bsize];
        for i in 0..used {
            set_bit(&mut bbm, i);
        }
        set_bits_to_end(&mut bbm, g_blocks);
        pwrite_exact(sys, fd, &bbm, groups[g].block_bitmap * bsize as u64)
            .map_err(|e| (e, b"Write block bitmap failed".to_vec()))?;

        let mut ibm = vec![0u8; bsize];
        set_bits_to_end(&mut ibm, ipg as usize);
        pwrite_exact(sys, fd, &ibm, groups[g].inode_bitmap * bsize as u64)
            .map_err(|e| (e, b"Write inode bitmap failed".to_vec()))?;

        // Zero inode table
        for t in 0..itable_blocks {
            pwrite_exact(
                sys,
                fd,
                &zeros,
                (groups[g].inode_table + t as u64) * bsize as u64,
            )
            .map_err(|e| (e, b"Zero inode table failed".to_vec()))?;
        }
    }

    let mut fs = Ext2Fs {
        sys,
        fd,
        rw: true,
        dev_offset: 0,
        sb,
        groups,
        dirty_sb: true,
        dirty_gdt: true,
        is_image_file: false,
        image_block_bmaps: None,
        image_inode_bmaps: None,
        undo: None,
        bytes_written: 0,
        skip_gdt_csum_update: false,
        master_sb_only: false,
        mmp_cmp: None,
    };

    // Reserve inodes 1..first_ino
    let first_ino = fs.sb.first_ino();
    for ino in 1..first_ino {
        let _ = fs.mark_inode(ino, true);
    }

    // Initialize root directory (inode 2)
    let mut root_inode = Inode {
        mode: S_IFDIR | 0o755,
        size: bsize as u64,
        links_count: 2,
        atime: now,
        ctime: now,
        mtime: now,
        crtime: now,
        generation: 1,
        ..Default::default()
    };
    if fs.sb.has_incompat(INCOMPAT_EXTENTS) {
        root_inode.init_extent_root();
    }
    let root_blk = fs
        .inode_alloc_block_at(EXT2_ROOT_INO, &mut root_inode, 0, 0)
        .map_err(|e| (e, b"Alloc root dir failed".to_vec()))?;
    let root_data = fs.init_dir_block_data(EXT2_ROOT_INO, EXT2_ROOT_INO, root_inode.generation);
    fs.write_block(root_blk, &root_data)
        .map_err(|e| (e, b"Write root dir failed".to_vec()))?;
    fs.write_inode(EXT2_ROOT_INO, &root_inode)
        .map_err(|e| (e, b"Write root inode failed".to_vec()))?;
    fs.groups[0].used_dirs_count += 1;
    fs.dirty_gdt = true;

    // Create /lost+found
    let lpf_ino = fs
        .mkdir_entry(EXT2_ROOT_INO, b"lost+found", 0o700, 0, 0)
        .map_err(|e| (e, b"Create lost+found failed".to_vec()))?;
    fs.sb.set_lpf_ino(lpf_ino);

    // Create journal inode 8 if HAS_JOURNAL
    if fs.sb.has_compat(COMPAT_HAS_JOURNAL) {
        let jblks = opts.journal_blocks.unwrap_or_else(|| {
            let free = fs.sb.free_blocks_count();
            if free >= 4096 {
                1024
            } else {
                (free / 4).max(64).min(1024) as u32
            }
        });
        create_internal_journal(&mut fs, jblks)
            .map_err(|e| (e, b"Create journal failed".to_vec()))?;
    }

    // Copy -d root_dir if specified
    if let Some(ref root_dir) = opts.root_dir {
        populate_from_host_dir(&mut fs, root_dir, EXT2_ROOT_INO)
            .map_err(|e| (e, b"Copy root directory failed".to_vec()))?;
    }

    fs.flush()
        .map_err(|e| (e, b"Flush filesystem failed".to_vec()))?;
    Ok(summary)
}

pub fn midpoint_journal_group(fs: &Ext2Fs<'_>) -> usize {
    let ng = fs.groups.len();
    if ng <= 1 {
        return 0;
    }
    let mid_blk = fs
        .sb
        .blocks_count()
        .saturating_sub(fs.sb.first_data_block() as u64)
        / 2;
    let mut group = fs.group_of_block(mid_blk).unwrap_or(0);
    let log_flex = fs.sb.log_groups_per_flex();
    let start = if log_flex > 0 {
        let lf = 1usize << log_flex;
        if group > lf {
            group &= !(lf - 1);
            while group < ng && fs.groups[group].free_blocks_count == 0 {
                group += 1;
            }
            if group == ng {
                group = 0;
            }
            group
        } else {
            group.saturating_sub(1)
        }
    } else {
        group.saturating_sub(1)
    };
    let end = (group + 1).min(ng - 1);
    let mut best = start;
    for i in (start + 1)..=end {
        if fs.groups[i].free_blocks_count > fs.groups[best].free_blocks_count {
            best = i;
        }
    }
    best
}

pub fn create_internal_journal(fs: &mut Ext2Fs<'_>, jblks: u32) -> Result<(), i32> {
    if jblks < 16 {
        return Err(28);
    }
    if fs.read_inode(EXT2_JOURNAL_INO).is_ok_and(|iv| iv.blocks_512 > 0) {
        return Err(17);
    }
    let bsize = fs.block_size();
    let now = fs.sys.clock_realtime_sec().unwrap_or(0) as u32;
    let mut j_inode = Inode {
        mode: S_IFREG | 0o600,
        size: jblks as u64 * bsize as u64,
        links_count: 1,
        atime: now,
        ctime: now,
        mtime: now,
        crtime: now,
        generation: 1,
        ..Default::default()
    };
    if fs.sb.has_incompat(INCOMPAT_EXTENTS) {
        j_inode.init_extent_root();
    }
    fs.write_inode(EXT2_JOURNAL_INO, &j_inode)?;
    let goal_g = if fs.sb.has_incompat(INCOMPAT_EXTENTS) {
        midpoint_journal_group(fs)
    } else {
        0
    };
    let mut first_pblk = 0u64;
    let mut max_pblk = 0u64;
    for lblk in 0..jblks {
        let pblk = if !j_inode.uses_extents() {
            match fs.inode_alloc_block_at(EXT2_JOURNAL_INO, &mut j_inode, lblk as u64, goal_g) {
                Ok(p) => p,
                Err(e) => {
                    let _ = fs.write_inode(EXT2_JOURNAL_INO, &j_inode);
                    return Err(e);
                }
            }
        } else {
            let cr = fs.sb.cluster_ratio();
            let cmask = cr - 1;
            let spb = (bsize / 512) as u64;
            let implied = if cr > 1 {
                fs.map_cluster_block(&j_inode, lblk as u64).unwrap_or(0)
            } else {
                0
            };
            if implied != 0 {
                match fs.extent_insert(EXT2_JOURNAL_INO, &mut j_inode, lblk, implied) {
                    Ok(added) => {
                        j_inode.blocks_512 += added * cr * spb;
                        implied
                    }
                    Err(e) => {
                        let _ = fs.write_inode(EXT2_JOURNAL_INO, &j_inode);
                        return Err(e);
                    }
                }
            } else {
                let c_base = match fs.alloc_block(goal_g) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = fs.write_inode(EXT2_JOURNAL_INO, &j_inode);
                        return Err(e);
                    }
                };
                let pblk = if cr > 1 {
                    c_base + ((lblk as u64) & cmask)
                } else {
                    c_base
                };
                if let Err(e) =
                    fs.inode_map_block(EXT2_JOURNAL_INO, &mut j_inode, lblk as u64, pblk)
                {
                    let _ = fs.write_inode(EXT2_JOURNAL_INO, &j_inode);
                    return Err(e);
                }
                pblk
            }
        };
        if lblk == 0 {
            first_pblk = pblk;
        }
        max_pblk = max_pblk.max(pblk);
    }
    let mut jsb = vec![0u8; bsize];
    w32be(&mut jsb, 0x00, JBD2_MAGIC_NUMBER);
    w32be(&mut jsb, 0x04, JBD2_SUPERBLOCK_V2);
    w32be(&mut jsb, 0x08, 0);
    w32be(&mut jsb, 0x0C, bsize as u32);
    w32be(&mut jsb, 0x10, jblks);
    w32be(&mut jsb, 0x14, 1); // s_first
    w32be(&mut jsb, 0x18, 1); // s_sequence
    w32be(&mut jsb, 0x1C, 0); // s_start (clean)
    w32be(&mut jsb, 0x20, 0);
    w32be(&mut jsb, 0x24, 0);
    let jincompat = if max_pblk >= (1u64 << 32) { 2 } else { 0 };
    w32be(&mut jsb, 0x28, jincompat);
    w32be(&mut jsb, 0x2C, 0);
    let fsuuid = fs.sb.uuid();
    jsb[0x30..0x40].copy_from_slice(&fsuuid);
    w32be(&mut jsb, 0x40, 1); // s_nr_users
    fs.write_block(first_pblk, &jsb)?;
    fs.write_inode(EXT2_JOURNAL_INO, &j_inode)?;
    fs.mark_inode(EXT2_JOURNAL_INO, true)?;
    fs.sb.set_feature_compat(fs.sb.feature_compat() | COMPAT_HAS_JOURNAL);
    fs.sb.set_journal_inum(EXT2_JOURNAL_INO);
    fs.sb.raw[0xD0..0xE0].fill(0);
    fs.sb.set_jnl_backup_type(1);
    let mut jb = [0u32; 17];
    jb[..15].copy_from_slice(&j_inode.block);
    jb[15] = (j_inode.size >> 32) as u32;
    jb[16] = j_inode.size as u32;
    fs.sb.set_jnl_blocks(&jb);
    fs.dirty_sb = true;
    Ok(())
}

// ---- 5-Pass Fsck ----

#[derive(Clone, Default)]
pub struct FsckOpts {
    pub preen: bool,
    pub yes: bool,
    pub no: bool,
    pub force: bool,
    pub verbose: bool,
    pub show_verbose_stats: bool,
    pub optimize_dirs: bool,
    pub fixes_only: bool,
    pub convert_bmap: bool,
    pub pre_fixed: bool,
    pub was_changed_pre: bool,
    pub fs_valid_pre: Option<bool>,
    pub orig_valid_fs: Option<bool>,
    pub sb_specified: bool,
    pub stream_stdout: bool,
    pub journal_only: bool,
    pub ext_journal: Option<Vec<u8>>,
    pub recreate_journal: bool,
    pub invalid_resize_inode: bool,
    pub invalid_bitmaps_pre: bool,
    pub superblock: Option<u64>,
    pub blocksize: Option<usize>,
    pub pre_bytes_written: u64,
    pub prompt_yes_answers: i32,
    pub prompt_opt_yes: bool,
    pub device_name: Vec<u8>,
    pub display_name: Vec<u8>,
    pub prog_name: Vec<u8>,
    pub mmp_cmp: Option<Vec<u8>>,
}

pub fn fmt_unix_time(ts: u32) -> alloc::string::String {
    const WDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (ts / 86400) as i64;
    let rem = ts % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let wday = WDAYS[(days.rem_euclid(7)) as usize];
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + if m <= 2 { 1 } else { 0 };
    let mon = MONTHS[(m as usize).saturating_sub(1).min(11)];
    format!("{wday} {mon} {d:2} {hh:02}:{mm:02}:{ss:02} {yr:04}")
}

pub fn pr0_sb_corrupt_bytes() -> &'static [u8] {
    concat!(
        "\nThe superblock could not be read or does not describe a valid ext2/ext3/ext4\n",
        "filesystem.  If the device is valid and it really contains an ext2/ext3/ext4\n",
        "filesystem (and not swap or ufs or something else), then the superblock\n",
        "is corrupt, and you might try running e2fsck with an alternate superblock:\n",
        "    e2fsck -b 8193 <device>\n",
        " or\n",
        "    e2fsck -b 32768 <device>\n\n",
    )
    .as_bytes()
}

pub fn e2fsck_check_mmp(
    fs: &mut Ext2Fs<'_>,
    prog: &[u8],
    dev_name: &[u8],
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
) -> Result<(), i32> {
    if !fs.sb.has_incompat(INCOMPAT_MMP) {
        return Ok(());
    }
    let prog_s = String_lossy(prog);
    let dev_s = String_lossy(dev_name);
    let mmp_blk = fs.sb.mmp_block();
    if mmp_blk <= fs.sb.first_data_block() as u64 || mmp_blk >= fs.sb.blocks_count() {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            "Superblock has invalid MMP block.  ",
            Some(PromptKind::Clear),
            true,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && fs.rw {
            fs.sb.set_mmp_block(0);
            fs.dirty_sb = true;
            let _ = fs.flush();
            return Ok(());
        }
        return Err(8);
    }
    let buf = match fs.read_mmp_block(mmp_blk) {
        Ok(b) => b,
        Err(_) => {
            if !log.is_empty() && !prompt.stream_stdout {
                let _ = fs.sys.write_stdout(log);
                log.clear();
            }
            let _ = fs.sys.write_stderr(
                format!("{prog_s}: Attempt to read block from filesystem resulted in short read while reading MMP block\n")
                    .as_bytes(),
            );
            return Err(8);
        }
    };
    if let Err(kind) = fs.mmp_verify_buf(&buf) {
        let msg = if kind == 1 {
            "Superblock has invalid MMP magic.  "
        } else {
            "Superblock MMP block checksum does not match.  "
        };
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            msg,
            Some(PromptKind::Fix),
            true,
            true,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && fs.rw {
            let _ = fs.mmp_clear();
            return Ok(());
        }
        return if prompt.opt_no { Ok(()) } else { Err(8) };
    }
    let seq = r32(&buf, 0x04);
    if seq == EXT4_MMP_SEQ_CLEAN {
        return Ok(());
    }
    if seq == EXT4_MMP_SEQ_FSCK || seq > EXT4_MMP_SEQ_MAX {
        if !log.is_empty() && !prompt.stream_stdout {
            let _ = fs.sys.write_stdout(log);
            log.clear();
        }
        let reason = if seq == EXT4_MMP_SEQ_FSCK {
            "MMP: e2fsck being run"
        } else {
            "MMP: undergoing an unknown operation"
        };
        let _ = fs.sys.write_stderr(
            format!("{prog_s}: {reason} while checking MMP block\n").as_bytes(),
        );
        let magic = r32(&buf, 0x00);
        let time = r64(&buf, 0x08);
        let node_end = buf[0x10..0x50].iter().position(|&b| b == 0).unwrap_or(64);
        let bdev_end = buf[0x50..0x70].iter().position(|&b| b == 0).unwrap_or(32);
        let interval = r16(&buf, 0x70);
        let mut msg = format!(
            "MMP check failed: If you are sure the filesystem is not in use on any node, run:\n\
             'tune2fs -f -E clear_mmp {dev_s}'\n\
             MMP_block:\n\
             \x20   mmp_magic: 0x{magic:x}\n\
             \x20   mmp_check_interval: {interval}\n\
             \x20   mmp_sequence: {seq:08x}\n\
             \x20   mmp_update_date: {}\n\
             \x20   mmp_update_time: {time}\n\
             \x20   mmp_node_name: {}\n\
             \x20   mmp_device_name: {}\n",
            fmt_unix_time(time as u32),
            String_lossy(&buf[0x10..0x10 + node_end]),
            String_lossy(&buf[0x50..0x50 + bdev_end]),
        );
        prompt.emit(fs.sys, log, msg.as_bytes());
        msg.clear();
        return Err(8);
    }
    Ok(())
}

pub struct SuperCheckOutcome {
    pub abort: bool,
    pub invalid_bitmaps: bool,
    pub free_blocks: u64,
    pub free_inodes: u32,
    pub was_changed: bool,
}

pub fn e2fsck_check_super_block_and_gdt(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    sb_specified: bool,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
) -> SuperCheckOutcome {
    let mut out = SuperCheckOutcome {
        abort: false,
        invalid_bitmaps: false,
        free_blocks: 0,
        free_inodes: 0,
        was_changed: false,
    };
    let bsize = fs.block_size();
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let cr_bits = fs.sb.cluster_ratio_bits();
    let bpg = fs.sb.blocks_per_group() as u64;
    let cpg = fs.sb.clusters_per_group();
    let ipg = fs.sb.inodes_per_group();
    let inode_size = fs.sb.inode_size();
    let inodes_per_block = (bsize / inode_size.max(1)).max(1) as u64;
    let ipg_max = ((inodes_per_block * bpg.saturating_sub(4)) as u32)
        .min((8 * bsize) as u32);
    let ng = fs.groups.len();
    let flex_bg = fs.sb.has_incompat(INCOMPAT_FLEX_BG);
    let csum_flag = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM | RO_COMPAT_GDT_CSUM);
    let backup_sb_hint = fdb + bpg;
    prompt.reloc_hint_sb = backup_sb_hint;
    if sb_specified {
        prompt.latched.insert(LatchId::Reloc, None);
    }

    let mut corrupt_field: Option<(&'static str, u64)> = None;
    if fs.sb.inodes_count() == 0 {
        corrupt_field = Some(("inodes_count", 0));
    } else if blocks_count == 0 {
        corrupt_field = Some(("blocks_count", 0));
    } else if fdb >= blocks_count {
        corrupt_field = Some(("first_data_block", fdb));
    } else if cpg < 8 {
        corrupt_field = Some(("clusters_per_group", cpg as u64));
    } else if bpg < 8 {
        corrupt_field = Some(("blocks_per_group", bpg));
    } else if ipg < inodes_per_block as u32 || ipg > ipg_max {
        corrupt_field = Some(("inodes_per_group", ipg as u64));
    } else if fs.sb.r_blocks_count() > blocks_count / 2 {
        corrupt_field = Some(("r_blocks_count", fs.sb.r_blocks_count()));
    } else if (fs.sb.reserved_gdt_blocks() as usize) > bsize / 4 {
        corrupt_field = Some(("reserved_gdt_blocks", fs.sb.reserved_gdt_blocks() as u64));
    }
    if let Some((name, val)) = corrupt_field {
        prompt.emit(
            fs.sys,
            log,
            format!("Corruption found in superblock.  ({name} = {val}).\n").as_bytes(),
        );
        prompt.emit(fs.sys, log, pr0_sb_corrupt_bytes());
        out.abort = true;
        return out;
    }

    let should_inos = (ipg as u64) * (ng as u64);
    if should_inos > u32::MAX as u64 {
        prompt.emit(
            fs.sys,
            log,
            format!("Superblock would have too many inodes ({should_inos}).\n").as_bytes(),
        );
        prompt.emit(fs.sys, log, pr0_sb_corrupt_bytes());
        out.abort = true;
        return out;
    }
    if fs.sb.inodes_count() as u64 != should_inos {
        let cur = fs.sb.inodes_count();
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            &format!("Inode count in superblock is {cur}, should be {should_inos}.\n"),
            Some(PromptKind::Fix),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && fs.rw {
            fs.sb.set_inodes_count(should_inos as u32);
            fs.dirty_sb = true;
            out.was_changed = true;
        } else {
            prompt.emit(
                fs.sys,
                log,
                format!("Corruption found in superblock.  (inodes_count = {cur}).\n").as_bytes(),
            );
            prompt.emit(fs.sys, log, pr0_sb_corrupt_bytes());
            out.abort = true;
            return out;
        }
    }

    if (cpg << cr_bits) as u64 != bpg {
        let should_bpg = (cpg << cr_bits) as u64;
        prompt.emit(
            fs.sys,
            log,
            format!("Corruption found in superblock.  (block_size = {should_bpg}).\n").as_bytes(),
        );
        prompt.emit(fs.sys, log, pr0_sb_corrupt_bytes());
        out.abort = true;
        return out;
    }

    if let Ok(phys_bytes) = device_size_bytes(fs.sys, fs.fd) {
        let phys_blocks = phys_bytes / (bsize as u64);
        if phys_blocks > 0 && phys_blocks < blocks_count {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!(
                    "The filesystem size (according to the superblock) is {blocks_count} blocks\n\
                     The physical size of the device is {phys_blocks} blocks\n\
                     Either the superblock or the partition table is likely to be corrupt!\n"
                ),
                Some(PromptKind::Abort),
                false,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans {
                out.abort = true;
                return out;
            }
        }
    }

    let expected_fdb = if fs.sb.log_block_size() == 0 && cr_bits == 0 {
        1u64
    } else {
        0u64
    };
    if fdb != expected_fdb {
        prompt.emit(
            fs.sys,
            log,
            format!("Superblock first_data_block = {fdb}, should have been {expected_fdb}\n")
                .as_bytes(),
        );
        prompt.emit(fs.sys, log, pr0_sb_corrupt_bytes());
        out.abort = true;
        return out;
    }

    if inode_size > 128 {
        let min_e = 4usize;
        let max_e = inode_size - 128;
        let def_extra = 32u16;
        let min_x = fs.sb.min_extra_isize();
        if min_x != 0
            && ((min_x as usize) < min_e || (min_x as usize) > max_e || (min_x & 3) != 0)
        {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!("Bad required extra isize in superblock ({min_x}).  "),
                Some(PromptKind::Fix),
                false,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.sb.set_min_extra_isize(def_extra);
                fs.dirty_sb = true;
                out.was_changed = true;
            }
        }
        let want_x = fs.sb.want_extra_isize();
        if want_x != 0
            && ((want_x as usize) < min_e || (want_x as usize) > max_e || (want_x & 3) != 0)
        {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!("Bad desired extra isize in superblock ({want_x}).  "),
                Some(PromptKind::Fix),
                false,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.sb.set_want_extra_isize(def_extra);
                fs.dirty_sb = true;
                out.was_changed = true;
            }
        }
    }

    if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && fs.sb.has_ro_compat(RO_COMPAT_GDT_CSUM) {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            "Superblock metadata_csum supersedes uninit_bg; both feature bits cannot be set simultaneously.",
            Some(PromptKind::Fix),
            true,
            true,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && fs.rw {
            let rc = fs.sb.feature_ro_compat() & !RO_COMPAT_GDT_CSUM;
            fs.sb.set_feature_ro_compat(rc);
            fs.dirty_sb = true;
            out.was_changed = true;
            for g in 0..ng {
                fs.groups[g].update_checksum(&fs.sb, g as u32);
            }
            fs.dirty_gdt = true;
        }
    }
    if !fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && fs.sb.has_incompat(INCOMPAT_CSUM_SEED) {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            "Superblock metadata_csum_seed is not necessary without metadata_csum.",
            Some(PromptKind::Fix),
            true,
            true,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && fs.rw {
            let inc = fs.sb.feature_incompat() & !INCOMPAT_CSUM_SEED;
            fs.sb.set_feature_incompat(inc);
            fs.sb.set_csum_seed(0);
            fs.dirty_sb = true;
            out.was_changed = true;
        }
    }
    if fs.sb.has_incompat(INCOMPAT_64BIT) && !fs.sb.has_incompat(INCOMPAT_EXTENTS) {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            "Superblock 64bit filesystem needs extents to access the whole disk.  ",
            Some(PromptKind::Fix),
            true,
            true,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && fs.rw {
            let inc = fs.sb.feature_incompat() | INCOMPAT_EXTENTS;
            fs.sb.set_feature_incompat(inc);
            fs.dirty_sb = true;
            out.was_changed = true;
        }
    }
    let gdt_blks = fs.sb.gdt_blocks() as u32;
    if fs.sb.has_incompat(INCOMPAT_META_BG) && fs.sb.first_meta_bg() > gdt_blks {
        let val = fs.sb.first_meta_bg();
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            &format!("First_meta_bg is too big.  ({val}, max value {gdt_blks}).  "),
            Some(PromptKind::Clear),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && fs.rw {
            let inc = fs.sb.feature_incompat() & !INCOMPAT_META_BG;
            fs.sb.set_feature_incompat(inc);
            fs.sb.set_first_meta_bg(0);
            fs.dirty_sb = true;
            out.was_changed = true;
        }
    }

    let inode_blocks_per_group = ((ipg as usize * inode_size) + bsize - 1) / bsize;
    let mut sum_free_clusters = 0u64;
    let mut sum_free_inodes = 0u32;
    for g in 0..ng {
        let (first_blk, last_blk) = if flex_bg {
            (fdb, blocks_count - 1)
        } else {
            let fs_blk = fdb + (g as u64) * bpg;
            let ls_blk = (fs_blk + bpg - 1).min(blocks_count - 1);
            (fs_blk, ls_blk)
        };
        let bb = fs.groups[g].block_bitmap;
        if bb < first_blk || bb > last_blk {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!("Block bitmap for group {g} is not in group.  (block {bb})\n"),
                Some(PromptKind::Relocate),
                false,
                false,
                false,
                Some(LatchId::Reloc),
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.groups[g].block_bitmap = 0;
                fs.dirty_gdt = true;
                out.was_changed = true;
            }
        }
        if fs.groups[g].block_bitmap == 0 {
            out.invalid_bitmaps = true;
        }

        let ib = fs.groups[g].inode_bitmap;
        if ib < first_blk || ib > last_blk {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!("Inode bitmap for group {g} is not in group.  (block {ib})\n"),
                Some(PromptKind::Relocate),
                false,
                false,
                false,
                Some(LatchId::Reloc),
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.groups[g].inode_bitmap = 0;
                fs.dirty_gdt = true;
                out.was_changed = true;
            }
        }
        if fs.groups[g].inode_bitmap == 0 {
            out.invalid_bitmaps = true;
        }

        let it = fs.groups[g].inode_table;
        if it < first_blk || it.saturating_add(inode_blocks_per_group as u64 - 1) > last_blk {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!(
                    "Inode table for group {g} is not in group.  (block {it})\n\
                     WARNING: SEVERE DATA LOSS POSSIBLE.\n"
                ),
                Some(PromptKind::Relocate),
                false,
                false,
                false,
                Some(LatchId::Reloc),
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.groups[g].inode_table = 0;
                fs.dirty_gdt = true;
                out.was_changed = true;
            }
        }
        if fs.groups[g].inode_table == 0 {
            out.invalid_bitmaps = true;
        }

        sum_free_clusters += fs.groups[g].free_blocks_count as u64;
        sum_free_inodes += fs.groups[g].free_inodes_count;

        if fs.groups[g].free_blocks_count > bpg as u32
            || fs.groups[g].free_inodes_count > ipg
            || fs.groups[g].used_dirs_count > ipg
        {
            *fs_valid = false;
        }

        let mut should_be = false;
        if csum_flag {
            let mut chk = fs.groups[g].clone();
            chk.update_checksum(&fs.sb, g as u32);
            if chk.checksum != fs.groups[g].checksum {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!(
                        "Group descriptor {g} checksum is 0x{:04x}, should be 0x{:04x}.  ",
                        fs.groups[g].checksum, chk.checksum
                    ),
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    Some(LatchId::BgChecksum),
                    fs_valid,
                    problems_fixed,
                );
                if ans && fs.rw {
                    fs.groups[g].flags &= !(BG_BLOCK_UNINIT | BG_INODE_UNINIT);
                    fs.groups[g].itable_unused = 0;
                    should_be = true;
                }
                *fs_valid = false;
            }
        }

        if !csum_flag
            && ((fs.groups[g].flags & (BG_BLOCK_UNINIT | BG_INODE_UNINIT)) != 0
                || fs.groups[g].itable_unused != 0)
        {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!("Group descriptor {g} marked uninitialized without feature set.\n"),
                Some(PromptKind::Fix),
                true,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.groups[g].flags &= !(BG_BLOCK_UNINIT | BG_INODE_UNINIT);
                fs.groups[g].itable_unused = 0;
                should_be = true;
            }
            *fs_valid = false;
        }

        if g + 1 == ng && (fs.groups[g].flags & BG_BLOCK_UNINIT) != 0 {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                "Last group block bitmap uninitialized.  ",
                Some(PromptKind::Fix),
                true,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.groups[g].flags &= !BG_BLOCK_UNINIT;
                should_be = true;
            }
            *fs_valid = false;
        }

        if csum_flag
            && (fs.groups[g].itable_unused > fs.groups[g].free_inodes_count
                || fs.groups[g].itable_unused > ipg)
        {
            let iu = fs.groups[g].itable_unused;
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!("Group descriptor {g} has invalid unused inodes count {iu}.  "),
                Some(PromptKind::Fix),
                true,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.groups[g].itable_unused = 0;
                should_be = true;
            }
            *fs_valid = false;
        }

        if should_be && fs.rw {
            fs.groups[g].update_checksum(&fs.sb, g as u32);
            fs.dirty_gdt = true;
        }
    }

    out.free_blocks = sum_free_clusters << cr_bits;
    out.free_inodes = sum_free_inodes;
    if fs.sb.free_blocks_count() > blocks_count || fs.sb.free_inodes_count() > fs.sb.inodes_count()
    {
        *fs_valid = false;
    }

    if out.invalid_bitmaps && fs.rw {
        let st = fs.sb.state() & !EXT2_VALID_FS;
        fs.sb.set_state(st);
        fs.dirty_sb = true;
        out.was_changed = true;
    }

    if fs.rw && fs.sb.uuid() == [0u8; 16] && !fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
        let mut u = fs.sb.uuid();
        // Deterministic PRNG seeded from monotonic/realtime clock when UUID is missing
        let seed_t = (e2fsck_now_sec(fs.sys) as u64) ^ 0x9E37_79B9_7F4A_7C15;
        let a = seed_t.wrapping_mul(6364136223846793005).wrapping_add(1);
        let b = a.wrapping_mul(6364136223846793005).wrapping_add(1);
        u[..8].copy_from_slice(&a.to_le_bytes());
        u[8..16].copy_from_slice(&b.to_le_bytes());
        u[6] = (u[6] & 0x0F) | 0x40;
        u[8] = (u[8] & 0x3F) | 0x80;
        fs.sb.set_uuid(&u);
        fs.dirty_sb = true;
        fs.master_sb_only = false;
        prompt.fix_problem(
            fs.sys,
            log,
            "Filesystem did not have a UUID; generating one.\n\n",
            None,
            true,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
    }

    if fs.rw && r32(&fs.sb.raw, 0x48) == EXT2_OS_HURD && fs.sb.has_incompat(INCOMPAT_FILETYPE) {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            "The Hurd does not support the filetype feature.\n",
            Some(PromptKind::Clear),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans {
            let inc = fs.sb.feature_incompat() & !INCOMPAT_FILETYPE;
            fs.sb.set_feature_incompat(inc);
            fs.dirty_sb = true;
            fs.master_sb_only = false;
            out.was_changed = true;
        }
    }

    if fs.rw
        && fs.sb.rev_level() == EXT2_GOOD_OLD_REV
        && (fs.sb.feature_compat() != 0
            || fs.sb.feature_ro_compat() != 0
            || fs.sb.feature_incompat() != 0)
    {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            "Filesystem has feature flag(s) set, but is a revision 0 filesystem.  ",
            Some(PromptKind::Fix),
            true,
            true,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans {
            fs.sb.set_rev_level(1);
            fs.sb.set_first_ino(EXT2_GOOD_OLD_FIRST_INO);
            w16(&mut fs.sb.raw, 0x58, 128);
            fs.dirty_sb = true;
            fs.master_sb_only = false;
            out.was_changed = true;
        }
    }

    if fs.rw && e2fsck_release_orphan_inodes(fs, prompt, log, &mut out.was_changed) {
        let st = fs.sb.state() & !EXT2_VALID_FS;
        fs.sb.set_state(st);
        fs.dirty_sb = true;
        out.was_changed = true;
        *fs_valid = false;
    }

    // Recompute GDT-derived free counts after orphan cleanup so check_if_skip
    // detects stale superblock counts matching unix.c:432-450.
    let post_free_clusters: u64 = fs.groups.iter().map(|g| g.free_blocks_count as u64).sum();
    let post_free_inodes: u32 = fs.groups.iter().map(|g| g.free_inodes_count).sum();
    out.free_blocks = post_free_clusters << cr_bits;
    out.free_inodes = post_free_inodes;

    if fs.rw
        && fs.sb.has_compat(COMPAT_DIR_INDEX)
        && (fs.sb.flags() & (EXT2_FLAGS_SIGNED_HASH | EXT2_FLAGS_UNSIGNED_HASH)) == 0
    {
        prompt.fix_problem(
            fs.sys,
            log,
            "Adding dirhash hint to filesystem.\n\n",
            None,
            true,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        let fl = fs.sb.flags() | EXT2_FLAGS_UNSIGNED_HASH;
        fs.sb.set_flags(fl);
        fs.dirty_sb = true;
        out.was_changed = true;
    }

    let max_ino = fs.sb.inodes_count();
    for (qname, qino, which) in [
        ("user", fs.sb.usr_quota_inum(), 0u8),
        ("group", fs.sb.grp_quota_inum(), 1u8),
        ("project", fs.sb.prj_quota_inum(), 2u8),
    ] {
        if qino != 0
            && (qino == EXT2_BAD_INO
                || qino == EXT2_ROOT_INO
                || qino == 5
                || qino == 6
                || qino == EXT2_RESIZE_INO
                || qino == EXT2_JOURNAL_INO
                || qino == 9
                || qino == 10
                || qino > max_ino)
        {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!("Invalid {qname} quota inode {qino}.  "),
                Some(PromptKind::Fix),
                false,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                match which {
                    0 => fs.sb.set_usr_quota_inum(0),
                    1 => fs.sb.set_grp_quota_inum(0),
                    _ => fs.sb.set_prj_quota_inum(0),
                }
                fs.dirty_sb = true;
                out.was_changed = true;
            }
        }
    }

    out
}

pub fn e2fsck_check_resize_inode(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    was_changed: &mut bool,
) -> bool {
    if fs.sb.has_compat(COMPAT_RESIZE_INODE) && fs.sb.has_incompat(INCOMPAT_META_BG) {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            "Resize_inode and meta_bg features are enabled. Those features are\nnot compatible. Resize inode should be disabled.  ",
            Some(PromptKind::Fix),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && fs.rw {
            let c = fs.sb.feature_compat() & !COMPAT_RESIZE_INODE;
            fs.sb.set_feature_compat(c);
            fs.sb.set_reserved_gdt_blocks(0);
            fs.dirty_sb = true;
            *was_changed = true;
        }
    }

    if !fs.sb.has_compat(COMPAT_RESIZE_INODE) {
        if fs.sb.reserved_gdt_blocks() != 0 {
            let n = fs.sb.reserved_gdt_blocks();
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!(
                    "Filesystem does not have resize_inode enabled, but s_reserved_gdt_blocks\n\
                     is {n}; should be zero.  "
                ),
                Some(PromptKind::Fix),
                false,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans && fs.rw {
                fs.sb.set_reserved_gdt_blocks(0);
                fs.dirty_sb = true;
                *was_changed = true;
            }
        }
        if let Ok(iv) = fs.read_inode(EXT2_RESIZE_INO) {
            if iv.block.iter().any(|&b| b != 0) {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    "Resize_inode not enabled, but the resize inode is non-zero.  ",
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans && fs.rw {
                    let _ = fs.write_inode(EXT2_RESIZE_INO, &Inode::default());
                    *was_changed = true;
                }
            }
        }
        return false;
    }

    let mut invalid = false;
    let Ok(r_iv) = fs.read_inode(EXT2_RESIZE_INO) else {
        return true;
    };
    let dblk = r_iv.block[13] as u64;
    let non_dind = (0..15).any(|k| k != 13 && r_iv.block[k] != 0);
    if non_dind
        || dblk == 0
        || r_iv.dtime != 0
        || r_iv.links_count == 0
        || (r_iv.mode & S_IFMT) != S_IFREG
        || dblk < fs.sb.first_data_block() as u64
        || dblk >= fs.sb.blocks_count()
    {
        invalid = true;
    } else {
        let bsize = fs.block_size();
        let apb = bsize / 4;
        let gdt_blks = fs.sb.gdt_blocks();
        let rsv_gdt = fs.sb.reserved_gdt_blocks() as usize;
        let mut sb_blk = fs.sb.first_data_block() as u64;
        if bsize == 1024 && sb_blk == 0 {
            sb_blk = 1;
        }
        let mut dind_buf = vec![0u8; bsize];
        if fs.read_block(dblk, &mut dind_buf).is_err() {
            invalid = true;
        } else {
            let bpg = fs.sb.blocks_per_group() as u64;
            let ng = fs.groups.len();
            let mut ind_buf = vec![0u8; bsize];
            for idx in 0..(rsv_gdt / 4) {
                let gdt_off = (gdt_blks + idx) % apb;
                let pblk = sb_blk + 1 + gdt_blks as u64 + idx as u64;
                if r32(&dind_buf, gdt_off * 4) as u64 != pblk
                    || fs.read_block(pblk, &mut ind_buf).is_err()
                {
                    invalid = true;
                    break;
                }
                let mut ind_off = 0usize;
                for grp in 1..ng {
                    if !fs.sb.bg_has_super(grp) {
                        continue;
                    }
                    let expect = pblk + (grp as u64) * bpg;
                    if r32(&ind_buf, ind_off * 4) as u64 != expect {
                        invalid = true;
                        break;
                    }
                    ind_off += 1;
                }
                if invalid {
                    break;
                }
            }
        }
    }

    if invalid {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            "Resize inode not valid.  ",
            Some(PromptKind::Recreate),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        let recreated = ans && fs.rw;
        if recreated {
            let _ = fs.write_inode(EXT2_RESIZE_INO, &Inode::default());
            *was_changed = true;
        }
        if fs.rw {
            let st = fs.sb.state() & !EXT2_VALID_FS;
            fs.sb.set_state(st);
            fs.dirty_sb = true;
            *was_changed = true;
        }
        return recreated;
    }
    false
}

/// Pass 0 superblock + GDT validation (`e2fsck/super.c:check_super_block`, `check_resize_inode`, `release_orphan_inodes`).
pub fn e2fsck_release_orphan_inodes(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    was_changed: &mut bool,
) -> bool {
    let head = fs.sb.last_orphan();
    let orphan_present = fs.sb.has_ro_compat(RO_COMPAT_ORPHAN_PRESENT);
    if head == 0 && !orphan_present {
        return false;
    }
    fs.sb.set_last_orphan(0);
    fs.dirty_sb = true;
    *was_changed = true;

    if (fs.sb.state() & EXT2_ERROR_FS) != 0 {
        return false;
    }

    let first_ino = fs.sb.first_ino();
    let inodes_count = fs.sb.inodes_count();
    let bsize = fs.block_size();
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let cr_bits = fs.sb.cluster_ratio_bits();
    let spb = (bsize / 512) as u64;
    let has_quota = fs.sb.has_ro_compat(RO_COMPAT_QUOTA);
    let usr_q = fs.sb.usr_quota_inum();
    let grp_q = fs.sb.grp_quota_inum();
    let prj_q = if fs.sb.has_ro_compat(RO_COMPAT_PROJECT) { fs.sb.prj_quota_inum() } else { 0 };

    if head != 0 && (head < first_ino || head > inodes_count) {
        prompt.emit(
            fs.sys,
            log,
            format!("Illegal inode {head} in orphaned inode list.\n").as_bytes(),
        );
        return true;
    }

    let mut visited: BTreeSet<u32> = BTreeSet::new();
    let mut release_one = |fs: &mut Ext2Fs<'_>, ino: u32, is_chain: bool| -> Result<u32, bool> {
        if ino < first_ino || ino > inodes_count || !visited.insert(ino) {
            prompt.emit(
                fs.sys,
                log,
                format!("Illegal inode {ino} in orphaned inode list.\n").as_bytes(),
            );
            return Err(true);
        }
        let Ok(mut iv) = fs.read_inode(ino) else {
            return Err(true);
        };
        let next_ino = if is_chain { iv.dtime } else { 0 };
        if is_chain && next_ino != 0 && (next_ino < first_ino || next_ino > inodes_count) {
            prompt.emit(
                fs.sys,
                log,
                format!("Illegal inode {next_ino} in orphaned inode list.\n").as_bytes(),
            );
            return Err(true);
        }

        // Validate blocks before modifying (matching super.c:release_orphan_inode)
        if let Ok((exts, metas)) = fs.collect_inode_blocks(&iv) {
            for m in &metas {
                if *m < fdb || *m >= blocks_count {
                    prompt.emit(
                        fs.sys,
                        log,
                        format!("Illegal block number {m} in orphaned inode {ino}.\n").as_bytes(),
                    );
                    return Err(true);
                }
            }
            for ex in &exts {
                let len = ex.actual_len() as u64;
                if ex.ee_start < fdb || ex.ee_start.saturating_add(len) > blocks_count {
                    prompt.emit(
                        fs.sys,
                        log,
                        format!("Illegal block number {} in orphaned inode {ino}.\n", ex.ee_start)
                            .as_bytes(),
                    );
                    return Err(true);
                }
            }
        }

        let verb = if iv.links_count > 0 { "Truncating" } else { "Clearing" };
        let mut line = Vec::new();
        if prompt.opt_preen && !prompt.preen_label.is_empty() {
            line.extend_from_slice(&prompt.preen_label);
            line.extend_from_slice(b": ");
        }
        line.extend_from_slice(
            format!(
                "{verb} orphaned inode {ino} (uid={}, gid={}, mode=0{:o}, size={})\n",
                iv.uid, iv.gid, iv.mode, iv.size
            )
            .as_bytes(),
        );
        prompt.emit(fs.sys, log, &line);

        let mut freed_clusters = 0u64;
        let is_clear = iv.links_count == 0;
        if is_clear {
            // Check already cleared blocks or free all blocks/clusters + EA + inode
            let mut freed_set: BTreeSet<u64> = BTreeSet::new();
            if let Ok((exts, metas)) = fs.collect_inode_blocks(&iv) {
                for ex in exts {
                    for k in 0..ex.actual_len() as u64 {
                        let pb = ex.ee_start + k;
                        let lblk = ex.ee_block as u64 + k;
                        let cl = (pb - fdb) >> cr_bits;
                        if freed_set.insert(cl) {
                            let was = fs.test_block_used(pb).unwrap_or(true);
                            let _ = fs.mark_block(pb, false);
                            if !was {
                                prompt.emit(
                                    fs.sys,
                                    log,
                                    format!("Already cleared block #{lblk} ({pb}) found in orphaned inode {ino}.\n")
                                        .as_bytes(),
                                );
                                return Err(true);
                            }
                            freed_clusters += 1;
                        }
                    }
                }
                for m in metas {
                    let cl = (m - fdb) >> cr_bits;
                    if freed_set.insert(cl) {
                        let _ = fs.mark_block(m, false);
                        freed_clusters += 1;
                    }
                }
            }
            if iv.file_acl != 0 && iv.file_acl >= fdb && iv.file_acl < blocks_count {
                let ea_blk = iv.file_acl;
                let mut eabuf = vec![0u8; bsize];
                if fs.read_block(ea_blk, &mut eabuf).is_ok() && r32(&eabuf, 0) == EXT2_EXT_ATTR_MAGIC {
                    let rc = r32(&eabuf, 4).saturating_sub(1);
                    w32(&mut eabuf, 4, rc);
                    if rc == 0 {
                        let cl = (ea_blk - fdb) >> cr_bits;
                        if freed_set.insert(cl) {
                            let _ = fs.mark_block(ea_blk, false);
                            freed_clusters += 1;
                        }
                    } else {
                        let _ = fs.write_block(ea_blk, &eabuf);
                    }
                }
                iv.file_acl = 0;
            }
            if fs.test_inode_used(ino).unwrap_or(false) {
                let _ = fs.mark_inode(ino, false);
                if iv.is_dir() {
                    if let Some((g, _)) = fs.group_of_inode(ino) {
                        fs.groups[g].used_dirs_count = fs.groups[g].used_dirs_count.saturating_sub(1);
                        fs.dirty_gdt = true;
                    }
                }
            }
            if has_quota {
                let space_sub = -((freed_clusters * (1u64 << cr_bits) * (bsize as u64)) as i64);
                for &qino in &[usr_q, grp_q, prj_q] {
                    if qino != 0 {
                        let id = if qino == usr_q { iv.uid } else if qino == grp_q { iv.gid } else { iv.projid };
                        let _ = fs.quota_adjust_inode(qino, id, space_sub, -1);
                    }
                }
            }
            let now = e2fsck_now_sec(fs.sys);
            iv.dtime = now;
            iv.links_count = 0;
            iv.blocks_512 = 0;
            iv.block = [0u32; 15];
            let _ = fs.write_inode(ino, &iv);
        } else {
            // Truncate file down to iv.size (links_count > 0)
            let keep_blks = iv.size.div_ceil(bsize as u64);
            let rem_tail = (iv.size % (bsize as u64)) as usize;
            if rem_tail != 0 && keep_blks > 0 {
                if let Ok(pblk) = fs.inode_bmap(&iv, keep_blks - 1) {
                    if pblk >= fdb && pblk < blocks_count {
                        let mut bbuf = vec![0u8; bsize];
                        if fs.read_block(pblk, &mut bbuf).is_ok() {
                            bbuf[rem_tail..].fill(0);
                            let _ = fs.write_block(pblk, &bbuf);
                        }
                    }
                }
            }
            if let Ok((exts, old_metas)) = fs.collect_inode_blocks(&iv) {
                let mut keep_clusters: BTreeSet<u64> = BTreeSet::new();
                let mut free_candidates: Vec<u64> = Vec::new();
                for ex in &exts {
                    let len = ex.actual_len() as u64;
                    for k in 0..len {
                        let lblk = ex.ee_block as u64 + k;
                        let pblk = ex.ee_start + k;
                        let cl = (pblk - fdb) >> cr_bits;
                        if lblk < keep_blks {
                            keep_clusters.insert(cl);
                        } else {
                            free_candidates.push(pblk);
                        }
                    }
                }
                let mut freed_cset: BTreeSet<u64> = BTreeSet::new();
                for pblk in free_candidates {
                    let cl = (pblk - fdb) >> cr_bits;
                    if !keep_clusters.contains(&cl) && freed_cset.insert(cl) {
                        let _ = fs.mark_block(pblk, false);
                        freed_clusters += 1;
                    }
                }
                if iv.uses_extents() {
                    if let Ok(_tree) = ExtentNode::load(fs, &iv) {
                        let mut new_leaves = Vec::new();
                        for mut lf in exts {
                            if (lf.ee_block as u64) >= keep_blks {
                                continue;
                            }
                            let max_len = (keep_blks - lf.ee_block as u64) as u32;
                            if lf.actual_len() > max_len {
                                let uninit = lf.is_uninit();
                                lf.ee_len = max_len as u16 + if uninit { 0x8000 } else { 0 };
                            }
                            new_leaves.push(lf);
                        }
                        for m in &old_metas {
                            let cl = (*m - fdb) >> cr_bits;
                            if freed_cset.insert(cl) {
                                let _ = fs.mark_block(*m, false);
                                freed_clusters += 1;
                            }
                        }
                        let save_ea = iv.file_acl;
                        iv.init_extent_root();
                        iv.file_acl = save_ea;
                        iv.blocks_512 = iv.blocks_512.saturating_sub(freed_clusters * (1u64 << cr_bits) * spb);
                        if let Ok(mut nt) = ExtentNode::load(fs, &iv) {
                            for lf in new_leaves {
                                let _ = nt.insert_leaf(fs, ino, &mut iv, lf);
                            }
                            let _ = nt.save(fs, ino, &mut iv);
                        }
                    }
                } else {
                    // Indirect truncate at keep_blks: clear entries >= keep_blks & empty indirect blocks
                    let apb = bsize / 4;
                    fn trim_rec(
                        fs: &mut Ext2Fs<'_>,
                        blk: u64,
                        base: u64,
                        keep: u64,
                        level: u8,
                        apb: usize,
                        bsize: usize,
                        fdb: u64,
                        cr_bits: u32,
                        keep_c: &BTreeSet<u64>,
                        freed_c: &mut BTreeSet<u64>,
                        freed_clusters: &mut u64,
                    ) -> bool {
                        if blk == 0 {
                            return true;
                        }
                        let mut buf = vec![0u8; bsize];
                        if fs.read_block(blk, &mut buf).is_err() {
                            return false;
                        }
                        let step = match level {
                            1 => 1u64,
                            2 => apb as u64,
                            _ => (apb * apb) as u64,
                        };
                        let mut dirty = false;
                        let mut any = false;
                        for i in 0..apb {
                            let child = r32(&buf, i * 4) as u64;
                            if child == 0 {
                                continue;
                            }
                            let sub_base = base + (i as u64) * step;
                            if level == 1 {
                                if sub_base >= keep {
                                    w32(&mut buf, i * 4, 0);
                                    dirty = true;
                                } else {
                                    any = true;
                                }
                            } else if sub_base >= keep
                                || trim_rec(fs, child, sub_base, keep, level - 1, apb, bsize, fdb, cr_bits, keep_c, freed_c, freed_clusters)
                            {
                                let cl = (child - fdb) >> cr_bits;
                                if !keep_c.contains(&cl) && freed_c.insert(cl) {
                                    let _ = fs.mark_block(child, false);
                                    *freed_clusters += 1;
                                }
                                w32(&mut buf, i * 4, 0);
                                dirty = true;
                            } else {
                                any = true;
                            }
                        }
                        if any && dirty {
                            let _ = fs.write_block(blk, &buf);
                        }
                        !any
                    }
                    for i in 0..12 {
                        if (i as u64) >= keep_blks {
                            iv.block[i] = 0;
                        }
                    }
                    let b1 = 12u64;
                    if iv.block[12] != 0
                        && (keep_blks <= b1
                            || trim_rec(
                                fs,
                                iv.block[12] as u64,
                                b1,
                                keep_blks,
                                1,
                                apb,
                                bsize,
                                fdb,
                                cr_bits,
                                &keep_clusters,
                                &mut freed_cset,
                                &mut freed_clusters,
                            ))
                    {
                        let pb = iv.block[12] as u64;
                        let cl = (pb - fdb) >> cr_bits;
                        if !keep_clusters.contains(&cl) && freed_cset.insert(cl) {
                            let _ = fs.mark_block(pb, false);
                            freed_clusters += 1;
                        }
                        iv.block[12] = 0;
                    }
                    let b2 = b1 + apb as u64;
                    if iv.block[13] != 0
                        && (keep_blks <= b2
                            || trim_rec(
                                fs,
                                iv.block[13] as u64,
                                b2,
                                keep_blks,
                                2,
                                apb,
                                bsize,
                                fdb,
                                cr_bits,
                                &keep_clusters,
                                &mut freed_cset,
                                &mut freed_clusters,
                            ))
                    {
                        let pb = iv.block[13] as u64;
                        let cl = (pb - fdb) >> cr_bits;
                        if !keep_clusters.contains(&cl) && freed_cset.insert(cl) {
                            let _ = fs.mark_block(pb, false);
                            freed_clusters += 1;
                        }
                        iv.block[13] = 0;
                    }
                    let b3 = b2 + (apb * apb) as u64;
                    if iv.block[14] != 0
                        && (keep_blks <= b3
                            || trim_rec(
                                fs,
                                iv.block[14] as u64,
                                b3,
                                keep_blks,
                                3,
                                apb,
                                bsize,
                                fdb,
                                cr_bits,
                                &keep_clusters,
                                &mut freed_cset,
                                &mut freed_clusters,
                            ))
                    {
                        let pb = iv.block[14] as u64;
                        let cl = (pb - fdb) >> cr_bits;
                        if !keep_clusters.contains(&cl) && freed_cset.insert(cl) {
                            let _ = fs.mark_block(pb, false);
                            freed_clusters += 1;
                        }
                        iv.block[14] = 0;
                    }
                    iv.blocks_512 = iv.blocks_512.saturating_sub(freed_clusters * (1u64 << cr_bits) * spb);
                }
            }
            if has_quota && freed_clusters > 0 {
                let space_sub = -((freed_clusters * (1u64 << cr_bits) * (bsize as u64)) as i64);
                for &qino in &[usr_q, grp_q, prj_q] {
                    if qino != 0 {
                        let id = if qino == usr_q { iv.uid } else if qino == grp_q { iv.gid } else { iv.projid };
                        let _ = fs.quota_adjust_inode(qino, id, space_sub, 0);
                    }
                }
            }
            iv.dtime = 0;
            let _ = fs.write_inode(ino, &iv);
        }
        *was_changed = true;
        Ok(next_ino)
    };

    let mut cur = head;
    while cur != 0 {
        match release_one(fs, cur, true) {
            Ok(nxt) => cur = nxt,
            Err(_) => return true,
        }
    }

    if orphan_present {
        if !fs.sb.has_compat(COMPAT_ORPHAN_FILE) {
            return true;
        }
        let of_ino = fs.sb.orphan_file_inum();
        let Ok(of_iv) = fs.read_inode(of_ino) else {
            return true;
        };
        let nblks = (of_iv.size as usize) / bsize;
        let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let inodes_per_ob = (bsize - 8) / 4;
        let mut obuf = vec![0u8; bsize];
        for lblk in 0..nblks {
            let Ok(pblk) = fs.inode_bmap(&of_iv, lblk as u64) else {
                return true;
            };
            if pblk == 0 || fs.read_block(pblk, &mut obuf).is_err() {
                return true;
            }
            let magic = r32(&obuf, bsize - 8);
            if magic != EXT4_ORPHAN_BLOCK_MAGIC {
                return true;
            }
            if has_mcsum {
                let expected = r32(&obuf, bsize - 4);
                let crc = fs.orphan_file_block_csum(of_ino, of_iv.generation, pblk, &obuf);
                if crc != expected {
                    return true;
                }
            }
            for idx in 0..inodes_per_ob {
                let oino = r32(&obuf, idx * 4);
                if oino != 0 {
                    if release_one(fs, oino, false).is_err() {
                        return true;
                    }
                    w32(&mut obuf, idx * 4, 0);
                }
            }
            if has_mcsum {
                let crc = fs.orphan_file_block_csum(of_ino, of_iv.generation, pblk, &obuf);
                w32(&mut obuf, bsize - 4, crc);
            }
            let _ = fs.write_block(pblk, &obuf);
        }
        let rc = fs.sb.feature_ro_compat() & !RO_COMPAT_ORPHAN_PRESENT;
        fs.sb.set_feature_ro_compat(rc);
        fs.dirty_sb = true;
        *was_changed = true;
    }
    false
}

/// Post-Pass-5 orphan file reinitialization (`e2fsck/unix.c:1975-2037`, `super.c:650-712`).
pub fn e2fsck_check_init_orphan_file(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    was_changed: &mut bool,
) {
    if fs.sb.has_compat(COMPAT_ORPHAN_FILE) {
        if !fs.sb.has_compat(COMPAT_HAS_JOURNAL) {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                "Superblock has orphan file without journal.\n",
                Some(PromptKind::Clear),
                true,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if ans && !prompt.opt_no {
                let of_ino = fs.sb.orphan_file_inum();
                if of_ino != 0 {
                    if let Ok(mut of_iv) = fs.read_inode(of_ino) {
                        if let Ok((exts, metas)) = fs.collect_inode_blocks(&of_iv) {
                            for ex in exts {
                                for k in 0..ex.actual_len() as u64 {
                                    let _ = fs.mark_block(ex.ee_start + k, false);
                                }
                            }
                            for m in metas {
                                let _ = fs.mark_block(m, false);
                            }
                        }
                        if of_iv.file_acl != 0 {
                            let _ = fs.mark_block(of_iv.file_acl, false);
                            of_iv.file_acl = 0;
                        }
                        of_iv.size = 0;
                        of_iv.blocks_512 = 0;
                        of_iv.block = [0u32; 15];
                        let _ = fs.write_inode(of_ino, &of_iv);
                    }
                }
                let c = fs.sb.feature_compat() & !COMPAT_ORPHAN_FILE;
                fs.sb.set_feature_compat(c);
                let rc = fs.sb.feature_ro_compat() & !RO_COMPAT_ORPHAN_PRESENT;
                fs.sb.set_feature_ro_compat(rc);
                fs.dirty_sb = true;
                *was_changed = true;
            }
            return;
        }
        let of_ino = fs.sb.orphan_file_inum();
        let bsize = fs.block_size();
        if let Ok(of_iv) = fs.read_inode(of_ino) {
            let nblks = (of_iv.size as usize) / bsize;
            let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
            let mut clean_template = vec![0u8; bsize];
            w32(&mut clean_template, bsize - 8, EXT4_ORPHAN_BLOCK_MAGIC);
            let mut cur_buf = vec![0u8; bsize];
            let mut clear_all = false;
            let mut cleared_any = false;
            for lblk in 0..nblks {
                let Ok(pblk) = fs.inode_bmap(&of_iv, lblk as u64) else {
                    break;
                };
                if pblk == 0 || fs.read_block(pblk, &mut cur_buf).is_err() {
                    break;
                }
                if has_mcsum {
                    let crc = fs.orphan_file_block_csum(of_ino, of_iv.generation, pblk, &clean_template);
                    w32(&mut clean_template, bsize - 4, crc);
                }
                if cur_buf != clean_template {
                    if !clear_all {
                        let ans = prompt.fix_problem(
                            fs.sys,
                            log,
                            &format!("Orphan file (inode {of_ino}) block {lblk} is not clean.\n"),
                            Some(PromptKind::Clear),
                            true,
                            false,
                            false,
                            None,
                            fs_valid,
                            problems_fixed,
                        );
                        if !ans {
                            break;
                        }
                        clear_all = true;
                    }
                    if !prompt.opt_no {
                        let _ = fs.write_block(pblk, &clean_template);
                        cleared_any = true;
                        *was_changed = true;
                    }
                }
            }
            if (cleared_any || fs.sb.has_ro_compat(RO_COMPAT_ORPHAN_PRESENT))
                && fs.sb.has_ro_compat(RO_COMPAT_ORPHAN_PRESENT)
            {
                let rc = fs.sb.feature_ro_compat() & !RO_COMPAT_ORPHAN_PRESENT;
                fs.sb.set_feature_ro_compat(rc);
                fs.dirty_sb = true;
                *was_changed = true;
            }
        }
    } else if fs.sb.has_ro_compat(RO_COMPAT_ORPHAN_PRESENT) {
        let rc = fs.sb.feature_ro_compat() & !RO_COMPAT_ORPHAN_PRESENT;
        fs.sb.set_feature_ro_compat(rc);
        fs.dirty_sb = true;
        *was_changed = true;
    }
}

pub fn e2fsck_now_i64(sys: &dyn Sys) -> i64 {
    if let Some(v) = sys
        .env_var(b"E2FSCK_TIME")
        .or_else(|| sys.env_var(b"E2FSPROGS_FAKE_TIME"))
    {
        if let Ok(s) = core::str::from_utf8(&v) {
            if let Ok(n) = s.trim().parse::<i64>() {
                return n;
            }
        }
    }
    sys.clock_realtime_sec().unwrap_or(0)
}

pub fn e2fsck_now_sec(sys: &dyn Sys) -> u32 {
    e2fsck_now_i64(sys) as u32
}

#[derive(Clone, Default)]
pub struct FsckReport {
    pub exit_code: i32,
    pub log: Vec<u8>,
    pub restart_from_pass0: bool,
    pub was_changed: bool,
    pub problems_fixed: bool,
    pub prompt_opt_yes: bool,
    pub prompt_yes_answers: i32,
}

fn finish_preen_halt(fs: &mut Ext2Fs<'_>, log: Vec<u8>) -> FsckReport {
    if fs.rw {
        let st = fs.sb.state() | EXT2_ERROR_FS;
        fs.sb.set_state(st);
        fs.dirty_sb = true;
        let _ = fs.flush();
    }
    fs.mmp_stop();
    FsckReport {
        exit_code: 4,
        log,
        ..Default::default()
    }
}

pub fn e2fsck_mark_table_blocks(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    invalid_bbm: &mut [bool],
    invalid_ibm: &mut [bool],
    invalid_it: &mut [bool],
) {
    let ng = fs.groups.len();
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let bpg = fs.sb.blocks_per_group() as u64;
    let it_blocks = fs.sb.itable_blocks_per_group() as u64;
    let has_meta_bg = fs.sb.has_incompat(INCOMPAT_META_BG);
    let rsv_gdt_blocks = fs.sb.reserved_gdt_blocks() as u64;

    let is_super_or_bgd = |blk: u64, fs: &Ext2Fs<'_>| -> bool {
        if blk < fdb || blk >= blocks_count {
            return true;
        }
        let g = ((blk - fdb) / bpg) as usize;
        let (sblk, old_desc, new_desc, _) = fs.sb.super_and_bgd_loc(g);
        if sblk == Some(blk) || new_desc == Some(blk) {
            return true;
        }
        if let Some((ob, oc)) = old_desc {
            let end = ob + oc + if !has_meta_bg { rsv_gdt_blocks } else { 0 };
            if blk >= ob && blk < end {
                return true;
            }
        }
        false
    };

    let mut claimed: BTreeSet<u64> = BTreeSet::new();
    for g in 0..ng {
        if !invalid_it[g] && fs.groups[g].inode_table != 0 {
            let it = fs.groups[g].inode_table;
            for k in 0..it_blocks {
                let b = it + k;
                if is_super_or_bgd(b, fs) || !claimed.insert(b) {
                    if prompt.fix_problem(
                        fs.sys,
                        log,
                        &format!(
                            "Group {g}'s inode table at {b} conflicts with some other fs block.\n"
                        ),
                        Some(PromptKind::Relocate),
                        false,
                        false,
                        false,
                        None,
                        fs_valid,
                        problems_fixed,
                    ) {
                        invalid_it[g] = true;
                        fs.groups[g].inode_table = 0;
                        break;
                    }
                }
            }
        }
        if prompt.preen_halted {
            return;
        }
        if !invalid_bbm[g] && fs.groups[g].block_bitmap != 0 {
            let b = fs.groups[g].block_bitmap;
            if is_super_or_bgd(b, fs) || !claimed.insert(b) {
                if prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!(
                        "Group {g}'s block bitmap at {b} conflicts with some other fs block.\n"
                    ),
                    Some(PromptKind::Relocate),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                ) {
                    invalid_bbm[g] = true;
                    fs.groups[g].block_bitmap = 0;
                }
            }
        }
        if prompt.preen_halted {
            return;
        }
        if !invalid_ibm[g] && fs.groups[g].inode_bitmap != 0 {
            let b = fs.groups[g].inode_bitmap;
            if is_super_or_bgd(b, fs) || !claimed.insert(b) {
                if prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!(
                        "Group {g}'s inode bitmap at {b} conflicts with some other fs block.\n"
                    ),
                    Some(PromptKind::Relocate),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                ) {
                    invalid_ibm[g] = true;
                    fs.groups[g].inode_bitmap = 0;
                }
            }
        }
        if prompt.preen_halted {
            return;
        }
    }
}

pub fn e2fsck_handle_fs_bad_blocks(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    was_changed: &mut bool,
    seen_blocks: &mut [Option<Vec<u8>>],
    ensure_seen_blk: fn(&mut [Option<Vec<u8>>], &mut Ext2Fs<'_>, usize) -> Result<(), i32>,
    test_seen_blk: fn(&[Option<Vec<u8>>], &Ext2Fs<'_>, usize, usize) -> bool,
    mark_seen_blk: fn(&mut [Option<Vec<u8>>], &mut Ext2Fs<'_>, u64, u64, u64, u32, u64),
    bad_blocks: &BTreeSet<u64>,
    invalid_bbm: &[bool],
    invalid_ibm: &[bool],
    invalid_it: &[bool],
    old_bbm: &[u64],
    old_ibm: &[u64],
    old_it: &[u64],
) -> Result<bool, i32> {
    if !invalid_bbm.iter().any(|&x| x)
        && !invalid_ibm.iter().any(|&x| x)
        && !invalid_it.iter().any(|&x| x)
    {
        return Ok(false);
    }

    let ng = fs.groups.len();
    let bsize = fs.block_size();
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let bpg = fs.sb.blocks_per_group() as u64;
    let cr_bits = fs.sb.cluster_ratio_bits();
    let it_blocks = fs.sb.itable_blocks_per_group() as u64;

    let find_free_run = |seen_blocks: &[Option<Vec<u8>>], fs: &Ext2Fs<'_>, g: usize, count: usize| -> Option<u64> {
        let is_flex = fs.sb.has_incompat(INCOMPAT_FLEX_BG);
        let search_ranges: Vec<(u64, u64)> = if is_flex {
            let flex_sz = 1usize << fs.sb.log_groups_per_flex().min(30);
            let flex_first_g = (g / flex_sz) * flex_sz;
            let flex_last_g = (g | (flex_sz - 1)).min(ng - 1);
            let ff = fs.group_first_block(flex_first_g);
            let fl = fs.group_first_block(flex_last_g) + fs.group_blocks_count(flex_last_g) as u64;
            vec![(ff, fl), (fdb, blocks_count)]
        } else {
            let gf = fs.group_first_block(g);
            let gl = gf + fs.group_blocks_count(g) as u64;
            vec![(gf, gl)]
        };
        for (rs, re) in search_ranges {
            let mut run_start = 0u64;
            let mut run_len = 0usize;
            let mut b = rs;
            while b < re {
                let cg = ((b - fdb) / bpg) as usize;
                let idx = (((b - fdb) % bpg) >> cr_bits) as usize;
                let busy = test_seen_blk(seen_blocks, fs, cg, idx) || bad_blocks.contains(&b);
                if !busy {
                    if run_len == 0 {
                        run_start = b;
                    }
                    run_len += 1;
                    if run_len >= count {
                        return Some(run_start);
                    }
                } else {
                    run_len = 0;
                }
                b += 1;
            }
        }
        None
    };

    let alloc_or_abort = |seen_blocks: &mut [Option<Vec<u8>>],
                          fs: &mut Ext2Fs<'_>,
                          prompt: &FsckPrompt,
                          log: &mut Vec<u8>,
                          fs_valid: &mut bool,
                          g: usize,
                          count: usize,
                          table_name: &str|
     -> Result<u64, i32> {
        if let Some(blk) = find_free_run(seen_blocks, fs, g, count) {
            Ok(blk)
        } else {
            prompt.emit(
                fs.sys,
                log,
                format!(
                    "Error allocating {count} contiguous block(s) in block group {g} for {table_name}: Could not allocate block in ext2 filesystem\n"
                )
                .as_bytes(),
            );
            *fs_valid = false;
            prompt.emit_err(fs.sys, log, b"e2fsck: aborted\n");
            Err(28)
        }
    };

    let mut need_restart = false;
    let zeros = vec![0u8; bsize];
    for g in 0..ng {
        if invalid_bbm[g] {
            let old_blk = old_bbm[g];
            let new_blk = alloc_or_abort(
                seen_blocks,
                fs,
                prompt,
                log,
                fs_valid,
                g,
                1,
                "block bitmap",
            )?;
            let msg = if old_blk != 0 {
                format!("Relocating group {g}'s block bitmap from {old_blk} to {new_blk}...\n")
            } else {
                format!("Relocating group {g}'s block bitmap to {new_blk}...\n")
            };
            prompt.emit(fs.sys, log, msg.as_bytes());
            mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, new_blk);
            if !prompt.opt_no {
                let mut buf = zeros.clone();
                if old_blk != 0 && fs.read_block(old_blk, &mut buf).is_ok() {
                    let _ = fs.write_block(new_blk, &buf);
                } else {
                    let _ = fs.write_block(new_blk, &zeros);
                }
                fs.groups[g].block_bitmap = new_blk;
                fs.dirty_gdt = true;
                fs.dirty_sb = true;
                fs.master_sb_only = false;
                *was_changed = true;
            }
        }
        if invalid_ibm[g] {
            let old_blk = old_ibm[g];
            let new_blk = alloc_or_abort(
                seen_blocks,
                fs,
                prompt,
                log,
                fs_valid,
                g,
                1,
                "inode bitmap",
            )?;
            let msg = if old_blk != 0 {
                format!("Relocating group {g}'s inode bitmap from {old_blk} to {new_blk}...\n")
            } else {
                format!("Relocating group {g}'s inode bitmap to {new_blk}...\n")
            };
            prompt.emit(fs.sys, log, msg.as_bytes());
            mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, new_blk);
            if !prompt.opt_no {
                let mut buf = zeros.clone();
                if old_blk != 0 && fs.read_block(old_blk, &mut buf).is_ok() {
                    let _ = fs.write_block(new_blk, &buf);
                } else {
                    let _ = fs.write_block(new_blk, &zeros);
                }
                fs.groups[g].inode_bitmap = new_blk;
                fs.dirty_gdt = true;
                fs.dirty_sb = true;
                fs.master_sb_only = false;
                *was_changed = true;
            }
        }
        if invalid_it[g] {
            let old_blk = old_it[g];
            let new_blk = alloc_or_abort(
                seen_blocks,
                fs,
                prompt,
                log,
                fs_valid,
                g,
                it_blocks as usize,
                "inode table",
            )?;
            let msg = if old_blk != 0 {
                format!("Relocating group {g}'s inode table from {old_blk} to {new_blk}...\n")
            } else {
                format!("Relocating group {g}'s inode table to {new_blk}...\n")
            };
            prompt.emit(fs.sys, log, msg.as_bytes());
            for k in 0..it_blocks {
                let nb = new_blk + k;
                let _ = ensure_seen_blk(seen_blocks, fs, ((nb - fdb) / bpg) as usize);
                mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, nb);
                if !prompt.opt_no {
                    let mut buf = zeros.clone();
                    if old_blk != 0 && fs.read_block(old_blk + k, &mut buf).is_ok() {
                        let _ = fs.write_block(nb, &buf);
                    } else {
                        let _ = fs.write_block(nb, &zeros);
                    }
                }
            }
            if !prompt.opt_no {
                fs.groups[g].inode_table = new_blk;
                fs.skip_gdt_csum_update = true;
                fs.dirty_gdt = true;
                fs.dirty_sb = true;
                fs.master_sb_only = false;
                *was_changed = true;
                need_restart = true;
            }
        }
    }
    Ok(need_restart)
}

pub fn fsck_fs(sys: &mut dyn Sys, fd: i32, opts: &FsckOpts) -> Result<FsckReport, i32> {
    fsck_fs_with_undo(sys, fd, opts, None)
}

pub fn fsck_fs_with_undo(
    sys: &mut dyn Sys,
    fd: i32,
    opts: &FsckOpts,
    undo: Option<&mut UndoRecorder>,
) -> Result<FsckReport, i32> {
    let rw = !opts.no;
    let mut fs = Ext2Fs::open_fsck(
        sys,
        fd,
        rw,
        opts.blocksize,
        opts.superblock,
        true,
        false,
    )?;
    fs.undo = undo;
    fs.mmp_cmp = opts.mmp_cmp.clone();
    fs.bytes_written = opts.pre_bytes_written;
    fsck_fs_on_open(&mut fs, opts)
}

fn safe_str(bytes: &[u8]) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity(bytes.len());
    for &b in bytes {
        let mut ch = b;
        if ch > 128 {
            out.push_str("M-");
            ch -= 128;
        }
        if ch < 32 || ch == 0x7f {
            out.push('^');
            ch ^= 0x40;
        }
        out.push(ch as char);
    }
    out
}

fn dirent_has_tail_or_corrupt(blk: &[u8]) -> bool {
    let bsize = blk.len();
    if bsize < 12 {
        return true;
    }
    let top = bsize - 12;
    let mut off = 0usize;
    while off < top {
        let rlen = r16(blk, off + 4) as usize;
        if rlen < 8 || (rlen & 3) != 0 {
            return true;
        }
        off += rlen;
    }
    if off > bsize {
        return true;
    }
    if off != top {
        return false;
    }
    r32(blk, top) == 0 && r16(blk, top + 4) == 12 && r16(blk, top + 6) == 0xDE00
}

fn verify_single_dir_leaf_csum(
    fs: &Ext2Fs<'_>,
    dir_ino: u32,
    dir_gen: u32,
    blk: &[u8],
) -> (bool, bool) {
    if !fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
        return (false, true);
    }
    let bsize = blk.len();
    if bsize < 12 {
        return (false, false);
    }
    let tail = bsize - 12;
    let has_tail = r32(blk, tail) == 0 && r16(blk, tail + 4) == 12 && r16(blk, tail + 6) == 0xDE00;
    if !has_tail {
        return (false, false);
    }
    let mut crc = crc32c_le(fs.sb.csum_seed(), &dir_ino.to_le_bytes());
    crc = crc32c_le(crc, &dir_gen.to_le_bytes());
    crc = crc32c_le(crc, &blk[..tail]);
    (true, r32(blk, tail + 8) == crc)
}

fn get_pathname_int(
    fs: &mut Ext2Fs<'_>,
    dir: u32,
    ino: u32,
    maxdepth: i32,
) -> Result<alloc::string::String, ()> {
    if dir == ino {
        return Ok(if dir == EXT2_ROOT_INO {
            alloc::string::String::from("/")
        } else {
            alloc::string::String::from(".")
        });
    }
    if dir == 0 || maxdepth < 0 {
        return Ok(alloc::string::String::from("..."));
    }
    let dir_iv = fs.read_inode(dir).map_err(|_| ())?;
    if !dir_iv.is_dir() {
        return Ok(if ino != 0 {
            format!("<{dir}>/<{ino}>")
        } else {
            format!("<{dir}>")
        });
    }
    let mut parent = 0u32;
    let mut found_name: Option<Vec<u8>> = None;
    if (dir_iv.flags & EXT4_INLINE_DATA_FL) != 0 {
        let ents = fs.dir_list(dir).map_err(|_| ())?;
        for e in ents {
            if e.name == b".." {
                parent = e.inode;
            } else if ino != 0 && e.inode == ino && found_name.is_none() {
                found_name = Some(e.name);
            }
        }
    } else {
        let bsize = fs.block_size();
        let nblks = (dir_iv.size as usize).div_ceil(bsize);
        let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let is_dx = (dir_iv.flags & EXT4_INDEX_FL) != 0;
        let mut blk = vec![0u8; bsize];
        'blks: for lblk in 0..nblks {
            let pblk = fs.inode_bmap(&dir_iv, lblk as u64).map_err(|_| ())?;
            if pblk == 0 {
                continue;
            }
            fs.read_block(pblk, &mut blk).map_err(|_| ())?;
            let is_dx_int = is_dx
                && (lblk == 0
                    || (r32(&blk, 0) == 0
                        && r16(&blk, 4) as usize == bsize
                        && blk[6] == 0));
            if has_mcsum && !is_dx_int {
                let (_, csum_ok) = verify_single_dir_leaf_csum(fs, dir, dir_iv.generation, &blk);
                if !csum_ok {
                    return Err(());
                }
            }
            if lblk > 0 && is_dx_int {
                continue;
            }
            let max_bsize = if has_mcsum && !is_dx_int {
                bsize.saturating_sub(12)
            } else {
                bsize
            };
            let mut off = 0usize;
            while off < max_bsize {
                if max_bsize - off < 8 {
                    return Err(());
                }
                let rec_ino = r32(&blk, off);
                let rec_len = r16(&blk, off + 4) as usize;
                let name_len = blk[off + 6] as usize;
                if rec_len < 8
                    || (rec_len & 3) != 0
                    || off + rec_len > max_bsize
                    || (rec_ino != 0 && 8 + name_len > rec_len)
                {
                    return Err(());
                }
                if rec_ino != 0 {
                    let name = &blk[off + 8..off + 8 + name_len];
                    if name == b".." {
                        parent = rec_ino;
                    } else if ino != 0 && rec_ino == ino && found_name.is_none() {
                        found_name = Some(name.to_vec());
                    }
                    if ino != 0 && parent != 0 && found_name.is_some() {
                        break 'blks;
                    }
                }
                off += rec_len;
            }
        }
    }
    let parent_name = get_pathname_int(fs, parent, dir, maxdepth - 1)?;
    if ino == 0 {
        return Ok(parent_name);
    }
    let prefix = if parent_name == "/" {
        ""
    } else {
        parent_name.as_str()
    };
    let leaf = found_name
        .map(|n| safe_str(&n))
        .unwrap_or_else(|| alloc::string::String::from("???"));
    Ok(format!("{prefix}/{leaf}"))
}

pub fn e2fsck_pathname(fs: &mut Ext2Fs<'_>, dir: u32, ino: u32) -> alloc::string::String {
    const SPECIAL: [&str; 11] = [
        "<The NULL inode>",
        "<The bad blocks inode>",
        "/",
        "<The user quota inode>",
        "<The group quota inode>",
        "<The boot loader inode>",
        "<The undelete directory inode>",
        "<The group descriptor inode>",
        "<The journal inode>",
        "<Reserved inode 9>",
        "<Reserved inode 10>",
    ];
    if dir == 0 && (ino as usize) < SPECIAL.len() {
        return alloc::string::String::from(SPECIAL[ino as usize]);
    }
    get_pathname_int(fs, dir, ino, 32).unwrap_or_else(|_| alloc::string::String::from("???"))
}

fn check_device_inode(inode: &Inode) -> bool {
    if (inode.flags & (EXT4_INDEX_FL | EXT4_EXTENTS_FL)) != 0 {
        return false;
    }
    if (inode.flags & (EXT2_IMMUTABLE_FL | EXT2_APPEND_FL)) != 0 {
        return inode.block[4..15].iter().all(|&b| b == 0);
    }
    true
}

fn check_valid_symlink(fs: &mut Ext2Fs<'_>, _ino: u32, inode: &Inode) -> bool {
    if inode.raw_size_hi != 0
        || (inode.size >> 32) != 0
        || inode.size == 0
        || (inode.flags & EXT4_INDEX_FL) != 0
    {
        return false;
    }
    let bsize = fs.block_size();
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let (buf, buflen): (Vec<u8>, usize) = if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
        if (inode.flags & EXT4_EXTENTS_FL) != 0 {
            return false;
        }
        if inode.inline_tail.len() < 4 || r32(&inode.inline_tail, 0) != EXT2_EXT_ATTR_MAGIC {
            return false;
        }
        let eas = fs.ea_read_all(inode, false);
        let ea_len = eas
            .iter()
            .find(|(k, _)| k.as_slice() == b"system.data")
            .map(|(_, v)| v.len())
            .unwrap_or(0);
        return inode.size == (60 + ea_len) as u64;
    } else if inode.is_fast_symlink_canonical() {
        if (inode.flags & EXT4_EXTENTS_FL) != 0 {
            return false;
        }
        (inode.inline_bytes().to_vec(), 60)
    } else {
        let blk = if (inode.flags & EXT4_EXTENTS_FL) != 0 {
            let raw60 = inode.inline_bytes();
            if r16(&raw60, 0) != EXT3_EXT_MAGIC
                || r16(&raw60, 2) != 1
                || r16(&raw60, 4) != 4
                || r16(&raw60, 6) != 0
            {
                return false;
            }
            let ee_block = r32(&raw60, 12);
            let ee_len_raw = r16(&raw60, 16);
            if ee_block != 0 || ee_len_raw != 1 {
                return false;
            }
            (r32(&raw60, 20) as u64) | ((r16(&raw60, 18) as u64) << 32)
        } else {
            if inode.block[1..15].iter().any(|&x| x != 0) {
                return false;
            }
            inode.block[0] as u64
        };
        if blk < fdb || blk >= blocks_count {
            return false;
        }
        let mut b = vec![0u8; bsize];
        if fs.read_block(blk, &mut b).is_err() {
            return false;
        }
        (b, bsize)
    };
    let len = if (inode.flags & EXT4_ENCRYPT_FL) != 0 {
        if buflen < 2 {
            return false;
        }
        (r16(&buf, 0) as usize) + 2
    } else {
        buf[..buflen]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(buflen)
    };
    len < buflen && (len as u64) == inode.size
}

struct Pass1ExtentState {
    counts: Vec<usize>,
    maxes: Vec<usize>,
    next_lblock: u64,
    last_block: i64,
    last_init_lblock: i64,
    pctx_ext: (u64, u64, u64),
    is_frag: bool,
    prev_pblk: Option<u64>,
}

fn scan_extent_node_pass1(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    was_changed: &mut bool,
    opts: &FsckOpts,
    ino: u32,
    inode: &mut Inode,
    inode_dirty: &mut bool,
    buf: &mut [u8],
    buf_is_root: bool,
    node_pblk: u64,
    curr_level: usize,
    expected_depth: usize,
    start_block_in: u64,
    has_end_block: bool,
    end_block: u64,
    node_end_blk: u64,
    eof_lblk: u64,
    force_rebuild: bool,
    state: &mut Pass1ExtentState,
) -> Result<(), i32> {
    let bsize = fs.block_size();
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let cr = fs.sb.cluster_ratio();
    let spb = (bsize / 512) as u64;
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let toobig_limit = 1u64 << (21usize.saturating_sub(fs.sb.log_block_size() as usize));
    let epb = (bsize - 12) / 12;

    let mut failed_csum = !buf_is_root && has_mcsum && !fs.verify_extent_block_csum(buf, ino, inode.generation);
    let mut entries = (r16(buf, 2) as usize).min(r16(buf, 4) as usize).min((buf.len().saturating_sub(12)) / 12);
    let is_leaf = expected_depth == 0;
    let is_dir = inode.is_dir();
    let mut start_block = start_block_in;
    let mut node_dirty = false;
    let mut i = 0usize;

    let delete_entry = |buf: &mut [u8], entries: &mut usize, idx: usize| {
        for j in idx..(*entries - 1) {
            let src = 12 + (j + 1) * 12;
            let dst = 12 + j * 12;
            buf.copy_within(src..src + 12, dst);
        }
        let tail = 12 + (*entries - 1) * 12;
        buf[tail..tail + 12].fill(0);
        *entries -= 1;
        w16(buf, 2, *entries as u16);
    };

    while i < entries {
        let off = 12 + i * 12;
        let (mut e_lblk, e_len, e_pblk, mut is_uninit, child_end_blk) = if is_leaf {
            let lblk = r32(buf, off) as u64;
            let raw_len = r16(buf, off + 4);
            let uninit = raw_len > 0x8000;
            let len = if uninit { raw_len - 0x8000 } else { raw_len } as u64;
            let pblk = (r32(buf, off + 8) as u64) | ((r16(buf, off + 6) as u64) << 32);
            (lblk, len, pblk, uninit, 0u64)
        } else {
            let lblk = r32(buf, off) as u64;
            let pblk = (r32(buf, off + 4) as u64) | ((r16(buf, off + 8) as u64) << 32);
            let ceb = if i + 1 < entries {
                r32(buf, off + 12) as u64
            } else {
                node_end_blk
            };
            let len = (ceb.wrapping_sub(lblk) as u32) as u64;
            (lblk, len, pblk, false, ceb)
        };
        let mut last_lblk = e_lblk.wrapping_add(e_len).wrapping_sub(1);
        state.pctx_ext = (e_pblk, e_lblk, e_len);

        let mut problem: Option<(alloc::string::String, PromptKind, bool, Option<LatchId>)> = None;
        if e_pblk == 0 || e_pblk < fdb || e_pblk >= blocks_count {
            problem = Some((
                format!("Inode {ino} has an invalid extent\n\t(logical block {e_lblk}, invalid physical block {e_pblk}, len {e_len})\n"),
                PromptKind::Clear,
                false,
                None,
            ));
        } else if e_lblk < start_block {
            problem = Some((
                format!("Inode {ino} has out of order extents\n\t(invalid logical block {e_lblk}, physical block {e_pblk}, len {e_len})\n"),
                PromptKind::Clear,
                false,
                None,
            ));
        } else if has_end_block
            && last_lblk > end_block
            && !(last_lblk > eof_lblk && (is_uninit || (inode.flags & EXT4_VERITY_FL) != 0))
        {
            problem = Some((
                format!("Inode {ino}, end of extent exceeds allowed value\n\t(logical block {e_lblk}, physical block {e_pblk}, len {e_len})\n"),
                PromptKind::Clear,
                false,
                None,
            ));
        } else if is_leaf && e_len == 0 {
            problem = Some((
                format!("Inode {ino} has zero length extent\n\t(invalid logical block {e_lblk}, physical block {e_pblk})\n"),
                PromptKind::Clear,
                false,
                None,
            ));
        } else if is_leaf && e_pblk.saturating_add(e_len) > blocks_count {
            problem = Some((
                format!("Inode {ino} has an invalid extent\n\t(logical block {e_lblk}, physical block {e_pblk}, invalid len {e_len})\n"),
                PromptKind::Clear,
                false,
                None,
            ));
        } else if is_leaf
            && is_dir
            && (inode.size >> 32) == 0
            && !fs.sb.has_incompat(INCOMPAT_LARGEDIR)
            && e_lblk.saturating_add(e_len) > toobig_limit
        {
            let blkcnt = e_lblk.wrapping_add(e_len);
            problem = Some((
                format!("Block #{blkcnt} ({e_pblk}) causes directory to be too big.  "),
                PromptKind::Clear,
                true,
                Some(LatchId::TooBig),
            ));
        } else if is_leaf && e_len > 0 && e_lblk < state.next_lblock {
            problem = Some((
                format!("Inode {ino} has a duplicate extent mapping\n\t(logical block {e_lblk}, invalid physical block {e_pblk}, len {e_len})\n"),
                PromptKind::Clear,
                false,
                None,
            ));
        } else if is_leaf && e_lblk + e_len > state.next_lblock {
            state.next_lblock = e_lblk + e_len;
        }

        if let Some((msg, kind, preen_ok, latch)) = problem {
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &msg,
                Some(kind),
                preen_ok,
                false,
                false,
                latch,
                fs_valid,
                problems_fixed,
            );
            if ans && !prompt.opt_no {
                delete_entry(buf, &mut entries, i);
                node_dirty = true;
                failed_csum = false;
                continue;
            }
            i += 1;
            continue;
        }

        if is_leaf {
            if is_dir && is_uninit {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Directory inode {ino} has extent marked uninitialized at block {e_lblk}.  "),
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans && !prompt.opt_no {
                    w16(buf, off + 4, e_len as u16);
                    is_uninit = false;
                    node_dirty = true;
                    failed_csum = false;
                }
            }
            if let Some(pp) = state.prev_pblk {
                if pp + 1 != e_pblk {
                    state.is_frag = true;
                }
            }
            if e_len > 0 {
                state.prev_pblk = Some(e_pblk + e_len - 1);
            }
            state.last_block = last_lblk as i64;
            start_block = last_lblk;
            if !is_dir && !is_uninit {
                state.last_init_lblock = last_lblk as i64;
            }
            i += 1;
        } else {
            let mut cbuf = vec![0u8; bsize];
            let read_ok = fs.read_block(e_pblk, &mut cbuf).is_ok();
            let hdr_ok = if read_ok {
                let cm = r16(&cbuf, 0);
                let ce = r16(&cbuf, 2) as usize;
                let cmax = r16(&cbuf, 4) as usize;
                let cd = r16(&cbuf, 6) as usize;
                cm == EXT3_EXT_MAGIC
                    && ce > 0
                    && ce <= cmax
                    && cmax <= epb
                    && cmax + 2 >= epb
                    && cd + 1 == expected_depth
            } else {
                false
            };
            if !hdr_ok {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Inode {ino} has an invalid extent node (blk {e_pblk}, lblk {e_lblk})\n"),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans && !prompt.opt_no {
                    delete_entry(buf, &mut entries, i);
                    node_dirty = true;
                    failed_csum = false;
                    continue;
                }
                i += 1;
                continue;
            }
            let c_first_lblk = r32(&cbuf, 12) as u64;
            if c_first_lblk != e_lblk {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Interior extent node level {curr_level} of inode {ino}:\nLogical start {e_lblk} does not match logical start {c_first_lblk} at next level.  "),
                    Some(PromptKind::Fix),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans && !prompt.opt_no {
                    w32(buf, off, c_first_lblk as u32);
                    e_lblk = c_first_lblk;
                    last_lblk = e_lblk.wrapping_add(e_len).wrapping_sub(1);
                    node_dirty = true;
                    failed_csum = false;
                }
            }
            scan_extent_node_pass1(
                fs,
                prompt,
                log,
                fs_valid,
                problems_fixed,
                was_changed,
                opts,
                ino,
                inode,
                inode_dirty,
                &mut cbuf,
                false,
                e_pblk,
                curr_level + 1,
                expected_depth - 1,
                e_lblk,
                true,
                last_lblk,
                child_end_blk,
                eof_lblk,
                force_rebuild,
                state,
            )?;
            let rem_child = r16(&cbuf, 2) as usize;
            if rem_child == 0 && !prompt.opt_no {
                if !opts.invalid_bitmaps_pre {
                    let _ = fs.free_block(e_pblk);
                }
                inode.blocks_512 = inode.blocks_512.saturating_sub(cr * spb);
                *inode_dirty = true;
                delete_entry(buf, &mut entries, i);
                node_dirty = true;
                failed_csum = false;
                continue;
            }
            let post_first = r32(&cbuf, 12);
            if post_first as u64 != e_lblk && !prompt.opt_no {
                w32(buf, off, post_first);
                node_dirty = true;
                failed_csum = false;
            }
            i += 1;
        }
    }

    if !opts.fixes_only && !force_rebuild && curr_level < state.counts.len() {
        let max_e = r16(buf, 4) as usize;
        state.counts[curr_level] += entries;
        state.maxes[curr_level] += max_e;
        if curr_level > 0 && entries < max_e {
            state.maxes[curr_level] = state.maxes[curr_level].saturating_sub(1);
        }
    }

    if !buf_is_root && entries > 0 && failed_csum {
        let (lp, ll, llen) = state.pctx_ext;
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            &format!("Inode {ino} extent block passes checks, but checksum does not match extent\n\t(logical block {ll}, physical block {lp}, len {llen})\n"),
            Some(PromptKind::Fix),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && !prompt.opt_no {
            node_dirty = true;
        }
    }

    if node_dirty && !prompt.opt_no {
        if buf_is_root {
            let mut root_arr = [0u8; 60];
            let n = buf.len().min(60);
            root_arr[..n].copy_from_slice(&buf[..n]);
            inode.set_inline_bytes(&root_arr);
            *inode_dirty = true;
        } else if entries > 0 {
            fs.update_extent_block_csum(buf, ino, inode.generation);
            fs.write_block(node_pblk, buf)?;
        }
    }
    let _ = was_changed;
    Ok(())
}

fn e2fsck_ext2_max_size(bsize: usize) -> u64 {
    let bpp = (bsize / 4) as u64;
    let blks = 12u64
        .saturating_add(bpp)
        .saturating_add(bpp.saturating_mul(bpp))
        .saturating_add(bpp.saturating_mul(bpp).saturating_mul(bpp));
    blks.saturating_mul(bsize as u64)
}

fn ensure_seen_blk<'b>(
    seen: &'b mut [Option<Vec<u8>>],
    fs: &mut Ext2Fs<'_>,
    g: usize,
) -> Result<&'b mut Vec<u8>, i32> {
    if seen[g].is_none() {
        seen[g] = Some(fs.init_uninit_block_bitmap(g)?);
    }
    Ok(seen[g].as_mut().unwrap())
}

fn ensure_seen_blk_unit(
    seen: &mut [Option<Vec<u8>>],
    fs: &mut Ext2Fs<'_>,
    g: usize,
) -> Result<(), i32> {
    let _ = ensure_seen_blk(seen, fs, g)?;
    Ok(())
}

fn ensure_seen_ino<'b>(
    seen: &'b mut [Option<Vec<u8>>],
    g: usize,
    bsize: usize,
    ipg: usize,
) -> &'b mut Vec<u8> {
    if seen[g].is_none() {
        let mut bm = vec![0u8; bsize];
        set_bits_to_end(&mut bm, ipg);
        seen[g] = Some(bm);
    }
    seen[g].as_mut().unwrap()
}

fn test_seen_blk(seen: &[Option<Vec<u8>>], fs: &Ext2Fs<'_>, g: usize, idx: usize) -> bool {
    if g >= seen.len() {
        return true;
    }
    match seen[g] {
        Some(ref bm) => test_bit(bm, idx),
        None => fs.std_group_meta_contains(g, idx),
    }
}

fn test_seen_blk_range_clear(
    seen: &[Option<Vec<u8>>],
    fs: &Ext2Fs<'_>,
    g: usize,
    start_c: usize,
    end_c: usize,
) -> bool {
    if g >= seen.len() {
        return false;
    }
    match seen[g] {
        Some(ref bm) => test_bit_range_all_clear(bm, start_c, end_c),
        None => fs.std_group_meta_range_clear(g, start_c, end_c),
    }
}

fn mark_seen_blk(
    seen: &mut [Option<Vec<u8>>],
    fs: &mut Ext2Fs<'_>,
    fdb: u64,
    blocks_count: u64,
    bpg: u64,
    cr_bits: u32,
    blk: u64,
) {
    if blk >= fdb && blk < blocks_count {
        let g = ((blk - fdb) / bpg) as usize;
        let idx = (((blk - fdb) % bpg) >> cr_bits) as usize;
        if g < seen.len() {
            if let Ok(bm) = ensure_seen_blk(seen, fs, g) {
                set_bit(bm, idx);
            }
        }
    }
}

fn clear_seen_blk(
    seen: &mut [Option<Vec<u8>>],
    fs: &mut Ext2Fs<'_>,
    g: usize,
    idx: usize,
) {
    if g < seen.len() {
        if let Ok(bm) = ensure_seen_blk(seen, fs, g) {
            clear_bit(bm, idx);
        }
    }
}

fn e2fsck_read_bb_inode_list(
    fs: &mut Ext2Fs<'_>,
    invalid_it_0: bool,
) -> (BTreeSet<u64>, Option<&'static str>) {
    let mut bad_blocks = BTreeSet::new();
    if fs.groups.first().is_some_and(|g0| g0.inode_table == 0) {
        return (bad_blocks, Some("A block group is missing an inode table"));
    }
    if invalid_it_0 {
        return (bad_blocks, None);
    }
    let Ok(bb_iv) = fs.read_inode(EXT2_BAD_INO) else {
        return (bad_blocks, None);
    };
    if (bb_iv.flags & EXT4_INLINE_DATA_FL) != 0 {
        return (bad_blocks, Some("Can't iterate over inline data"));
    }
    if !bb_iv.is_dir() && bb_iv.raw_size_hi != 0 {
        return (bad_blocks, Some("File too big"));
    }
    let bsize = fs.block_size();
    let ptrs = bsize / 4;
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();

    for &b32 in &bb_iv.block[..12] {
        let b = b32 as u64;
        if b >= fdb && b < blocks_count {
            bad_blocks.insert(b);
        }
    }
    fn read_bb_ind(
        fs: &mut Ext2Fs<'_>,
        bad_blocks: &mut BTreeSet<u64>,
        bsize: usize,
        ptrs: usize,
        fdb: u64,
        blocks_count: u64,
        ind_blk: u64,
    ) -> Result<(), &'static str> {
        if ind_blk < fdb || ind_blk >= blocks_count {
            return Err("Illegal indirect block found");
        }
        let mut buf = vec![0u8; bsize];
        if fs.read_block(ind_blk, &mut buf).is_err() {
            return Err("Illegal indirect block found");
        }
        for i in 0..ptrs {
            let b = r32(&buf, i * 4) as u64;
            if b >= fdb && b < blocks_count {
                bad_blocks.insert(b);
            }
        }
        Ok(())
    }
    fn read_bb_dind(
        fs: &mut Ext2Fs<'_>,
        bad_blocks: &mut BTreeSet<u64>,
        bsize: usize,
        ptrs: usize,
        fdb: u64,
        blocks_count: u64,
        dind_blk: u64,
    ) -> Result<(), &'static str> {
        if dind_blk < fdb || dind_blk >= blocks_count {
            return Err("Illegal doubly indirect block found");
        }
        let mut dbuf = vec![0u8; bsize];
        if fs.read_block(dind_blk, &mut dbuf).is_err() {
            return Err("Illegal doubly indirect block found");
        }
        for i in 0..ptrs {
            let ind = r32(&dbuf, i * 4) as u64;
            if ind != 0 {
                read_bb_ind(fs, bad_blocks, bsize, ptrs, fdb, blocks_count, ind)?;
            }
        }
        Ok(())
    }

    if bb_iv.block[12] != 0 {
        if let Err(msg) = read_bb_ind(
            fs,
            &mut bad_blocks,
            bsize,
            ptrs,
            fdb,
            blocks_count,
            bb_iv.block[12] as u64,
        ) {
            return (bad_blocks, Some(msg));
        }
    }
    if bb_iv.block[13] != 0 {
        if let Err(msg) = read_bb_dind(
            fs,
            &mut bad_blocks,
            bsize,
            ptrs,
            fdb,
            blocks_count,
            bb_iv.block[13] as u64,
        ) {
            return (bad_blocks, Some(msg));
        }
    }
    if bb_iv.block[14] != 0 {
        let tind = bb_iv.block[14] as u64;
        if tind < fdb || tind >= blocks_count {
            return (bad_blocks, Some("Illegal triply indirect block found"));
        }
        let mut tbuf = vec![0u8; bsize];
        if fs.read_block(tind, &mut tbuf).is_err() {
            return (bad_blocks, Some("Illegal triply indirect block found"));
        }
        for k in 0..ptrs {
            let dind = r32(&tbuf, k * 4) as u64;
            if dind != 0 {
                if let Err(msg) = read_bb_dind(
                    fs,
                    &mut bad_blocks,
                    bsize,
                    ptrs,
                    fdb,
                    blocks_count,
                    dind,
                ) {
                    return (bad_blocks, Some(msg));
                }
            }
        }
    }
    (bad_blocks, None)
}

fn check_inode_block_sanity(
    sb: &SuperBlock,
    it_buf: &[u8],
    active_in_grp: usize,
    first_ino_num: usize,
    bad_blocks: &BTreeSet<u64>,
    it_blk: u64,
    inodes_count: usize,
) -> Vec<bool> {
    let bsize = sb.block_size();
    let isize = sb.inode_size();
    let ipb = bsize / isize;
    let nblks = (active_in_grp * isize).div_ceil(bsize);
    let mut insane = vec![false; nblks];
    if ipb < 2 {
        return insane;
    }
    let has_mcsum = sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let fdb = sb.first_data_block() as u64;
    let blocks_count = sb.blocks_count();
    for (iblk, flag) in insane.iter_mut().enumerate() {
        if bad_blocks.contains(&(it_blk + iblk as u64)) {
            continue;
        }
        let start_off = iblk * ipb;
        let end_off = (start_off + ipb).min(active_in_grp);
        let mut badness = 0usize;
        for off in start_off..end_off {
            let ino = first_ino_num + off;
            if ino > inodes_count {
                break;
            }
            let raw_k = &it_buf[off * isize..(off + 1) * isize];
            let k_iv = Inode::decode(raw_k);
            let bad_csum = has_mcsum && !verify_raw_inode_csum(sb, ino as u32, raw_k);
            let insane_ext = (k_iv.flags & EXT4_EXTENTS_FL) != 0 && {
                let ib = k_iv.inline_bytes();
                r16(&ib, 0) != EXT3_EXT_MAGIC || r16(&ib, 4) != 4 || r16(&ib, 2) > 4
            };
            let insane_bmap = (k_iv.flags & (EXT4_INLINE_DATA_FL | EXT4_EXTENTS_FL)) == 0
                && (k_iv.is_reg()
                    || k_iv.is_dir()
                    || (k_iv.is_symlink() && k_iv.size > 60))
                && k_iv.links_count > 0
                && k_iv
                    .block
                    .iter()
                    .filter(|&&b| b != 0 && ((b as u64) < fdb || (b as u64) >= blocks_count))
                    .count()
                    > 7;
            if bad_csum || insane_ext || insane_bmap {
                badness += 1;
                if badness > ipb / 2 {
                    *flag = true;
                    break;
                }
            }
        }
    }
    insane
}

fn finish_inode_loop(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    was_changed: &mut bool,
    ino: u32,
    failed_csum: bool,
) -> Result<(), i32> {
    if !failed_csum || !fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
        return Ok(());
    }
    let Ok(raw_now) = fs.read_inode_raw(ino) else {
        return Ok(());
    };
    if verify_raw_inode_csum(&fs.sb, ino, &raw_now) {
        return Ok(());
    }
    let ans = prompt.fix_problem(
        fs.sys,
        log,
        &format!("Inode {ino} passes checks, but checksum does not match inode.  "),
        Some(PromptKind::Fix),
        true,
        false,
        false,
        None,
        fs_valid,
        problems_fixed,
    );
    if ans && !prompt.opt_no {
        let mut fixed_raw = raw_now;
        set_raw_inode_csum(&fs.sb, ino, &mut fixed_raw);
        fs.write_inode_raw(ino, &fixed_raw)?;
        *was_changed = true;
    }
    Ok(())
}

fn format_blk_desc(bcount: i64) -> alloc::string::String {
    match bcount {
        -1 => alloc::string::String::from("indirect block"),
        -2 => alloc::string::String::from("double indirect block"),
        -3 => alloc::string::String::from("triple indirect block"),
        n => format!("block #{n}"),
    }
}

fn process_bad_block_inode_pass1(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    was_changed: &mut bool,
    seen_blocks: &mut [Option<Vec<u8>>],
    meta_seen_blocks: &[Option<Vec<u8>>],
    bad_blocks: &mut BTreeSet<u64>,
    invalid_bbm: &mut [bool],
    invalid_ibm: &mut [bool],
    old_bbm: &[u64],
    old_ibm: &[u64],
    old_it: &[u64],
    bb_inode: &mut Inode,
) -> Result<(), i32> {
    let bsize = fs.block_size();
    let ptrs = bsize / 4;
    let ng = fs.groups.len();
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let bpg = fs.sb.blocks_per_group() as u64;
    let cr_bits = fs.sb.cluster_ratio_bits();
    let it_blocks = fs.sb.itable_blocks_per_group() as u64;
    let mut bb_check_abort = false;
    let mut ino_dirty = false;

    let mut handle_slot = |fs: &mut Ext2Fs<'_>,
                           prompt: &mut FsckPrompt,
                           log: &mut Vec<u8>,
                           fs_valid: &mut bool,
                           problems_fixed: &mut bool,
                           seen_blocks: &mut [Option<Vec<u8>>],
                           bad_blocks: &mut BTreeSet<u64>,
                           invalid_bbm: &mut [bool],
                           invalid_ibm: &mut [bool],
                           slot: &mut u32,
                           bcount: i64|
     -> bool {
        let blk = *slot as u64;
        if blk == 0 {
            return false;
        }
        if blk < fdb || blk >= blocks_count {
            let desc = format_blk_desc(bcount);
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                &format!("Illegal {desc} ({blk}) in bad block inode.  "),
                Some(PromptKind::Clear),
                false,
                false,
                false,
                Some(LatchId::Bblock),
                fs_valid,
                problems_fixed,
            );
            if ans && !prompt.opt_no {
                *slot = 0;
                return true;
            }
            return false;
        }
        let cg = ((blk - fdb) / bpg) as usize;
        let idx = (((blk - fdb) % bpg) >> cr_bits) as usize;
        if bcount < 0 {
            if test_seen_blk(meta_seen_blocks, fs, cg, idx) {
                bb_check_abort = true;
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Bad block inode has an indirect block ({blk}) that conflicts with\nfilesystem metadata.  "),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    Some(LatchId::Bblock),
                    fs_valid,
                    problems_fixed,
                );
                if ans && !prompt.opt_no {
                    *slot = 0;
                    return true;
                }
            } else if test_seen_blk(seen_blocks, fs, cg, idx) {
                bb_check_abort = true;
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Bad block {blk} used as bad block inode indirect block.  "),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    Some(LatchId::Bblock),
                    fs_valid,
                    problems_fixed,
                );
                if ans && !prompt.opt_no {
                    *slot = 0;
                    return true;
                }
            } else {
                mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, blk);
            }
            return false;
        }
        bad_blocks.insert(blk);
        if !test_seen_blk(seen_blocks, fs, cg, idx) {
            mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, blk);
            return false;
        }
        for ig in 0..ng {
            let (sblk, old_desc, new_desc, _) = fs.sb.super_and_bgd_loc(ig);
            if sblk == Some(blk) {
                if ig == 0 {
                    prompt.emit(
                        fs.sys,
                        log,
                        format!(
                            "The primary superblock ({blk}) is on the bad block list.\n\n\
                             If the block is really bad, the filesystem can not be fixed.\n"
                        )
                        .as_bytes(),
                    );
                    let ans = prompt.fix_problem(
                        fs.sys,
                        log,
                        "You can remove this block from the bad block list and hope\n\
                         that the block is really OK.  But there are no guarantees.\n\n",
                        Some(PromptKind::Clear),
                        false,
                        false,
                        true,
                        None,
                        fs_valid,
                        problems_fixed,
                    );
                    if ans && !prompt.opt_no {
                        *slot = 0;
                        bad_blocks.remove(&blk);
                        return true;
                    }
                    return false;
                }
                prompt.emit(
                    fs.sys,
                    log,
                    format!("Warning: Group {ig}'s superblock ({blk}) is bad.\n").as_bytes(),
                );
                return false;
            }
            let in_old_desc = old_desc.is_some_and(|(ob, oc)| blk >= ob && blk < ob + oc);
            if in_old_desc || new_desc == Some(blk) {
                if ig == 0 {
                    prompt.emit(
                        fs.sys,
                        log,
                        format!(
                            "Block {blk} in the primary group descriptors is on the bad block list\n\n\
                             If the block is really bad, the filesystem can not be fixed.\n"
                        )
                        .as_bytes(),
                    );
                    let ans = prompt.fix_problem(
                        fs.sys,
                        log,
                        "You can remove this block from the bad block list and hope\n\
                         that the block is really OK.  But there are no guarantees.\n\n",
                        Some(PromptKind::Clear),
                        false,
                        false,
                        true,
                        None,
                        fs_valid,
                        problems_fixed,
                    );
                    if ans && !prompt.opt_no {
                        *slot = 0;
                        bad_blocks.remove(&blk);
                        return true;
                    }
                    return false;
                }
                prompt.emit(
                    fs.sys,
                    log,
                    format!("Warning: Group {ig}'s copy of the group descriptors has a bad block ({blk}).\n")
                        .as_bytes(),
                );
                return false;
            }
            if !invalid_bbm[ig] && blk == old_bbm[ig] {
                if prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Group {ig}'s block bitmap ({blk}) is bad.  "),
                    Some(PromptKind::Relocate),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                ) {
                    invalid_bbm[ig] = true;
                    fs.groups[ig].block_bitmap = 0;
                }
                return false;
            }
            if !invalid_ibm[ig] && blk == old_ibm[ig] {
                if prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Group {ig}'s inode bitmap ({blk}) is bad.  "),
                    Some(PromptKind::Relocate),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                ) {
                    invalid_ibm[ig] = true;
                    fs.groups[ig].inode_bitmap = 0;
                }
                return false;
            }
            if old_it[ig] != 0 && blk >= old_it[ig] && blk < old_it[ig] + it_blocks {
                return false;
            }
        }
        false
    };

    let mut bcount = 0i64;
    for i in 0..12usize {
        if handle_slot(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            bad_blocks,
            invalid_bbm,
            invalid_ibm,
            &mut bb_inode.block[i],
            bcount,
        ) {
            ino_dirty = true;
        }
        bcount += 1;
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn walk_bb_ind(
        ind_slot: &mut u32,
        base_bcount: i64,
        bsize: usize,
        ptrs: usize,
        fs: &mut Ext2Fs<'_>,
        prompt: &mut FsckPrompt,
        log: &mut Vec<u8>,
        fs_valid: &mut bool,
        problems_fixed: &mut bool,
        seen_blocks: &mut [Option<Vec<u8>>],
        bad_blocks: &mut BTreeSet<u64>,
        invalid_bbm: &mut [bool],
        invalid_ibm: &mut [bool],
        handle_slot: &mut dyn FnMut(
            &mut Ext2Fs<'_>,
            &mut FsckPrompt,
            &mut Vec<u8>,
            &mut bool,
            &mut bool,
            &mut [Option<Vec<u8>>],
            &mut BTreeSet<u64>,
            &mut [bool],
            &mut [bool],
            &mut u32,
            i64,
        ) -> bool,
    ) -> Result<bool, i32> {
        let changed_top = handle_slot(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            bad_blocks,
            invalid_bbm,
            invalid_ibm,
            ind_slot,
            -1,
        );
        if *ind_slot == 0 {
            return Ok(changed_top);
        }
        let ind_blk = *ind_slot as u64;
        let mut buf = vec![0u8; bsize];
        if fs.read_block(ind_blk, &mut buf).is_err() {
            return Ok(changed_top);
        }
        let mut buf_dirty = false;
        for j in 0..ptrs {
            let mut v = r32(&buf, j * 4);
            if v != 0
                && handle_slot(
                    fs,
                    prompt,
                    log,
                    fs_valid,
                    problems_fixed,
                    seen_blocks,
                    bad_blocks,
                    invalid_bbm,
                    invalid_ibm,
                    &mut v,
                    base_bcount + j as i64,
                )
            {
                w32(&mut buf, j * 4, v);
                buf_dirty = true;
            }
        }
        if buf_dirty && !prompt.opt_no {
            fs.write_block(ind_blk, &buf)?;
        }
        Ok(changed_top)
    }

    if bb_inode.block[12] != 0 {
        let mut s12 = bb_inode.block[12];
        if walk_bb_ind(
            &mut s12,
            12,
            bsize,
            ptrs,
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            bad_blocks,
            invalid_bbm,
            invalid_ibm,
            &mut handle_slot,
        )? {
            bb_inode.block[12] = s12;
            ino_dirty = true;
        }
    }
    let mut base = 12i64 + ptrs as i64;
    if bb_inode.block[13] != 0 {
        let mut s13 = bb_inode.block[13];
        if handle_slot(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            bad_blocks,
            invalid_bbm,
            invalid_ibm,
            &mut s13,
            -2,
        ) {
            bb_inode.block[13] = s13;
            ino_dirty = true;
        }
        if bb_inode.block[13] != 0 {
            let dind_blk = bb_inode.block[13] as u64;
            let mut dbuf = vec![0u8; bsize];
            if fs.read_block(dind_blk, &mut dbuf).is_ok() {
                let mut dbuf_dirty = false;
                for i in 0..ptrs {
                    let mut v = r32(&dbuf, i * 4);
                    if v != 0
                        && walk_bb_ind(
                            &mut v,
                            base + (i * ptrs) as i64,
                            bsize,
                            ptrs,
                            fs,
                            prompt,
                            log,
                            fs_valid,
                            problems_fixed,
                            seen_blocks,
                            bad_blocks,
                            invalid_bbm,
                            invalid_ibm,
                            &mut handle_slot,
                        )?
                    {
                        w32(&mut dbuf, i * 4, v);
                        dbuf_dirty = true;
                    }
                }
                if dbuf_dirty && !prompt.opt_no {
                    fs.write_block(dind_blk, &dbuf)?;
                }
            }
        }
    }
    base += (ptrs * ptrs) as i64;
    if bb_inode.block[14] != 0 {
        let mut s14 = bb_inode.block[14];
        if handle_slot(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            bad_blocks,
            invalid_bbm,
            invalid_ibm,
            &mut s14,
            -3,
        ) {
            bb_inode.block[14] = s14;
            ino_dirty = true;
        }
        if bb_inode.block[14] != 0 {
            let tind_blk = bb_inode.block[14] as u64;
            let mut tbuf = vec![0u8; bsize];
            if fs.read_block(tind_blk, &mut tbuf).is_ok() {
                let mut tbuf_dirty = false;
                for k in 0..ptrs {
                    let mut dind_slot = r32(&tbuf, k * 4);
                    if dind_slot != 0 {
                        if handle_slot(
                            fs,
                            prompt,
                            log,
                            fs_valid,
                            problems_fixed,
                            seen_blocks,
                            bad_blocks,
                            invalid_bbm,
                            invalid_ibm,
                            &mut dind_slot,
                            -2,
                        ) {
                            w32(&mut tbuf, k * 4, dind_slot);
                            tbuf_dirty = true;
                        }
                        if dind_slot != 0 {
                            let dind_blk = dind_slot as u64;
                            let mut dbuf = vec![0u8; bsize];
                            if fs.read_block(dind_blk, &mut dbuf).is_ok() {
                                let mut dbuf_dirty = false;
                                for i in 0..ptrs {
                                    let mut v = r32(&dbuf, i * 4);
                                    if v != 0
                                        && walk_bb_ind(
                                            &mut v,
                                            base + (k * ptrs * ptrs + i * ptrs) as i64,
                                            bsize,
                                            ptrs,
                                            fs,
                                            prompt,
                                            log,
                                            fs_valid,
                                            problems_fixed,
                                            seen_blocks,
                                            bad_blocks,
                                            invalid_bbm,
                                            invalid_ibm,
                                            &mut handle_slot,
                                        )?
                                    {
                                        w32(&mut dbuf, i * 4, v);
                                        dbuf_dirty = true;
                                    }
                                }
                                if dbuf_dirty && !prompt.opt_no {
                                    fs.write_block(dind_blk, &dbuf)?;
                                }
                            }
                        }
                    }
                }
                if tbuf_dirty && !prompt.opt_no {
                    fs.write_block(tind_blk, &tbuf)?;
                }
            }
        }
    }

    prompt.latched.remove(&LatchId::Bblock);
    if ino_dirty && !prompt.opt_no {
        fs.write_inode(EXT2_BAD_INO, bb_inode)?;
        *was_changed = true;
    }
    if bb_check_abort && !prompt.preen_halted {
        prompt.fix_problem(
            fs.sys,
            log,
            "\nThe bad block inode has probably been corrupted.  You probably\n\
             should stop now and run e2fsck -c to scan for bad blocks\n\
             in the filesystem.\n",
            Some(PromptKind::Abort),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
    }
    Ok(())
}

struct NonExtentScanOut {
    blk_cnt: u64,
    ino_clusters: Vec<u64>,
    last_block: i64,
    is_frag: bool,
    inode_dirty: bool,
    clear_and_restart: bool,
}

fn process_non_extent_blocks_pass1(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    seen_blocks: &mut [Option<Vec<u8>>],
    ino: u32,
    inode: &mut Inode,
    ea_blk_cnt: u64,
) -> Result<NonExtentScanOut, i32> {
    let bsize = fs.block_size();
    let ptrs = bsize / 4;
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let bpg = fs.sb.blocks_per_group() as u64;
    let cr_bits = fs.sb.cluster_ratio_bits();
    let cr = 1u64 << cr_bits;
    let is_dir = inode.is_dir();
    let is_reg = inode.is_reg();
    let has_largedir = fs.sb.has_incompat(INCOMPAT_LARGEDIR);
    let toobig_limit = 1i64 << (21usize.saturating_sub(fs.sb.log_block_size() as usize));
    let max_blocks = 1u64 << (31u32.saturating_sub(fs.sb.log_block_size()));

    enum PbProblem {
        ToobigDir,
        ToobigReg,
        ToobigSymlink,
        IllegalBlockNum,
    }

    let mut num_illegal_blocks = 0usize;
    let mut suppress = false;
    let mut prev_pblk: Option<u64> = None;
    let mut out = NonExtentScanOut {
        blk_cnt: ea_blk_cnt,
        ino_clusters: Vec::new(),
        last_block: -1,
        is_frag: false,
        inode_dirty: false,
        clear_and_restart: false,
    };

    let mut visit_slot = |fs: &mut Ext2Fs<'_>,
                          prompt: &mut FsckPrompt,
                          log: &mut Vec<u8>,
                          fs_valid: &mut bool,
                          problems_fixed: &mut bool,
                          seen_blocks: &mut [Option<Vec<u8>>],
                          out: &mut NonExtentScanOut,
                          slot: &mut u32,
                          bcount: i64|
     -> bool {
        let blk = *slot as u64;
        if blk == 0 {
            return false;
        }
        if prev_pblk.is_some_and(|pp| pp + 1 != blk) && ino != EXT2_RESIZE_INO {
            out.is_frag = true;
        }
        let mut prob: Option<PbProblem> = None;
        if is_dir
            && bcount >= 0
            && ((!has_largedir && (inode.size >> 32) == 0 && bcount > toobig_limit)
                || (out.blk_cnt + 1 >= max_blocks))
        {
            prob = Some(PbProblem::ToobigDir);
        } else if is_reg && out.blk_cnt + 1 >= max_blocks {
            prob = Some(PbProblem::ToobigReg);
        } else if !is_dir && !is_reg && bcount > 0 {
            prob = Some(PbProblem::ToobigSymlink);
        }
        if blk < fdb || blk >= blocks_count {
            prob = Some(PbProblem::IllegalBlockNum);
        }

        if let Some(pb) = prob {
            num_illegal_blocks += 1;
            if !suppress && num_illegal_blocks.is_multiple_of(12) {
                if prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Too many illegal blocks in inode {ino}.\n"),
                    Some(PromptKind::ClearInode),
                    false,
                    true,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                ) {
                    out.clear_and_restart = true;
                    return false;
                }
                if prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Suppress messages for inode {ino}? "),
                    Some(PromptKind::Fix),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                ) {
                    suppress = true;
                }
            }
            let desc = format_blk_desc(bcount);
            let ans = match pb {
                PbProblem::ToobigDir => prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("{} ({blk}) causes directory to be too big.  ", {
                        let mut c = desc.clone();
                        if let Some(first) = c.get_mut(0..1) {
                            first.make_ascii_uppercase();
                        }
                        c
                    }),
                    Some(PromptKind::Clear),
                    true,
                    false,
                    false,
                    Some(LatchId::TooBig),
                    fs_valid,
                    problems_fixed,
                ),
                PbProblem::ToobigReg => prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("{} ({blk}) causes file to be too big.  ", {
                        let mut c = desc.clone();
                        if let Some(first) = c.get_mut(0..1) {
                            first.make_ascii_uppercase();
                        }
                        c
                    }),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    Some(LatchId::TooBig),
                    fs_valid,
                    problems_fixed,
                ),
                PbProblem::ToobigSymlink => prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("{} ({blk}) causes symlink to be too big.  ", {
                        let mut c = desc.clone();
                        if let Some(first) = c.get_mut(0..1) {
                            first.make_ascii_uppercase();
                        }
                        c
                    }),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    Some(LatchId::TooBig),
                    fs_valid,
                    problems_fixed,
                ),
                PbProblem::IllegalBlockNum => prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Illegal {desc} ({blk}) in inode {ino}.  "),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    Some(LatchId::Block),
                    fs_valid,
                    problems_fixed,
                ),
            };
            if ans && !prompt.opt_no {
                *slot = 0;
                return true;
            }
            return false;
        }

        if ino == EXT2_RESIZE_INO {
            out.blk_cnt += cr;
            if bcount == -2 {
                mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, blk);
            }
            if bcount >= 0 && bcount > out.last_block {
                out.last_block = bcount;
            }
            return false;
        }

        prev_pblk = Some(blk);
        if bcount >= 0 && bcount > out.last_block {
            out.last_block = bcount;
        }
        let cg = ((blk - fdb) / bpg) as usize;
        let idx = (((blk - fdb) % bpg) >> cr_bits) as usize;
        if cr == 1 {
            out.blk_cnt += 1;
            if !test_seen_blk(seen_blocks, fs, cg, idx) {
                mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, blk);
            } else if bcount >= 0 {
                prompt.emit(
                    fs.sys,
                    log,
                    format!("Duplicate or metadata block {blk} in inode {ino}\n").as_bytes(),
                );
                *fs_valid = false;
            }
        } else {
            let clust = (blk - fdb) >> cr_bits;
            if !out.ino_clusters.contains(&clust) {
                out.ino_clusters.push(clust);
                out.blk_cnt += cr;
                if !test_seen_blk(seen_blocks, fs, cg, idx) {
                    mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, blk);
                } else if bcount >= 0 {
                    prompt.emit(
                        fs.sys,
                        log,
                        format!("Duplicate or metadata block {blk} in inode {ino}\n").as_bytes(),
                    );
                    *fs_valid = false;
                }
            }
        }
        false
    };

    for i in 0..12usize {
        if visit_slot(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            &mut out,
            &mut inode.block[i],
            i as i64,
        ) {
            out.inode_dirty = true;
        }
        if out.clear_and_restart {
            prompt.latched.remove(&LatchId::Block);
            prompt.latched.remove(&LatchId::TooBig);
            return Ok(out);
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn walk_ne_ind(
        ind_slot: &mut u32,
        base_bcount: i64,
        bsize: usize,
        ptrs: usize,
        fs: &mut Ext2Fs<'_>,
        prompt: &mut FsckPrompt,
        log: &mut Vec<u8>,
        fs_valid: &mut bool,
        problems_fixed: &mut bool,
        seen_blocks: &mut [Option<Vec<u8>>],
        out: &mut NonExtentScanOut,
        visit_slot: &mut dyn FnMut(
            &mut Ext2Fs<'_>,
            &mut FsckPrompt,
            &mut Vec<u8>,
            &mut bool,
            &mut bool,
            &mut [Option<Vec<u8>>],
            &mut NonExtentScanOut,
            &mut u32,
            i64,
        ) -> bool,
    ) -> Result<bool, i32> {
        let changed_top = visit_slot(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            out,
            ind_slot,
            -1,
        );
        if out.clear_and_restart || *ind_slot == 0 {
            return Ok(changed_top);
        }
        let ind_blk = *ind_slot as u64;
        let mut buf = vec![0u8; bsize];
        if fs.read_block(ind_blk, &mut buf).is_err() {
            return Ok(changed_top);
        }
        let mut buf_dirty = false;
        for j in 0..ptrs {
            let mut v = r32(&buf, j * 4);
            if v != 0
                && visit_slot(
                    fs,
                    prompt,
                    log,
                    fs_valid,
                    problems_fixed,
                    seen_blocks,
                    out,
                    &mut v,
                    base_bcount + j as i64,
                )
            {
                w32(&mut buf, j * 4, v);
                buf_dirty = true;
            }
            if out.clear_and_restart {
                return Ok(changed_top);
            }
        }
        if buf_dirty && !prompt.opt_no {
            fs.write_block(ind_blk, &buf)?;
        }
        Ok(changed_top)
    }

    if inode.block[12] != 0 {
        let mut s12 = inode.block[12];
        if walk_ne_ind(
            &mut s12,
            12,
            bsize,
            ptrs,
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            &mut out,
            &mut visit_slot,
        )? {
            inode.block[12] = s12;
            out.inode_dirty = true;
        }
        if out.clear_and_restart {
            prompt.latched.remove(&LatchId::Block);
            prompt.latched.remove(&LatchId::TooBig);
            return Ok(out);
        }
    }
    let mut base = 12i64 + ptrs as i64;
    if inode.block[13] != 0 {
        let mut s13 = inode.block[13];
        if visit_slot(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            &mut out,
            &mut s13,
            -2,
        ) {
            inode.block[13] = s13;
            out.inode_dirty = true;
        }
        if out.clear_and_restart {
            prompt.latched.remove(&LatchId::Block);
            prompt.latched.remove(&LatchId::TooBig);
            return Ok(out);
        }
        if inode.block[13] != 0 {
            let dind_blk = inode.block[13] as u64;
            let mut dbuf = vec![0u8; bsize];
            if fs.read_block(dind_blk, &mut dbuf).is_ok() {
                let mut dbuf_dirty = false;
                for i in 0..ptrs {
                    let mut v = r32(&dbuf, i * 4);
                    if v != 0
                        && walk_ne_ind(
                            &mut v,
                            base + (i * ptrs) as i64,
                            bsize,
                            ptrs,
                            fs,
                            prompt,
                            log,
                            fs_valid,
                            problems_fixed,
                            seen_blocks,
                            &mut out,
                            &mut visit_slot,
                        )?
                    {
                        w32(&mut dbuf, i * 4, v);
                        dbuf_dirty = true;
                    }
                    if out.clear_and_restart {
                        prompt.latched.remove(&LatchId::Block);
                        prompt.latched.remove(&LatchId::TooBig);
                        return Ok(out);
                    }
                }
                if dbuf_dirty && !prompt.opt_no {
                    fs.write_block(dind_blk, &dbuf)?;
                }
            }
        }
    }
    base += (ptrs * ptrs) as i64;
    if inode.block[14] != 0 {
        let mut s14 = inode.block[14];
        if visit_slot(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            seen_blocks,
            &mut out,
            &mut s14,
            -3,
        ) {
            inode.block[14] = s14;
            out.inode_dirty = true;
        }
        if out.clear_and_restart {
            prompt.latched.remove(&LatchId::Block);
            prompt.latched.remove(&LatchId::TooBig);
            return Ok(out);
        }
        if inode.block[14] != 0 {
            let tind_blk = inode.block[14] as u64;
            let mut tbuf = vec![0u8; bsize];
            if fs.read_block(tind_blk, &mut tbuf).is_ok() {
                let mut tbuf_dirty = false;
                for k in 0..ptrs {
                    let mut dind_slot = r32(&tbuf, k * 4);
                    if dind_slot != 0 {
                        if visit_slot(
                            fs,
                            prompt,
                            log,
                            fs_valid,
                            problems_fixed,
                            seen_blocks,
                            &mut out,
                            &mut dind_slot,
                            -2,
                        ) {
                            w32(&mut tbuf, k * 4, dind_slot);
                            tbuf_dirty = true;
                        }
                        if out.clear_and_restart {
                            prompt.latched.remove(&LatchId::Block);
                            prompt.latched.remove(&LatchId::TooBig);
                            return Ok(out);
                        }
                        if dind_slot != 0 {
                            let dind_blk = dind_slot as u64;
                            let mut dbuf = vec![0u8; bsize];
                            if fs.read_block(dind_blk, &mut dbuf).is_ok() {
                                let mut dbuf_dirty = false;
                                for i in 0..ptrs {
                                    let mut v = r32(&dbuf, i * 4);
                                    if v != 0
                                        && walk_ne_ind(
                                            &mut v,
                                            base + (k * ptrs * ptrs + i * ptrs) as i64,
                                            bsize,
                                            ptrs,
                                            fs,
                                            prompt,
                                            log,
                                            fs_valid,
                                            problems_fixed,
                                            seen_blocks,
                                            &mut out,
                                            &mut visit_slot,
                                        )?
                                    {
                                        w32(&mut dbuf, i * 4, v);
                                        dbuf_dirty = true;
                                    }
                                    if out.clear_and_restart {
                                        prompt.latched.remove(&LatchId::Block);
                                        prompt.latched.remove(&LatchId::TooBig);
                                        return Ok(out);
                                    }
                                }
                                if dbuf_dirty && !prompt.opt_no {
                                    fs.write_block(dind_blk, &dbuf)?;
                                }
                            }
                        }
                    }
                }
                if tbuf_dirty && !prompt.opt_no {
                    fs.write_block(tind_blk, &tbuf)?;
                }
            }
        }
    }

    prompt.latched.remove(&LatchId::Block);
    prompt.latched.remove(&LatchId::TooBig);
    Ok(out)
}

fn deallocate_inode_pass2(
    fs: &mut Ext2Fs<'_>,
    seen_inodes: &mut [Option<Vec<u8>>],
    seen_blocks: &mut [Option<Vec<u8>>],
    active_inodes: &mut BTreeSet<u32>,
    active_ino_list: &mut Vec<u32>,
    is_dir_inode: &mut BTreeSet<u32>,
    is_reg_inode: &mut BTreeSet<u32>,
    inode_bad_map: &mut BTreeSet<u32>,
    grp_used_dirs: &mut [u32],
    invalid_bitmaps_pre: bool,
    ino: u32,
    now_sec: u32,
) -> Result<(), i32> {
    let bsize = fs.block_size();
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let bpg = fs.sb.blocks_per_group() as u64;
    let cr_bits = fs.sb.cluster_ratio_bits();
    let ipg = fs.sb.inodes_per_group() as usize;

    let mut iv = fs.read_inode(ino)?;
    let is_d = iv.is_dir();
    if let Some((ig, ioff)) = fs.group_of_inode(ino) {
        clear_bit(ensure_seen_ino(seen_inodes, ig, bsize, ipg), ioff);
        if is_d {
            grp_used_dirs[ig] = grp_used_dirs[ig].saturating_sub(1);
        }
    }
    if !invalid_bitmaps_pre {
        let _ = fs.free_inode_alloc_stats(ino, is_d);
    }

    let acl = iv.effective_file_acl(&fs.sb);
    if acl != 0 && fs.sb.has_compat(COMPAT_EXT_ATTR) && acl >= fdb && acl < blocks_count {
        let bg = ((acl - fdb) / bpg) as usize;
        let idx = (((acl - fdb) % bpg) >> cr_bits) as usize;
        clear_seen_blk(seen_blocks, fs, bg, idx);
        if !invalid_bitmaps_pre {
            let _ = fs.free_block(acl);
        }
        iv.file_acl = 0;
    }

    if iv.has_valid_blocks(&fs.sb) && (iv.flags & EXT4_INLINE_DATA_FL) == 0 {
        if let Ok((b_exts, b_metas)) = fs.collect_inode_blocks(&iv) {
            let mut freed_c = BTreeSet::new();
            for lf in b_exts {
                for k in 0..lf.actual_len() as u64 {
                    let b = lf.ee_start + k;
                    if b >= fdb && b < blocks_count {
                        let c = (b - fdb) >> cr_bits;
                        if freed_c.insert(c) {
                            let bg = ((b - fdb) / bpg) as usize;
                            let idx = (((b - fdb) % bpg) >> cr_bits) as usize;
                            clear_seen_blk(seen_blocks, fs, bg, idx);
                            if !invalid_bitmaps_pre {
                                let _ = fs.free_block(b);
                            }
                        }
                    }
                }
            }
            for m in b_metas {
                if m >= fdb && m < blocks_count {
                    let c = (m - fdb) >> cr_bits;
                    if freed_c.insert(c) {
                        let bg = ((m - fdb) / bpg) as usize;
                        let idx = (((m - fdb) % bpg) >> cr_bits) as usize;
                        clear_seen_blk(seen_blocks, fs, bg, idx);
                        if !invalid_bitmaps_pre {
                            let _ = fs.free_block(m);
                        }
                    }
                }
            }
        }
    }

    iv = Inode::default();
    iv.dtime = now_sec;
    fs.write_inode(ino, &iv)?;
    active_inodes.remove(&ino);
    active_ino_list.retain(|&x| x != ino);
    is_dir_inode.remove(&ino);
    is_reg_inode.remove(&ino);
    inode_bad_map.remove(&ino);
    Ok(())
}

fn e2fsck_process_bad_inode(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    was_changed: &mut bool,
    seen_inodes: &mut [Option<Vec<u8>>],
    seen_blocks: &mut [Option<Vec<u8>>],
    active_inodes: &mut BTreeSet<u32>,
    active_ino_list: &mut Vec<u32>,
    is_dir_inode: &mut BTreeSet<u32>,
    is_reg_inode: &mut BTreeSet<u32>,
    inode_bad_map: &mut BTreeSet<u32>,
    grp_used_dirs: &mut [u32],
    invalid_bitmaps_pre: bool,
    dir_ino: u32,
    ino: u32,
    now_sec: u32,
) -> Result<bool, i32> {
    let mut iv = fs.read_inode(ino)?;
    let mut inode_modified = false;
    let mut not_fixed = false;
    let disp_path = e2fsck_pathname(fs, dir_ino, ino);
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();

    let acl0 = iv.effective_file_acl(&fs.sb);
    if acl0 != 0 && !fs.sb.has_compat(COMPAT_EXT_ATTR) {
        if prompt.fix_problem(
            fs.sys,
            log,
            &format!("i_file_acl for inode {ino} ({disp_path}) is {acl0}, should be zero.\n"),
            Some(PromptKind::Clear),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        ) && !prompt.opt_no
        {
            iv.file_acl &= !0xFFFF_FFFF;
            inode_modified = true;
        } else {
            not_fixed = true;
        }
    }

    let fmt = iv.mode & S_IFMT;
    let mode_prob: Option<(alloc::string::String, PromptKind)> = match fmt {
        S_IFDIR | S_IFREG => None,
        S_IFCHR => (!check_device_inode(&iv)).then(|| {
            (
                format!("Inode {ino} ({disp_path}) is an illegal character device.\n"),
                PromptKind::Clear,
            )
        }),
        S_IFBLK => (!check_device_inode(&iv)).then(|| {
            (
                format!("Inode {ino} ({disp_path}) is an illegal block device.\n"),
                PromptKind::Clear,
            )
        }),
        S_IFIFO => (!check_device_inode(&iv)).then(|| {
            (
                format!("Inode {ino} ({disp_path}) is an illegal FIFO.\n"),
                PromptKind::Clear,
            )
        }),
        S_IFSOCK => (!check_device_inode(&iv)).then(|| {
            (
                format!("Inode {ino} ({disp_path}) is an illegal socket.\n"),
                PromptKind::Clear,
            )
        }),
        S_IFLNK => (!check_valid_symlink(fs, ino, &iv)).then(|| {
            (
                format!("Symlink {disp_path} (inode #{ino}) is invalid.\n"),
                PromptKind::Clear,
            )
        }),
        _ => Some((
            format!("Inode {ino} ({disp_path}) has invalid mode (0{:o}).\n", iv.mode),
            PromptKind::Clear,
        )),
    };

    if let Some((msg, kind)) = mode_prob {
        if prompt.fix_problem(
            fs.sys,
            log,
            &msg,
            Some(kind),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        ) {
            if !prompt.opt_no {
                deallocate_inode_pass2(
                    fs,
                    seen_inodes,
                    seen_blocks,
                    active_inodes,
                    active_ino_list,
                    is_dir_inode,
                    is_reg_inode,
                    inode_bad_map,
                    grp_used_dirs,
                    invalid_bitmaps_pre,
                    ino,
                    now_sec,
                )?;
                *was_changed = true;
                return Ok(true);
            }
            return Ok(false);
        } else {
            not_fixed = true;
        }
    }

    if iv.faddr != 0 {
        if prompt.fix_problem(
            fs.sys,
            log,
            &format!("i_faddr for inode {ino} ({disp_path}) is {}, should be zero.\n", iv.faddr),
            Some(PromptKind::Clear),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        ) && !prompt.opt_no
        {
            iv.faddr = 0;
            inode_modified = true;
        } else {
            not_fixed = true;
        }
    }

    let blocks_hi = (iv.blocks_512 >> 32) as u16;
    if !fs.sb.has_ro_compat(RO_COMPAT_HUGE_FILE) && blocks_hi != 0 {
        if prompt.fix_problem(
            fs.sys,
            log,
            &format!("i_blocks_hi for inode {ino} ({disp_path}) is {blocks_hi}, should be zero.\n"),
            Some(PromptKind::Clear),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        ) && !prompt.opt_no
        {
            iv.blocks_512 &= 0xFFFF_FFFF;
            inode_modified = true;
        }
    }

    let file_acl_hi = (iv.file_acl >> 32) as u16;
    if !fs.sb.has_incompat(INCOMPAT_64BIT) && file_acl_hi != 0 {
        if prompt.fix_problem(
            fs.sys,
            log,
            &format!("i_file_acl_hi for inode {ino} ({disp_path}) is {file_acl_hi}, should be zero.\n"),
            Some(PromptKind::Clear),
            true,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        ) && !prompt.opt_no
        {
            iv.file_acl &= 0xFFFF_FFFF;
            inode_modified = true;
        } else {
            not_fixed = true;
        }
    }

    let acl = iv.effective_file_acl(&fs.sb);
    if acl != 0 && (acl < fdb || acl >= blocks_count) {
        if prompt.fix_problem(
            fs.sys,
            log,
            &format!("Extended attribute block for inode {ino} ({disp_path}) is invalid ({acl}).\n"),
            Some(PromptKind::Clear),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        ) && !prompt.opt_no
        {
            iv.file_acl &= !0xFFFF_FFFF;
            inode_modified = true;
        } else {
            not_fixed = true;
        }
    }

    let sz_hi = (iv.size >> 32) as u32;
    let bsize = fs.block_size() as u64;
    if iv.is_dir()
        && sz_hi != 0
        && !fs.sb.has_incompat(INCOMPAT_LARGEDIR)
        && iv.blocks_512 < (1u64 << (29 - fs.sb.log_block_size()))
    {
        if prompt.fix_problem(
            fs.sys,
            log,
            &format!("i_size_high for inode {ino} ({disp_path}) is {sz_hi}, should be zero.\n"),
            Some(PromptKind::Clear),
            false,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        ) && !prompt.opt_no
        {
            iv.size &= 0xFFFF_FFFF;
            let _ = bsize;
            inode_modified = true;
        } else {
            not_fixed = true;
        }
    }

    if inode_modified && !prompt.opt_no {
        fs.write_inode(ino, &iv)?;
        *was_changed = true;
    }
    if !not_fixed {
        inode_bad_map.remove(&ino);
    }
    Ok(false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckBlocksOutcome {
    Done,
    Cleared,
    RestartPass1,
}

fn process_inode_cmp(a: &(u32, Inode, bool), b: &(u32, Inode, bool)) -> core::cmp::Ordering {
    let ind_a = a.1.block[12] as i32;
    let ind_b = b.1.block[12] as i32;
    ind_a
        .cmp(&ind_b)
        .then_with(|| {
            let acl_a = (a.1.file_acl & 0xFFFF_FFFF) as u32 as i32;
            let acl_b = (b.1.file_acl & 0xFFFF_FFFF) as u32 as i32;
            acl_a.cmp(&acl_b)
        })
        .then_with(|| (a.0 as i32).cmp(&(b.0 as i32)))
}

#[allow(clippy::too_many_arguments)]
fn check_inode_blocks_pass1(
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    was_changed: &mut bool,
    opts: &FsckOpts,
    seen_blocks: &mut [Option<Vec<u8>>],
    seen_inodes: &mut [Option<Vec<u8>>],
    active_inodes: &mut BTreeSet<u32>,
    active_ino_list: &mut Vec<u32>,
    is_dir_inode: &mut BTreeSet<u32>,
    is_reg_inode: &mut BTreeSet<u32>,
    inode_bad_map: &mut BTreeSet<u32>,
    bad_file_acl_inodes: &mut BTreeSet<u32>,
    bad_symlinks: &mut BTreeSet<u32>,
    dir_list_inos: &mut Vec<u32>,
    grp_used_dirs: &mut [u32],
    pass1e_inos: &mut Vec<u32>,
    extent_depth_count: &mut [u32; 6],
    frag_files: &mut usize,
    frag_dirs: &mut usize,
    now_sec: u32,
    ino: u32,
    inode: &mut Inode,
) -> Result<CheckBlocksOutcome, i32> {
    let bsize = fs.block_size();
    let spb = (bsize / 512) as u64;
    let fdb = fs.sb.first_data_block() as u64;
    let blocks_count = fs.sb.blocks_count();
    let bpg = fs.sb.blocks_per_group() as u64;
    let ipg = fs.sb.inodes_per_group() as usize;
    let cr_bits = fs.sb.cluster_ratio_bits();
    let cr = 1u64 << cr_bits;
    let first_ino = fs.sb.first_ino();
    let extent_fs = fs.sb.has_incompat(INCOMPAT_EXTENTS);
    let inlinedata_fs = fs.sb.has_incompat(INCOMPAT_INLINE_DATA);

    let clear_inode_state = |fs: &mut Ext2Fs<'_>,
                             seen_inodes: &mut [Option<Vec<u8>>],
                             active_inodes: &mut BTreeSet<u32>,
                             active_ino_list: &mut Vec<u32>,
                             is_dir_inode: &mut BTreeSet<u32>,
                             is_reg_inode: &mut BTreeSet<u32>,
                             inode_bad_map: &mut BTreeSet<u32>,
                             bad_file_acl_inodes: &mut BTreeSet<u32>,
                             bad_symlinks: &mut BTreeSet<u32>,
                             dir_list_inos: &mut Vec<u32>,
                             grp_used_dirs: &mut [u32],
                             was_dir: bool| -> Result<(), i32> {
        let mut z = Inode::default();
        if ino >= first_ino {
            z.dtime = now_sec;
        }
        fs.write_inode(ino, &z)?;
        if let Some((g, off)) = fs.group_of_inode(ino) {
            if ino >= first_ino || ino == EXT2_ROOT_INO {
                clear_bit(ensure_seen_ino(seen_inodes, g, bsize, ipg), off);
            }
            if was_dir {
                grp_used_dirs[g] = grp_used_dirs[g].saturating_sub(1);
            }
        }
        active_inodes.remove(&ino);
        active_ino_list.retain(|&x| x != ino);
        is_dir_inode.remove(&ino);
        is_reg_inode.remove(&ino);
        inode_bad_map.remove(&ino);
        bad_file_acl_inodes.remove(&ino);
        bad_symlinks.remove(&ino);
        if was_dir {
            dir_list_inos.retain(|&x| x != ino);
        }
        Ok(())
    };

    let mut inode_dirty = false;
    let mut ea_blk_cnt = 0u64;
    let mut ino_clusters: Vec<u64> = Vec::new();
    let eff_acl = inode.effective_file_acl(&fs.sb);
    if eff_acl != 0 {
        if !fs.sb.has_compat(COMPAT_EXT_ATTR) || eff_acl < fdb || eff_acl >= blocks_count {
            bad_file_acl_inodes.insert(ino);
            inode_bad_map.insert(ino);
        } else {
            ea_blk_cnt = cr;
            mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, eff_acl);
            if cr > 1 {
                ino_clusters.push((eff_acl - fdb) >> cr_bits);
            }
        }
    }

    let mut blk_cnt = ea_blk_cnt;
    let mut pass1_last_block = -1i64;
    let mut pass1_last_init_lblock = -1i64;
    let mut is_frag = false;
    let mut non_ext_frag_counted = false;

    if inlinedata_fs && (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
        // Inline data inodes have no data/indirect block tree.
    } else if inode.has_valid_blocks(&fs.sb) {
        if extent_fs && (inode.flags & EXT4_EXTENTS_FL) != 0 {
            let mut root_buf = inode.inline_bytes();
            let r_magic = r16(&root_buf, 0);
            let r_entries = r16(&root_buf, 2) as usize;
            let r_max = r16(&root_buf, 4) as usize;
            if r_magic != EXT3_EXT_MAGIC || r_max != 4 || r_entries > r_max {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Inode {ino} has corrupt extent header.  "),
                    Some(PromptKind::ClearInode),
                    false,
                    false,
                    false,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans && !prompt.opt_no {
                    let was_dir = inode.is_dir();
                    clear_inode_state(
                        fs,
                        seen_inodes,
                        active_inodes,
                        active_ino_list,
                        is_dir_inode,
                        is_reg_inode,
                        inode_bad_map,
                        bad_file_acl_inodes,
                        bad_symlinks,
                        dir_list_inos,
                        grp_used_dirs,
                        was_dir,
                    )?;
                    *was_changed = true;
                    return Ok(CheckBlocksOutcome::Cleared);
                }
                return Ok(CheckBlocksOutcome::Done);
            }

            let root_depth = r16(&root_buf, 6) as usize;
            if ino == EXT2_ROOT_INO || ino >= first_ino {
                extent_depth_count[root_depth.min(5)] += 1;
            }
            let extents_per_block = (bsize - 12) / 12;
            let allowed_max_depth =
                1 + ((31 - 2) / (extents_per_block as u32).max(2).ilog2() as usize);
            let mut force_rebuild = false;
            if root_depth > allowed_max_depth {
                let ans = prompt.fix_problem(
                    fs.sys,
                    log,
                    &format!("Inode {ino} extent tree could be more shallow ({root_depth}; could be <= {allowed_max_depth})\n"),
                    Some(PromptKind::Fix),
                    true,
                    true,
                    opts.preen,
                    None,
                    fs_valid,
                    problems_fixed,
                );
                if ans && !prompt.opt_no {
                    force_rebuild = true;
                }
            }
            let node_end_blk = inode.size.div_ceil(bsize as u64);
            let eof_lblk = node_end_blk.wrapping_sub(1);
            let mut ext_state = Pass1ExtentState {
                counts: vec![0usize; root_depth + 1],
                maxes: vec![0usize; root_depth + 1],
                next_lblock: 0,
                last_block: -1,
                last_init_lblock: -1,
                pctx_ext: (0, 0, 0),
                is_frag: false,
                prev_pblk: None,
            };
            scan_extent_node_pass1(
                fs,
                prompt,
                log,
                fs_valid,
                problems_fixed,
                was_changed,
                opts,
                ino,
                inode,
                &mut inode_dirty,
                &mut root_buf,
                true,
                0,
                0,
                root_depth,
                0,
                false,
                0,
                node_end_blk,
                eof_lblk,
                force_rebuild,
                &mut ext_state,
            )?;
            pass1_last_block = ext_state.last_block;
            pass1_last_init_lblock = ext_state.last_init_lblock;

            let will_rehash_dir = inode.is_dir()
                && (opts.optimize_dirs
                    || (fs.sb.has_compat(COMPAT_DIR_INDEX)
                        && (inode.flags & EXT4_INDEX_FL) == 0
                        && (inode.size / (bsize as u64)) >= 3));
            if !will_rehash_dir {
                if force_rebuild || (opts.convert_bmap && (inode.is_reg() || inode.is_dir())) {
                    pass1e_inos.push(ino);
                } else if !opts.fixes_only && root_depth > 0 {
                    let mut trig: Option<(usize, &str)> = None;
                    for lvl in 0..=root_depth {
                        if ext_state.maxes[lvl].saturating_sub(ext_state.counts[lvl])
                            > extents_per_block
                        {
                            trig = Some((lvl, "narrower"));
                            break;
                        }
                        if (0..lvl).any(|j| ext_state.counts[lvl] < ext_state.maxes[j]) {
                            trig = Some((lvl, "shorter"));
                            break;
                        }
                    }
                    if let Some((lvl, word)) = trig {
                        let mut dummy_fixed = false;
                        let ans = prompt.fix_problem(
                            fs.sys,
                            log,
                            &format!("Inode {ino} extent tree (at level {lvl}) could be {word}.  "),
                            Some(PromptKind::Optimize),
                            true,
                            false,
                            opts.preen,
                            None,
                            fs_valid,
                            &mut dummy_fixed,
                        );
                        if ans && !prompt.opt_no {
                            pass1e_inos.push(ino);
                        }
                    }
                }
            }
            prompt.latched.remove(&LatchId::TooBig);

            if let Ok((exts, metas)) = fs.collect_inode_blocks(inode) {
                let mut prev_pblk: Option<u64> = None;
                for ex in exts {
                    let len = ex.actual_len() as u64;
                    let ex_start = ex.ee_start;
                    let ex_end = ex_start + len;
                    if cr == 1 && len > 64 && ex_start >= fdb && ex_end <= blocks_count {
                        let mut rem = len;
                        let mut cur = ex_start;
                        let mut can_fast = true;
                        while rem > 0 {
                            let cg = ((cur - fdb) / bpg) as usize;
                            let cs = ((cur - fdb) % bpg) as usize;
                            let g_rem = (bpg as usize - cs) as u64;
                            let take = rem.min(g_rem) as usize;
                            if cg >= seen_blocks.len()
                                || !test_seen_blk_range_clear(seen_blocks, fs, cg, cs, cs + take)
                            {
                                can_fast = false;
                                break;
                            }
                            cur += take as u64;
                            rem -= take as u64;
                        }
                        if can_fast {
                            if prev_pblk.is_some_and(|pp| ex_start != pp + 1) {
                                is_frag = true;
                            }
                            prev_pblk = Some(ex_end - 1);
                            let mut rem = len;
                            let mut cur = ex_start;
                            while rem > 0 {
                                let cg = ((cur - fdb) / bpg) as usize;
                                let cs = ((cur - fdb) % bpg) as usize;
                                let g_rem = (bpg as usize - cs) as u64;
                                let take = rem.min(g_rem) as usize;
                                if let Ok(bm) = ensure_seen_blk(seen_blocks, fs, cg) {
                                    let _ = set_bit_range_count_new(bm, cs, cs + take);
                                }
                                blk_cnt += take as u64;
                                cur += take as u64;
                                rem -= take as u64;
                            }
                            continue;
                        }
                    }
                    for k in 0..len {
                        let pblk = ex_start + k;
                        if pblk < fdb || pblk >= blocks_count {
                            continue;
                        }
                        if prev_pblk.is_some_and(|pp| pblk != pp + 1) {
                            is_frag = true;
                        }
                        prev_pblk = Some(pblk);
                        let cg = ((pblk - fdb) / bpg) as usize;
                        let idx = (((pblk - fdb) % bpg) >> cr_bits) as usize;
                        if cr == 1 {
                            blk_cnt += 1;
                            if test_seen_blk(seen_blocks, fs, cg, idx) {
                                prompt.emit(
                                    fs.sys,
                                    log,
                                    format!("Duplicate or metadata block {pblk} in inode {ino}\n")
                                        .as_bytes(),
                                );
                                *fs_valid = false;
                            } else if let Ok(bm) = ensure_seen_blk(seen_blocks, fs, cg) {
                                set_bit(bm, idx);
                            }
                        } else {
                            let pclust = (pblk - fdb) >> cr_bits;
                            if !ino_clusters.contains(&pclust) {
                                ino_clusters.push(pclust);
                                blk_cnt += cr;
                                if test_seen_blk(seen_blocks, fs, cg, idx) {
                                    prompt.emit(
                                        fs.sys,
                                        log,
                                        format!("Duplicate or metadata block {pblk} in inode {ino}\n")
                                            .as_bytes(),
                                    );
                                    *fs_valid = false;
                                } else if let Ok(bm) = ensure_seen_blk(seen_blocks, fs, cg) {
                                    set_bit(bm, idx);
                                }
                            }
                        }
                    }
                }
                for m in metas {
                    if m < fdb || m >= blocks_count {
                        prompt.emit(
                            fs.sys,
                            log,
                            format!("Inode {ino} has illegal metadata block {m}\n").as_bytes(),
                        );
                        *fs_valid = false;
                        continue;
                    }
                    let cg = ((m - fdb) / bpg) as usize;
                    let idx = (((m - fdb) % bpg) >> cr_bits) as usize;
                    if cr == 1 {
                        blk_cnt += 1;
                        if let Ok(bm) = ensure_seen_blk(seen_blocks, fs, cg) {
                            set_bit(bm, idx);
                        }
                    } else {
                        let mclust = (m - fdb) >> cr_bits;
                        if !ino_clusters.contains(&mclust) {
                            ino_clusters.push(mclust);
                            blk_cnt += cr;
                            if let Ok(bm) = ensure_seen_blk(seen_blocks, fs, cg) {
                                set_bit(bm, idx);
                            }
                        }
                    }
                }
            }
        } else {
            let out = process_non_extent_blocks_pass1(
                fs,
                prompt,
                log,
                fs_valid,
                problems_fixed,
                seen_blocks,
                ino,
                inode,
                ea_blk_cnt,
            )?;
            if out.is_frag
                && ino != EXT2_RESIZE_INO
                && (out.blk_cnt >> cr_bits) < (fs.sb.clusters_per_group() as u64)
            {
                if inode.is_dir() {
                    *frag_dirs += 1;
                } else {
                    *frag_files += 1;
                }
            }
            non_ext_frag_counted = true;
            if out.clear_and_restart {
                if !prompt.opt_no {
                    let was_dir = inode.is_dir();
                    clear_inode_state(
                        fs,
                        seen_inodes,
                        active_inodes,
                        active_ino_list,
                        is_dir_inode,
                        is_reg_inode,
                        inode_bad_map,
                        bad_file_acl_inodes,
                        bad_symlinks,
                        dir_list_inos,
                        grp_used_dirs,
                        was_dir,
                    )?;
                    *was_changed = true;
                }
                return Ok(CheckBlocksOutcome::RestartPass1);
            }
            if out.inode_dirty {
                inode_dirty = true;
            }
            blk_cnt = out.blk_cnt;
            pass1_last_block = out.last_block;
            pass1_last_init_lblock = out.last_block;

            let will_rehash_dir = inode.is_dir()
                && (opts.optimize_dirs
                    || (fs.sb.has_compat(COMPAT_DIR_INDEX)
                        && (inode.flags & EXT4_INDEX_FL) == 0
                        && (inode.size / (bsize as u64)) >= 3));
            if opts.convert_bmap
                && !will_rehash_dir
                && (inode.is_reg() || inode.is_dir())
                && ino != EXT2_RESIZE_INO
                && ino != EXT2_JOURNAL_INO
                && ino != EXT2_BAD_INO
            {
                pass1e_inos.push(ino);
            }
        }
    }

    if !non_ext_frag_counted
        && is_frag
        && ino != EXT2_RESIZE_INO
        && (blk_cnt >> cr_bits) < (fs.sb.clusters_per_group() as u64)
    {
        if inode.is_dir() {
            *frag_dirs += 1;
        } else {
            *frag_files += 1;
        }
    }

    if blk_cnt == 0 && inode.is_dir() && (inode.flags & EXT4_INLINE_DATA_FL) == 0 {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            &format!("Inode {ino} is a zero-length directory.  "),
            Some(PromptKind::Clear),
            true,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans {
            if !prompt.opt_no {
                clear_inode_state(
                    fs,
                    seen_inodes,
                    active_inodes,
                    active_ino_list,
                    is_dir_inode,
                    is_reg_inode,
                    inode_bad_map,
                    bad_file_acl_inodes,
                    bad_symlinks,
                    dir_list_inos,
                    grp_used_dirs,
                    true,
                )?;
                *was_changed = true;
            }
            return Ok(CheckBlocksOutcome::Cleared);
        }
    }

    let mut bad_size = 0u32;
    if inode.is_dir() {
        if (inode.flags & EXT4_INLINE_DATA_FL) == 0 {
            if (inode.size & (bsize as u64 - 1)) != 0 {
                bad_size = 5;
            } else {
                let nblock = (inode.size / bsize as u64) as i64;
                if nblock > pass1_last_block + 1 {
                    bad_size = 1;
                } else if (pass1_last_block + 1) - nblock > (fs.sb.raw[0xCD] as i64) {
                    bad_size = 2;
                }
            }
        }
    } else if pass1_last_init_lblock >= 0
        && inode.size < (pass1_last_init_lblock as u64).saturating_mul(bsize as u64)
        && (inode.flags & EXT4_VERITY_FL) == 0
    {
        bad_size = 3;
    } else if !(extent_fs && (inode.flags & EXT4_EXTENTS_FL) != 0)
        && inode.size > e2fsck_ext2_max_size(bsize)
    {
        bad_size = 4;
    } else if extent_fs
        && (inode.flags & EXT4_EXTENTS_FL) != 0
        && inode.size
            > (1u64
                .checked_shl(32 + fs.sb.log_block_size() + 10)
                .map(|v| v - 1)
                .unwrap_or(u64::MAX))
    {
        bad_size = 6;
    }

    if bad_size != 0 && !inode.is_symlink() {
        let expected_size = ((pass1_last_block + 1).max(0) as u64).saturating_mul(bsize as u64);
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            &format!(
                "Inode {ino}, i_size is {}, should be {expected_size}.  ",
                inode.size
            ),
            Some(PromptKind::Fix),
            true,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && !prompt.opt_no {
            inode.size = expected_size;
            if inode.is_reg()
                && expected_size >= 0x8000_0000
                && !fs.sb.has_ro_compat(RO_COMPAT_LARGE_FILE)
            {
                let rc = fs.sb.feature_ro_compat() | RO_COMPAT_LARGE_FILE;
                fs.sb.set_feature_ro_compat(rc);
                if fs.sb.rev_level() == EXT2_GOOD_OLD_REV {
                    fs.sb.set_rev_level(1);
                    fs.sb.set_first_ino(EXT2_GOOD_OLD_FIRST_INO);
                    w16(&mut fs.sb.raw, 0x58, 128);
                }
                fs.dirty_sb = true;
            }
            inode_dirty = true;
        }
    }

    let expected_512 = if fs.sb.has_ro_compat(RO_COMPAT_HUGE_FILE)
        && (inode.flags & EXT4_HUGE_FILE_FL) != 0
    {
        blk_cnt
    } else {
        blk_cnt * spb
    };
    let cur_iblocks = inode.effective_blocks_512(&fs.sb);
    if cur_iblocks != expected_512 {
        let ans = prompt.fix_problem(
            fs.sys,
            log,
            &format!(
                "Inode {ino}, i_blocks is {cur_iblocks}, should be {expected_512}.  "
            ),
            Some(PromptKind::Fix),
            true,
            false,
            false,
            None,
            fs_valid,
            problems_fixed,
        );
        if ans && !prompt.opt_no {
            if fs.sb.has_ro_compat(RO_COMPAT_HUGE_FILE) {
                inode.blocks_512 = expected_512;
            } else {
                inode.blocks_512 = (inode.blocks_512 & !0xFFFF_FFFF) | (expected_512 & 0xFFFF_FFFF);
            }
            inode_dirty = true;
        }
    }

    if inode_dirty && !prompt.opt_no {
        fs.write_inode(ino, inode)?;
        *was_changed = true;
    }
    Ok(CheckBlocksOutcome::Done)
}

#[allow(clippy::too_many_arguments)]
fn drain_inodes_pass1(
    inodes_to_process: &mut Vec<(u32, Inode, bool)>,
    fs: &mut Ext2Fs<'_>,
    prompt: &mut FsckPrompt,
    log: &mut Vec<u8>,
    fs_valid: &mut bool,
    problems_fixed: &mut bool,
    was_changed: &mut bool,
    opts: &FsckOpts,
    seen_blocks: &mut [Option<Vec<u8>>],
    seen_inodes: &mut [Option<Vec<u8>>],
    active_inodes: &mut BTreeSet<u32>,
    active_ino_list: &mut Vec<u32>,
    is_dir_inode: &mut BTreeSet<u32>,
    is_reg_inode: &mut BTreeSet<u32>,
    inode_bad_map: &mut BTreeSet<u32>,
    bad_file_acl_inodes: &mut BTreeSet<u32>,
    bad_symlinks: &mut BTreeSet<u32>,
    dir_list_inos: &mut Vec<u32>,
    grp_used_dirs: &mut [u32],
    pass1e_inos: &mut Vec<u32>,
    extent_depth_count: &mut [u32; 6],
    frag_files: &mut usize,
    frag_dirs: &mut usize,
    now_sec: u32,
) -> Result<bool, i32> {
    if inodes_to_process.is_empty() {
        return Ok(false);
    }
    inodes_to_process.sort_by(process_inode_cmp);
    let batch = core::mem::take(inodes_to_process);
    for (q_ino, mut q_iv, q_failed_csum) in batch {
        prompt.cur_ino = q_ino;
        match check_inode_blocks_pass1(
            fs,
            prompt,
            log,
            fs_valid,
            problems_fixed,
            was_changed,
            opts,
            seen_blocks,
            seen_inodes,
            active_inodes,
            active_ino_list,
            is_dir_inode,
            is_reg_inode,
            inode_bad_map,
            bad_file_acl_inodes,
            bad_symlinks,
            dir_list_inos,
            grp_used_dirs,
            pass1e_inos,
            extent_depth_count,
            frag_files,
            frag_dirs,
            now_sec,
            q_ino,
            &mut q_iv,
        )? {
            CheckBlocksOutcome::RestartPass1 => return Ok(true),
            CheckBlocksOutcome::Cleared => {}
            CheckBlocksOutcome::Done => {
                finish_inode_loop(
                    fs,
                    prompt,
                    log,
                    fs_valid,
                    problems_fixed,
                    was_changed,
                    q_ino,
                    q_failed_csum,
                )?;
            }
        }
    }
    Ok(false)
}

pub fn fsck_fs_on_open(fs: &mut Ext2Fs<'_>, opts: &FsckOpts) -> Result<FsckReport, i32> {
    let rw = fs.rw;
    if opts.superblock.is_none() && fs.master_sb_only {
        let ng_chk = fs.groups.len();
        let bsz_chk = fs.block_size();
        if ng_chk <= 1 || !fs.sb.bg_has_super(1) {
            fs.master_sb_only = true;
        } else {
            let (sb1, _, _, _) = fs.sb.super_and_bgd_loc(1);
            if let Some(blk1) = sb1 {
                let mut bsb = [0u8; 1024];
                if pread_exact(fs.sys, fs.fd, &mut bsb, fs.dev_offset + blk1 * bsz_chk as u64).is_ok()
                    && r16(&bsb, 0x38) == EXT2_SUPER_MAGIC
                    && r32(&bsb, 0x5C) == fs.sb.feature_compat()
                    && r32(&bsb, 0x60) == fs.sb.feature_incompat()
                    && r32(&bsb, 0x64) == fs.sb.feature_ro_compat()
                {
                    fs.master_sb_only = true;
                }
            }
        }
    }
    let label_bytes = if !opts.display_name.is_empty() {
        opts.display_name.clone()
    } else {
        let vn = fs.sb.volume_name();
        if !vn.is_empty() {
            vn
        } else if !opts.device_name.is_empty() {
            opts.device_name.clone()
        } else {
            b"filesystem".to_vec()
        }
    };
    let label_s = String_lossy(&label_bytes);

    let mut prompt = FsckPrompt::new(
        opts.yes || opts.prompt_opt_yes,
        opts.no,
        opts.preen,
        opts.stream_stdout,
        label_bytes.clone(),
    );
    prompt.yes_answers = opts.prompt_yes_answers;

    let mut log = Vec::new();
    let orig_valid_fs = opts
        .orig_valid_fs
        .unwrap_or_else(|| (fs.sb.state() & EXT2_VALID_FS) != 0);
    let mut fs_valid = opts.fs_valid_pre.unwrap_or(true);
    let mut problems_fixed = opts.pre_fixed;
    let mut was_changed = opts.was_changed_pre;

    if opts.convert_bmap && !prompt.opt_no && !fs.sb.has_incompat(INCOMPAT_EXTENTS) {
        let inc = fs.sb.feature_incompat() | INCOMPAT_EXTENTS;
        fs.sb.set_feature_incompat(inc);
        fs.dirty_sb = true;
        fs.master_sb_only = false;
        was_changed = true;
    }

    let mut restart_count = 0usize;
    'restart_passes: loop {
    restart_count += 1;
    let bsize = fs.block_size();
    let ng = fs.groups.len();
    let inodes_count = fs.sb.inodes_count() as usize;
    let blocks_count = fs.sb.blocks_count();
    let first_ino = fs.sb.first_ino();
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    let ipg = fs.sb.inodes_per_group() as usize;
    let cr_bits = fs.sb.cluster_ratio_bits();
    let cr = 1u64 << cr_bits;
    let _rsv_gdt_blocks = fs.sb.reserved_gdt_blocks() as usize;
    let it_blocks = fs.sb.itable_blocks_per_group();
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);

    let mut invalid_bbm = vec![false; ng];
    let mut invalid_ibm = vec![false; ng];
    let mut invalid_it = vec![false; ng];
    if opts.invalid_bitmaps_pre {
        for g in 0..ng {
            let (first_b, last_b) = if fs.sb.has_incompat(INCOMPAT_FLEX_BG) {
                (fdb, blocks_count.saturating_sub(1))
            } else {
                let gf = fs.group_first_block(g);
                let gc = fs.group_blocks_count(g) as u64;
                (gf, gf + gc.saturating_sub(1))
            };
            if fs.groups[g].block_bitmap == 0
                || fs.groups[g].block_bitmap < first_b
                || fs.groups[g].block_bitmap > last_b
            {
                invalid_bbm[g] = true;
            }
            if fs.groups[g].inode_bitmap == 0
                || fs.groups[g].inode_bitmap < first_b
                || fs.groups[g].inode_bitmap > last_b
            {
                invalid_ibm[g] = true;
            }
            if fs.groups[g].inode_table == 0
                || fs.groups[g].inode_table < first_b
                || fs.groups[g].inode_table.saturating_add((it_blocks as u64).saturating_sub(1))
                    > last_b
            {
                invalid_it[g] = true;
            }
        }
    }
    let old_bbm: Vec<u64> = fs.groups.iter().map(|gd| gd.block_bitmap).collect();
    let old_ibm: Vec<u64> = fs.groups.iter().map(|gd| gd.inode_bitmap).collect();
    let old_it: Vec<u64> = fs.groups.iter().map(|gd| gd.inode_table).collect();

    if rw && fs.sb.uuid() == [0u8; 16] && !has_mcsum {
        if opts.preen {
            prompt.emit(
                fs.sys,
                &mut log,
                format!("{label_s}: Filesystem did not have a UUID; generating one.\n").as_bytes(),
            );
        } else {
            prompt.emit(
                fs.sys,
                &mut log,
                b"Filesystem did not have a UUID; generating one.\n\n",
            );
        }
        let mut new_uuid = [0u8; 16];
        let _ = fs.sys.getrandom(&mut new_uuid);
        new_uuid[6] = (new_uuid[6] & 0x0F) | 0x40;
        new_uuid[8] = (new_uuid[8] & 0x3F) | 0x80;
        fs.sb.set_uuid(&new_uuid);
        fs.dirty_sb = true;
        if fs.sb.has_ro_compat(RO_COMPAT_GDT_CSUM) {
            fs.dirty_gdt = true;
        }
        let _ = fs.flush();
    }

    let (mut bad_blocks, bb_read_err) =
        e2fsck_read_bb_inode_list(fs, invalid_it.first().copied().unwrap_or(false));
    if restart_count == 1 {
        if let Some(msg) = bb_read_err {
            let pname = if opts.prog_name.is_empty() {
                "e2fsck"
            } else {
                core::str::from_utf8(&opts.prog_name).unwrap_or("e2fsck")
            };
            prompt.emit(
                fs.sys,
                &mut log,
                format!(
                    "{pname}: {msg} while reading bad blocks inode\n\
                     This doesn't bode well, but we'll try to go on...\n"
                )
                .as_bytes(),
            );
        }
    }

    let mut seen_blocks: Vec<Option<Vec<u8>>> = vec![None; ng];
    let mut seen_inodes: Vec<Option<Vec<u8>>> = vec![None; ng];

    let usr_q_ino = if fs.sb.has_ro_compat(RO_COMPAT_QUOTA) {
        let u = fs.sb.usr_quota_inum();
        if u == 0 { EXT2_USR_QUOTA_INO } else { u }
    } else {
        0
    };
    let grp_q_ino = if fs.sb.has_ro_compat(RO_COMPAT_QUOTA) {
        let g = fs.sb.grp_quota_inum();
        if g == 0 { EXT2_GRP_QUOTA_INO } else { g }
    } else {
        0
    };
    let prj_q_ino = if fs.sb.has_ro_compat(RO_COMPAT_PROJECT) {
        fs.sb.prj_quota_inum()
    } else {
        0
    };

    // Mark reserved inodes 1..first_ino (excluding EXT2_ROOT_INO) in seen_inodes
    for ino in 1..first_ino {
        if ino == EXT2_ROOT_INO {
            continue;
        }
        if let Some((g, off)) = fs.group_of_inode(ino) {
            set_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
        }
    }

    // Pass 1: Check inodes, blocks, and sizes
    if opts.verbose {
        prompt.emit(fs.sys, &mut log, b"Pass 1: Checking inodes, blocks, and sizes\n");
    }

    e2fsck_mark_table_blocks(
        fs,
        &mut prompt,
        &mut log,
        &mut fs_valid,
        &mut problems_fixed,
        &mut invalid_bbm,
        &mut invalid_ibm,
        &mut invalid_it,
    );
    if prompt.preen_halted {
        return Ok(finish_preen_halt(fs, log));
    }

    // Mark foreign-group metadata & MMP blocks in seen_blocks lazily (after mark_table_blocks)
    for g in 0..ng {
        let g_start = fs.group_first_block(g);
        let g_end = g_start + fs.group_blocks_count(g) as u64;
        let bbm_b = fs.groups[g].block_bitmap;
        if bbm_b != 0 && bbm_b >= fdb && bbm_b < blocks_count && (bbm_b < g_start || bbm_b >= g_end) {
            mark_seen_blk(&mut seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, bbm_b);
        }
        let ibm_b = fs.groups[g].inode_bitmap;
        if ibm_b != 0 && ibm_b >= fdb && ibm_b < blocks_count && (ibm_b < g_start || ibm_b >= g_end) {
            mark_seen_blk(&mut seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, ibm_b);
        }
        let it_start = fs.groups[g].inode_table;
        if it_start != 0
            && it_start >= fdb
            && it_start < blocks_count
            && (it_start < g_start || it_start + it_blocks as u64 > g_end)
        {
            for i in 0..it_blocks {
                let blk = it_start + i as u64;
                if blk >= fdb && blk < blocks_count && (blk < g_start || blk >= g_end) {
                    mark_seen_blk(&mut seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, blk);
                }
            }
        }
    }
    if fs.sb.has_incompat(INCOMPAT_MMP) && fs.sb.mmp_block() != 0 {
        let mb = fs.sb.mmp_block();
        mark_seen_blk(&mut seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, mb);
    }
    let meta_seen_blocks = seen_blocks.clone();

    let _has_meta_bg = fs.sb.has_incompat(INCOMPAT_META_BG);
    let mut active_inodes: BTreeSet<u32> = BTreeSet::new();
    let mut active_ino_list: Vec<u32> = Vec::new();
    let mut is_dir_inode: BTreeSet<u32> = BTreeSet::new();
    let mut is_reg_inode: BTreeSet<u32> = BTreeSet::new();
    let mut inode_bad_map: BTreeSet<u32> = BTreeSet::new();
    let mut actual_links: BTreeMap<u32, u16> = BTreeMap::new();
    let mut grp_used_dirs = vec![0u32; ng];
    let mut dir_list_inos = Vec::new();
    let mut bad_file_acl_inodes: BTreeSet<u32> = BTreeSet::new();
    let mut bad_symlinks: BTreeSet<u32> = BTreeSet::new();
    let mut bb_inodes: BTreeSet<u32> = BTreeSet::new();
    let mut inodes_to_process: Vec<(u32, Inode, bool)> = Vec::new();
    let mut frag_files = 0usize;
    let mut frag_dirs = 0usize;
    let mut extent_depth_count = [0u32; 6];
    let mut pass1e_inos: Vec<u32> = Vec::new();
    let spb = (bsize / 512) as u64;
    let isize = fs.sb.inode_size();
    let now_i64 = e2fsck_now_i64(fs.sys);
    let now_sec = now_i64 as u32;
    let low_dtime_check = {
        let ic = fs.sb.inodes_count();
        let wt = fs.sb.wtime();
        let mt = fs.sb.mtime();
        let kt = fs.sb.mkfs_time();
        !((wt != 0 && wt < ic) || (mt != 0 && mt < ic) || (kt != 0 && kt < ic))
    };
    let orphan_ino_pass1 = fs.sb.orphan_file_inum();
    let mut extent_fs = fs.sb.has_incompat(INCOMPAT_EXTENTS);
    let mut inlinedata_fs = fs.sb.has_incompat(INCOMPAT_INLINE_DATA);
    let casefold_fs = fs.sb.has_incompat(INCOMPAT_CASEFOLD);
    for g in 0..ng {
        if g > 0 && (fs.groups[g].flags & BG_INODE_UNINIT) != 0 {
            continue;
        }
        let it_blk = fs.groups[g].inode_table;
        if invalid_it[g] || it_blk == 0 || it_blk < fdb || it_blk.saturating_add(it_blocks as u64) > blocks_count {
            continue;
        }
        let unused = if (fs.sb.has_ro_compat(RO_COMPAT_GDT_CSUM) || has_mcsum)
            && (fs.groups[g].itable_unused as usize) <= ipg
        {
            fs.groups[g].itable_unused as usize
        } else {
            0
        };
        let active_in_grp = ipg - unused;
        if active_in_grp == 0 {
            continue;
        }
        let byte_len = active_in_grp * isize;
        let mut it_buf = vec![0u8; byte_len];
        pread_exact(
            fs.sys,
            fs.fd,
            &mut it_buf,
            fs.dev_offset + it_blk * bsize as u64,
        )?;
        let insane_iblocks = check_inode_block_sanity(
            &fs.sb,
            &it_buf,
            active_in_grp,
            g * ipg + 1,
            &bad_blocks,
            it_blk,
            inodes_count,
        );
        for off in 0..active_in_grp {
            let ino = g * ipg + off + 1;
            if ino > inodes_count {
                break;
            }
            let ino_u32 = ino as u32;
            prompt.cur_ino = ino_u32;
            let ino_blk_idx = (off * isize) / bsize;
            let ino_blk = it_blk + ino_blk_idx as u64;
            if bad_blocks.contains(&ino_blk) {
                if ino_u32 == EXT2_BAD_INO {
                    let ans = prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        "Bad block list says the bad block list inode is bad.  ",
                        Some(PromptKind::ClearInode),
                        false,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    );
                    if ans && !prompt.opt_no {
                        let z = Inode::default();
                        fs.write_inode(EXT2_BAD_INO, &z)?;
                        was_changed = true;
                        fs.skip_gdt_csum_update = false;
                        let _ = fs.flush();
                        prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
                        continue 'restart_passes;
                    }
                }
                bb_inodes.insert(ino_u32);
                set_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                continue;
            }
            let raw_ino = &it_buf[off * isize..(off + 1) * isize];
            let mut inode = Inode::decode(raw_ino);
            let mut failed_csum = has_mcsum && !verify_raw_inode_csum(&fs.sb, ino_u32, raw_ino);

            // PR_1_INODE_IS_GARBAGE (e2fsck/pass1.c:1485)
            if failed_csum
                && insane_iblocks.get(ino_blk_idx).copied().unwrap_or(false)
                && inode.links_count > 0
            {
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!("Inode {ino} seems to contain garbage.  "),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if ans && !prompt.opt_no {
                    let mut z = Inode::default();
                    if ino_u32 >= first_ino {
                        z.dtime = now_sec;
                    }
                    fs.write_inode(ino_u32, &z)?;
                    was_changed = true;
                    inode = z;
                    failed_csum = false;
                }
            }

            // PR_1_LOW_DTIME (e2fsck/pass1.c:1510)
            if inode.dtime != 0 && low_dtime_check && inode.dtime < fs.sb.inodes_count() {
                if !prompt.latched.contains_key(&LatchId::LowDtime) {
                    let lans = prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        "Inodes that were part of a corrupted orphan linked list found.  ",
                        Some(PromptKind::Fix),
                        true,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    );
                    prompt.latched.insert(LatchId::LowDtime, Some(lans));
                }
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!("Inode {ino} was part of the orphaned inode list.  "),
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    Some(LatchId::LowDtime),
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if ans && !prompt.opt_no {
                    inode.dtime = if inode.links_count > 0 { 0 } else { now_sec };
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
            }

            let is_q_or_orphan = (usr_q_ino != 0 && ino_u32 == usr_q_ino)
                || (grp_q_ino != 0 && ino_u32 == grp_q_ino)
                || (prj_q_ino != 0 && ino_u32 == prj_q_ino)
                || (orphan_ino_pass1 != 0 && ino_u32 == orphan_ino_pass1);

            if inode.links_count == 0 && ino_u32 >= first_ino && !is_q_or_orphan {
                if inode.dtime == 0 && inode.mode != 0 {
                    let ans = prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!("Deleted inode {ino} has zero dtime.  "),
                        Some(PromptKind::Fix),
                        true,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    );
                    if ans && !prompt.opt_no {
                        inode.dtime = now_sec;
                        fs.write_inode(ino_u32, &inode)?;
                        was_changed = true;
                        failed_csum = false;
                    }
                }
                finish_inode_loop(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    ino_u32,
                    failed_csum,
                )?;
                continue;
            }

            // Feature flag checks on active & reserved inodes (pass1.c:1545-1688)
            if (inode.flags & EXT4_CASEFOLD_FL) != 0 {
                let clear_cf = if !inode.is_dir() {
                    prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Inode {ino} has the casefold flag set but is not a directory.  "
                        ),
                        Some(PromptKind::ClearFlag),
                        false,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                } else if !casefold_fs {
                    let dir_p = e2fsck_pathname(fs, 0, ino_u32);
                    prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Directory {dir_p} has the casefold flag, but the\ncasefold feature is not enabled.  "
                        ),
                        Some(PromptKind::ClearFlag),
                        false,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                } else {
                    false
                };
                if clear_cf && !prompt.opt_no {
                    inode.flags &= !EXT4_CASEFOLD_FL;
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
            }

            if (inode.flags & EXT4_EA_INODE_FL) != 0 && !inode.is_reg() {
                if prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!(
                        "Inode {ino} has the ea_inode flag set but is not a regular file.  "
                    ),
                    Some(PromptKind::ClearFlag),
                    false,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                ) && !prompt.opt_no
                {
                    inode.flags &= !EXT4_EA_INODE_FL;
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
            }

            if (inode.flags & EXT4_INLINE_DATA_FL) != 0
                && !inlinedata_fs
                && ino_u32 >= first_ino
            {
                let has_sysdata = isize > 128
                    && inode.extra_isize >= 4
                    && (inode.extra_isize as usize) <= isize - 128
                    && fs
                        .ea_read_all(&inode, false)
                        .iter()
                        .any(|(k, _)| k.as_slice() == b"system.data");
                if has_sysdata
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Inode {ino} has inline data, but superblock is missing INLINE_DATA feature\n"
                        ),
                        Some(PromptKind::Fix),
                        true,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    let inc = fs.sb.feature_incompat() | INCOMPAT_INLINE_DATA;
                    fs.sb.set_feature_incompat(inc);
                    fs.dirty_sb = true;
                    inlinedata_fs = true;
                } else if prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!(
                        "Inode {ino} has INLINE_DATA_FL flag on filesystem without inline data support.\n"
                    ),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                ) && !prompt.opt_no
                {
                    let mut z = Inode::default();
                    z.dtime = now_sec;
                    fs.write_inode(ino_u32, &z)?;
                    clear_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                    was_changed = true;
                    continue;
                }
            }

            if (inode.flags & EXT4_EXTENTS_FL) != 0
                && !extent_fs
                && (inode.links_count != 0
                    || ino_u32 == EXT2_BAD_INO
                    || ino_u32 == EXT2_ROOT_INO
                    || ino_u32 == EXT2_JOURNAL_INO)
            {
                let rb = inode.inline_bytes();
                let valid_ext_hdr = r16(&rb, 0) == EXT3_EXT_MAGIC
                    && r16(&rb, 4) == 4
                    && r16(&rb, 2) <= 4
                    && r16(&rb, 6) <= 5;
                if valid_ext_hdr
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Inode {ino} is in extent format, but superblock is missing EXTENTS feature\n"
                        ),
                        Some(PromptKind::Fix),
                        false,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    let inc = fs.sb.feature_incompat() | INCOMPAT_EXTENTS;
                    fs.sb.set_feature_incompat(inc);
                    fs.dirty_sb = true;
                    extent_fs = true;
                } else if prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!(
                        "Inode {ino} has EXTENTS_FL flag set on filesystem without extents support.\n"
                    ),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                ) && !prompt.opt_no
                {
                    let mut z = Inode::default();
                    if ino_u32 >= first_ino {
                        z.dtime = now_sec;
                    }
                    fs.write_inode(ino_u32, &z)?;
                    if ino_u32 == EXT2_BAD_INO {
                        set_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                        bad_blocks.clear();
                    } else if ino_u32 >= first_ino {
                        clear_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                    }
                    was_changed = true;
                    continue;
                }
            }

            if ino_u32 == EXT2_BAD_INO {
                if (failed_csum
                    || inode.mode != 0
                    || inode.uid != 0
                    || inode.gid != 0
                    || inode.links_count != 0
                    || (inode.flags & EXT4_INLINE_DATA_FL) != 0
                    || inode.file_acl != 0)
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        "The bad block inode looks invalid.  ",
                        Some(PromptKind::Clear),
                        false,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    inode = Inode::default();
                    fs.write_inode(EXT2_BAD_INO, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                    bad_blocks.clear();
                }
                process_bad_block_inode_pass1(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    &mut seen_blocks,
                    &meta_seen_blocks,
                    &mut bad_blocks,
                    &mut invalid_bbm,
                    &mut invalid_ibm,
                    &old_bbm,
                    &old_ibm,
                    &old_it,
                    &mut inode,
                )?;
                if prompt.preen_halted {
                    return Ok(finish_preen_halt(fs, log));
                }
                set_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                finish_inode_loop(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    ino_u32,
                    failed_csum,
                )?;
                continue;
            } else if ino_u32 == EXT2_ROOT_INO {
                if !inode.is_dir() {
                    let ans = prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        "Root inode is not a directory.  ",
                        Some(PromptKind::Clear),
                        false,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    );
                    if ans && !prompt.opt_no {
                        let z = Inode::default();
                        fs.write_inode(EXT2_ROOT_INO, &z)?;
                        was_changed = true;
                        clear_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                        continue;
                    }
                }
                if inode.dtime != 0 && inode.links_count != 0 {
                    let ans = prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        "Root inode has dtime set (probably due to old mke2fs).  ",
                        Some(PromptKind::Fix),
                        true,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    );
                    if ans && !prompt.opt_no {
                        inode.dtime = 0;
                        fs.write_inode(EXT2_ROOT_INO, &inode)?;
                        was_changed = true;
                        failed_csum = false;
                    }
                }
            } else if ino_u32 == EXT2_JOURNAL_INO {
                set_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                if fs.sb.has_compat(COMPAT_HAS_JOURNAL)
                    && fs.sb.journal_inum() == EXT2_JOURNAL_INO
                {
                    if !inode.is_reg()
                        && prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            "Journal inode is not regular file.  ",
                            Some(PromptKind::Fix),
                            true,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        )
                        && !prompt.opt_no
                    {
                        inode.mode = S_IFREG;
                        fs.write_inode(EXT2_JOURNAL_INO, &inode)?;
                        was_changed = true;
                        failed_csum = false;
                    }
                    active_inodes.insert(EXT2_JOURNAL_INO);
                    active_ino_list.push(EXT2_JOURNAL_INO);
                    is_reg_inode.insert(EXT2_JOURNAL_INO);
                    match check_inode_blocks_pass1(
                        fs,
                        &mut prompt,
                        &mut log,
                        &mut fs_valid,
                        &mut problems_fixed,
                        &mut was_changed,
                        opts,
                        &mut seen_blocks,
                        &mut seen_inodes,
                        &mut active_inodes,
                        &mut active_ino_list,
                        &mut is_dir_inode,
                        &mut is_reg_inode,
                        &mut inode_bad_map,
                        &mut bad_file_acl_inodes,
                        &mut bad_symlinks,
                        &mut dir_list_inos,
                        &mut grp_used_dirs,
                        &mut pass1e_inos,
                        &mut extent_depth_count,
                        &mut frag_files,
                        &mut frag_dirs,
                        now_sec,
                        ino_u32,
                        &mut inode,
                    )? {
                        CheckBlocksOutcome::RestartPass1 => {
                            fs.skip_gdt_csum_update = false;
                            let _ = fs.flush();
                            prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
                            continue 'restart_passes;
                        }
                        CheckBlocksOutcome::Cleared => {}
                        CheckBlocksOutcome::Done => {
                            finish_inode_loop(
                                fs,
                                &mut prompt,
                                &mut log,
                                &mut fs_valid,
                                &mut problems_fixed,
                                &mut was_changed,
                                ino_u32,
                                failed_csum,
                            )?;
                        }
                    }
                    continue;
                }
                if (inode.mode != 0
                    || inode.links_count != 0
                    || inode.blocks_512 != 0
                    || inode.size != 0
                    || inode.block != [0u32; 15])
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        "Journal inode is not in use, but contains data.  ",
                        Some(PromptKind::Clear),
                        true,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    let z = Inode::default();
                    fs.write_inode(EXT2_JOURNAL_INO, &z)?;
                    was_changed = true;
                    failed_csum = false;
                }
                finish_inode_loop(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    ino_u32,
                    failed_csum,
                )?;
                continue;
            } else if is_q_or_orphan {
                set_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                let is_orphan_slot = orphan_ino_pass1 != 0 && ino_u32 == orphan_ino_pass1;
                let active_special = if is_orphan_slot {
                    fs.sb.has_compat(COMPAT_ORPHAN_FILE)
                } else {
                    fs.sb.has_ro_compat(RO_COMPAT_QUOTA)
                        && ((fs.sb.usr_quota_inum() != 0 && ino_u32 == fs.sb.usr_quota_inum())
                            || (fs.sb.grp_quota_inum() != 0 && ino_u32 == fs.sb.grp_quota_inum())
                            || (fs.sb.prj_quota_inum() != 0 && ino_u32 == fs.sb.prj_quota_inum()))
                };
                if active_special {
                    if !inode.is_reg()
                        && prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            if is_orphan_slot {
                                format!("Orphan file inode {ino} is not regular file.  ")
                            } else {
                                alloc::string::String::from(
                                    "Quota inode is not a regular file.  ",
                                )
                            }
                            .as_str(),
                            Some(PromptKind::Clear),
                            true,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        )
                        && !prompt.opt_no
                    {
                        inode.mode = S_IFREG;
                        fs.write_inode(ino_u32, &inode)?;
                        was_changed = true;
                        failed_csum = false;
                    }
                    active_inodes.insert(ino_u32);
                    active_ino_list.push(ino_u32);
                    is_reg_inode.insert(ino_u32);
                    if check_inode_blocks_pass1(
                        fs,
                        &mut prompt,
                        &mut log,
                        &mut fs_valid,
                        &mut problems_fixed,
                        &mut was_changed,
                        opts,
                        &mut seen_blocks,
                        &mut seen_inodes,
                        &mut active_inodes,
                        &mut active_ino_list,
                        &mut is_dir_inode,
                        &mut is_reg_inode,
                        &mut inode_bad_map,
                        &mut bad_file_acl_inodes,
                        &mut bad_symlinks,
                        &mut dir_list_inos,
                        &mut grp_used_dirs,
                        &mut pass1e_inos,
                        &mut extent_depth_count,
                        &mut frag_files,
                        &mut frag_dirs,
                        now_sec,
                        ino_u32,
                        &mut inode,
                    )? == CheckBlocksOutcome::RestartPass1
                    {
                        fs.skip_gdt_csum_update = false;
                        let _ = fs.flush();
                        prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
                        continue 'restart_passes;
                    }
                    finish_inode_loop(
                        fs,
                        &mut prompt,
                        &mut log,
                        &mut fs_valid,
                        &mut problems_fixed,
                        &mut was_changed,
                        ino_u32,
                        failed_csum,
                    )?;
                    continue;
                }
                if (inode.links_count != 0 || inode.blocks_512 != 0 || inode.block[0] != 0)
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        if is_orphan_slot {
                            format!("Orphan file inode {ino} is not in use, but contains data.  ")
                        } else {
                            alloc::string::String::from(
                                "Quota inode is not in use, but contains data.  ",
                            )
                        }
                        .as_str(),
                        Some(PromptKind::Clear),
                        true,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    let z = Inode::default();
                    fs.write_inode(ino_u32, &z)?;
                    was_changed = true;
                    failed_csum = false;
                }
                finish_inode_loop(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    ino_u32,
                    failed_csum,
                )?;
                continue;
            } else if ino_u32 < first_ino {
                set_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
                let bad_resv = if ino_u32 == 5 {
                    inode.is_dir()
                } else if ino_u32 == EXT2_RESIZE_INO {
                    inode.mode != 0 && !inode.is_reg()
                } else {
                    inode.mode != 0
                };
                if bad_resv {
                    let rdesc = e2fsck_pathname(fs, 0, ino_u32);
                    if prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!("Reserved inode {ino} ({rdesc}) has invalid mode.  "),
                        Some(PromptKind::Clear),
                        true,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    ) && !prompt.opt_no
                    {
                        inode.mode = 0;
                        fs.write_inode(ino_u32, &inode)?;
                        was_changed = true;
                        failed_csum = false;
                    }
                }
                if (ino_u32 == EXT2_RESIZE_INO || ino_u32 == 5)
                    && inode.mode != 0
                    && inode.links_count != 0
                {
                    active_inodes.insert(ino_u32);
                    active_ino_list.push(ino_u32);
                }
                if check_inode_blocks_pass1(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    opts,
                    &mut seen_blocks,
                    &mut seen_inodes,
                    &mut active_inodes,
                    &mut active_ino_list,
                    &mut is_dir_inode,
                    &mut is_reg_inode,
                    &mut inode_bad_map,
                    &mut bad_file_acl_inodes,
                    &mut bad_symlinks,
                    &mut dir_list_inos,
                    &mut grp_used_dirs,
                    &mut pass1e_inos,
                    &mut extent_depth_count,
                    &mut frag_files,
                    &mut frag_dirs,
                    now_sec,
                    ino_u32,
                    &mut inode,
                )? == CheckBlocksOutcome::RestartPass1
                {
                    fs.skip_gdt_csum_update = false;
                    let _ = fs.flush();
                    prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
                    continue 'restart_passes;
                }
                finish_inode_loop(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    ino_u32,
                    failed_csum,
                )?;
                continue;
            }

            if inode.links_count == 0 {
                finish_inode_loop(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    ino_u32,
                    failed_csum,
                )?;
                continue;
            }

            // PR_1_SET_DTIME (pass1.c:1921)
            if inode.dtime != 0 {
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!("Inode {ino} is in use, but has dtime set.  "),
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if ans && !prompt.opt_no {
                    inode.dtime = 0;
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
            }

            set_bit(ensure_seen_ino(&mut seen_inodes, g, bsize, ipg), off);
            active_inodes.insert(ino_u32);
            active_ino_list.push(ino_u32);

            if inode.faddr != 0
                || (!fs.sb.has_incompat(INCOMPAT_LARGEDIR)
                    && inode.is_dir()
                    && (inode.size >> 32) != 0)
            {
                inode_bad_map.insert(ino_u32);
            }
            if !fs.sb.has_incompat(INCOMPAT_64BIT) && (inode.file_acl >> 32) != 0 {
                inode_bad_map.insert(ino_u32);
            }
            if !fs.sb.has_ro_compat(RO_COMPAT_HUGE_FILE) && (inode.blocks_512 >> 32) != 0 {
                inode_bad_map.insert(ino_u32);
            }

            // check_inode_extra_space (pass1.c:630-699)
            if isize > 128 {
                let max_extra = isize - 128;
                if inode.extra_isize != 0
                    && (inode.extra_isize < 4
                        || (inode.extra_isize as usize) > max_extra
                        || (inode.extra_isize & 3) != 0)
                {
                    let ans = prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Inode {ino} has a extra size ({}) which is invalid\n",
                            inode.extra_isize
                        ),
                        Some(PromptKind::Fix),
                        true,
                        true,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    );
                    if ans && !prompt.opt_no {
                        if inode.extra_isize < 4 || (inode.extra_isize as usize) > max_extra {
                            inode.extra_isize = fs.sb.want_extra_isize();
                        } else {
                            inode.extra_isize = (inode.extra_isize + 3) & !3;
                        }
                        fs.write_inode(ino_u32, &inode)?;
                        was_changed = true;
                        failed_csum = false;
                    }
                }
                if (inode.extra_isize as usize) < max_extra.saturating_sub(4)
                    && now_i64 < (2i64 << 32)
                {
                    let bad_a = (inode.atime & 0x8000_0000) != 0 && (inode.atime_extra & 3) == 3;
                    let bad_c = (inode.ctime & 0x8000_0000) != 0 && (inode.ctime_extra & 3) == 3;
                    let bad_m = (inode.mtime & 0x8000_0000) != 0 && (inode.mtime_extra & 3) == 3;
                    let bad_cr =
                        (inode.crtime & 0x8000_0000) != 0 && (inode.crtime_extra & 3) == 3;
                    if bad_a || bad_c || bad_m || bad_cr {
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!(
                                "Timestamp(s) on inode {ino} beyond 2310-04-04 are likely pre-1970.\n"
                            ),
                            Some(PromptKind::Fix),
                            true,
                            true,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            if bad_a {
                                inode.atime_extra &= !3;
                            }
                            if bad_c {
                                inode.ctime_extra &= !3;
                            }
                            if bad_m {
                                inode.mtime_extra &= !3;
                            }
                            if bad_cr {
                                inode.crtime_extra &= !3;
                            }
                            fs.write_inode(ino_u32, &inode)?;
                            was_changed = true;
                            failed_csum = false;
                        }
                    }
                }
            }

            if extent_fs
                && (inode.flags & EXT4_EXTENTS_FL) != 0
                && inode.is_symlink()
                && !inode.has_valid_blocks(&fs.sb)
            {
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!("Fast symlink {ino} has EXTENT_FL set.  "),
                    Some(PromptKind::Clear),
                    false,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if ans && !prompt.opt_no {
                    inode.flags &= !EXT4_EXTENTS_FL;
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
            }

            let fmt = inode.mode & S_IFMT;
            let mut skip_check_blocks = false;
            if fmt == S_IFDIR {
                is_dir_inode.insert(ino_u32);
                grp_used_dirs[g] += 1;
                dir_list_inos.push(ino_u32);
            } else if fmt == S_IFREG {
                is_reg_inode.insert(ino_u32);
            } else if matches!(fmt, S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
                && check_device_inode(&inode)
            {
                if (inode.flags & (EXT4_EXTENTS_FL | EXT4_INLINE_DATA_FL)) != 0
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Special (device/socket/fifo) file (inode {ino}) has extents\nor inline-data flag set.  "
                        ),
                        Some(PromptKind::Clear),
                        true,
                        false,
                        true,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    inode.flags &= !(EXT4_EXTENTS_FL | EXT4_INLINE_DATA_FL);
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
                if (inode.flags & (EXT2_IMMUTABLE_FL | EXT2_APPEND_FL)) != 0
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Special (device/socket/fifo/symlink) file (inode {ino}) has immutable\nor append-only flag set.  "
                        ),
                        Some(PromptKind::Clear),
                        true,
                        false,
                        true,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    inode.flags &= !(EXT2_IMMUTABLE_FL | EXT2_APPEND_FL);
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
                if inode.size != 0
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!("Special (device/socket/fifo) inode {ino} has non-zero size.  "),
                        Some(PromptKind::Fix),
                        true,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    inode.size = 0;
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
            } else if fmt == S_IFLNK && check_valid_symlink(fs, ino_u32, &inode) {
                if (inode.flags & (EXT2_IMMUTABLE_FL | EXT2_APPEND_FL)) != 0
                    && prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Special (device/socket/fifo/symlink) file (inode {ino}) has immutable\nor append-only flag set.  "
                        ),
                        Some(PromptKind::Clear),
                        true,
                        false,
                        true,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    )
                    && !prompt.opt_no
                {
                    inode.flags &= !(EXT2_IMMUTABLE_FL | EXT2_APPEND_FL);
                    fs.write_inode(ino_u32, &inode)?;
                    was_changed = true;
                    failed_csum = false;
                }
                if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
                    finish_inode_loop(
                        fs,
                        &mut prompt,
                        &mut log,
                        &mut fs_valid,
                        &mut problems_fixed,
                        &mut was_changed,
                        ino_u32,
                        failed_csum,
                    )?;
                    continue;
                } else if inode.is_fast_symlink_canonical() {
                    if check_inode_blocks_pass1(
                        fs,
                        &mut prompt,
                        &mut log,
                        &mut fs_valid,
                        &mut problems_fixed,
                        &mut was_changed,
                        opts,
                        &mut seen_blocks,
                        &mut seen_inodes,
                        &mut active_inodes,
                        &mut active_ino_list,
                        &mut is_dir_inode,
                        &mut is_reg_inode,
                        &mut inode_bad_map,
                        &mut bad_file_acl_inodes,
                        &mut bad_symlinks,
                        &mut dir_list_inos,
                        &mut grp_used_dirs,
                        &mut pass1e_inos,
                        &mut extent_depth_count,
                        &mut frag_files,
                        &mut frag_dirs,
                        now_sec,
                        ino_u32,
                        &mut inode,
                    )? == CheckBlocksOutcome::RestartPass1
                    {
                        fs.skip_gdt_csum_update = false;
                        let _ = fs.flush();
                        prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
                        continue 'restart_passes;
                    }
                    finish_inode_loop(
                        fs,
                        &mut prompt,
                        &mut log,
                        &mut fs_valid,
                        &mut problems_fixed,
                        &mut was_changed,
                        ino_u32,
                        failed_csum,
                    )?;
                    continue;
                }
            } else {
                inode_bad_map.insert(ino_u32);
                if fmt == S_IFLNK {
                    bad_symlinks.insert(ino_u32);
                }
                skip_check_blocks = false;
            }
            let _ = skip_check_blocks;

            if (inode.flags & (EXT4_EXTENTS_FL | EXT4_INLINE_DATA_FL)) == 0
                && (inode.block[12] != 0
                    || inode.block[13] != 0
                    || inode.block[14] != 0
                    || inode.effective_file_acl(&fs.sb) != 0)
            {
                inodes_to_process.push((ino_u32, inode, failed_csum));
                if inodes_to_process.len() >= 1024
                    && drain_inodes_pass1(
                        &mut inodes_to_process,
                        fs,
                        &mut prompt,
                        &mut log,
                        &mut fs_valid,
                        &mut problems_fixed,
                        &mut was_changed,
                        opts,
                        &mut seen_blocks,
                        &mut seen_inodes,
                        &mut active_inodes,
                        &mut active_ino_list,
                        &mut is_dir_inode,
                        &mut is_reg_inode,
                        &mut inode_bad_map,
                        &mut bad_file_acl_inodes,
                        &mut bad_symlinks,
                        &mut dir_list_inos,
                        &mut grp_used_dirs,
                        &mut pass1e_inos,
                        &mut extent_depth_count,
                        &mut frag_files,
                        &mut frag_dirs,
                        now_sec,
                    )?
                {
                    fs.skip_gdt_csum_update = false;
                    let _ = fs.flush();
                    prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
                    continue 'restart_passes;
                }
            } else {
                match check_inode_blocks_pass1(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    opts,
                    &mut seen_blocks,
                    &mut seen_inodes,
                    &mut active_inodes,
                    &mut active_ino_list,
                    &mut is_dir_inode,
                    &mut is_reg_inode,
                    &mut inode_bad_map,
                    &mut bad_file_acl_inodes,
                    &mut bad_symlinks,
                    &mut dir_list_inos,
                    &mut grp_used_dirs,
                    &mut pass1e_inos,
                    &mut extent_depth_count,
                    &mut frag_files,
                    &mut frag_dirs,
                    now_sec,
                    ino_u32,
                    &mut inode,
                )? {
                    CheckBlocksOutcome::RestartPass1 => {
                        fs.skip_gdt_csum_update = false;
                        let _ = fs.flush();
                        prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
                        continue 'restart_passes;
                    }
                    CheckBlocksOutcome::Cleared => {}
                    CheckBlocksOutcome::Done => {
                        finish_inode_loop(
                            fs,
                            &mut prompt,
                            &mut log,
                            &mut fs_valid,
                            &mut problems_fixed,
                            &mut was_changed,
                            ino_u32,
                            failed_csum,
                        )?;
                    }
                }
            }
        }
    }
    if drain_inodes_pass1(
        &mut inodes_to_process,
        fs,
        &mut prompt,
        &mut log,
        &mut fs_valid,
        &mut problems_fixed,
        &mut was_changed,
        opts,
        &mut seen_blocks,
        &mut seen_inodes,
        &mut active_inodes,
        &mut active_ino_list,
        &mut is_dir_inode,
        &mut is_reg_inode,
        &mut inode_bad_map,
        &mut bad_file_acl_inodes,
        &mut bad_symlinks,
        &mut dir_list_inos,
        &mut grp_used_dirs,
        &mut pass1e_inos,
        &mut extent_depth_count,
        &mut frag_files,
        &mut frag_dirs,
        now_sec,
    )? {
        fs.skip_gdt_csum_update = false;
        let _ = fs.flush();
        prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
        continue 'restart_passes;
    }
    let fragmented = frag_files + frag_dirs;

    if !pass1e_inos.is_empty() && !prompt.opt_no {
        if opts.verbose {
            prompt.emit(fs.sys, &mut log, b"Pass 1E: Optimizing extent trees\n");
        }
        for opt_ino in pass1e_inos {
            if let Ok(mut iv) = fs.read_inode(opt_ino) {
                if let Ok((leaves, old_metas)) = fs.collect_inode_blocks(&iv) {
                    let mut merged: Vec<ExtentLeaf> = Vec::with_capacity(leaves.len());
                    for lf in leaves {
                        if let Some(prev) = merged.last_mut() {
                            if !prev.is_uninit()
                                && !lf.is_uninit()
                                && lf.ee_block == prev.ee_block + prev.actual_len()
                                && lf.ee_start == prev.ee_start + prev.actual_len() as u64
                                && prev.actual_len() + lf.actual_len() <= 32768
                            {
                                prev.ee_len = (prev.actual_len() + lf.actual_len()) as u16;
                                continue;
                            }
                        }
                        merged.push(lf);
                    }
                    let mut data_clusters = Vec::new();
                    for lf in &merged {
                        for k in 0..lf.actual_len() as u64 {
                            let b = lf.ee_start + k;
                            if b >= fdb && b < blocks_count {
                                let c = (b - fdb) >> cr_bits;
                                if !data_clusters.contains(&c) {
                                    data_clusters.push(c);
                                }
                            }
                        }
                    }
                    let mut freed_mclusts = Vec::new();
                    for m in old_metas {
                        if m >= fdb && m < blocks_count {
                            let mc = (m - fdb) >> cr_bits;
                            if !data_clusters.contains(&mc) && !freed_mclusts.contains(&mc) {
                                freed_mclusts.push(mc);
                                let g = ((m - fdb) / bpg) as usize;
                                let idx = (((m - fdb) % bpg) >> cr_bits) as usize;
                                clear_seen_blk(&mut seen_blocks, fs, g, idx);
                                let _ = fs.free_block(m);
                                iv.blocks_512 = iv.blocks_512.saturating_sub(cr * spb);
                            }
                        }
                    }
                    let save_ea = iv.file_acl;
                    iv.init_extent_root();
                    iv.file_acl = save_ea;
                    if let Ok(mut new_tree) = ExtentNode::load(fs, &iv) {
                        for lf in merged {
                            let _ = new_tree.insert_leaf(fs, opt_ino, &mut iv, lf);
                        }
                        let _ = new_tree.save(fs, opt_ino, &mut iv);
                        let _ = fs.write_inode(opt_ino, &iv);
                        was_changed = true;
                        if let Ok((_, new_metas)) = fs.collect_inode_blocks(&iv) {
                            for nm in new_metas {
                                mark_seen_blk(&mut seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, nm);
                            }
                        }
                    }
                }
            }
        }
    }

    let allow_fix_now = !prompt.opt_no;
    let alloc_from_seen =
        |seen: &mut [Option<Vec<u8>>], fs: &mut Ext2Fs<'_>, goal_start: u64| -> Option<u64> {
            let start_g = if goal_start >= fdb && goal_start < blocks_count {
                ((goal_start - fdb) / bpg) as usize
            } else {
                0
            };
            for off_g in 0..ng {
                let g = (start_g + off_g) % ng;
                let g_cl = (fs.group_blocks_count(g) as u64 >> cr_bits) as usize;
                let start_c = if off_g == 0 && goal_start >= fs.group_first_block(g) {
                    ((goal_start - fs.group_first_block(g)) >> cr_bits) as usize
                } else {
                    0
                };
                for c in start_c..g_cl {
                    if !test_seen_blk(seen, fs, g, c) {
                        let b = fdb + (g as u64) * bpg + ((c as u64) << cr_bits);
                        mark_seen_blk(seen, fs, fdb, blocks_count, bpg, cr_bits, b);
                        return Some(b);
                    }
                }
            }
            None
        };
    let mut root_repair_blk: Option<u64> = if allow_fix_now && !active_inodes.contains(&EXT2_ROOT_INO) {
        alloc_from_seen(&mut seen_blocks, fs, fdb)
    } else {
        None
    };
    let need_lnf_reserve = allow_fix_now
        && (!active_inodes.contains(&EXT2_ROOT_INO)
            || fs
                .dir_lookup(EXT2_ROOT_INO, b"lost+found")
                .ok()
                .flatten()
                .is_none());
    let mut pass1_lnf_repair_blk: Option<u64> = if need_lnf_reserve {
        alloc_from_seen(&mut seen_blocks, fs, fdb)
    } else {
        None
    };

    if restart_count <= 2 {
        match e2fsck_handle_fs_bad_blocks(
            fs,
            &mut prompt,
            &mut log,
            &mut fs_valid,
            &mut was_changed,
            &mut seen_blocks,
            ensure_seen_blk_unit,
            test_seen_blk,
            mark_seen_blk,
            &bad_blocks,
            &invalid_bbm,
            &invalid_ibm,
            &invalid_it,
            &old_bbm,
            &old_ibm,
            &old_it,
        ) {
            Ok(true) => {
                if !prompt.opt_no {
                    let st = fs.sb.state() & !EXT2_VALID_FS;
                    fs.sb.set_state(st);
                    fs.flush()?;
                    fs.mmp_stop();
                    prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
                    return Ok(FsckReport {
                        exit_code: 0,
                        log,
                        restart_from_pass0: true,
                        was_changed,
                        problems_fixed,
                        prompt_opt_yes: prompt.opt_yes,
                        prompt_yes_answers: prompt.yes_answers,
                    });
                }
            }
            Ok(false) => {}
            Err(_) => {
                fs.mmp_stop();
                if was_changed {
                    if !opts.preen {
                        prompt.emit(
                            fs.sys,
                            &mut log,
                            format!("\n{label_s}: ***** FILE SYSTEM WAS MODIFIED *****\n").as_bytes(),
                        );
                    }
                }
                if !opts.preen {
                    prompt.emit(
                        fs.sys,
                        &mut log,
                        format!(
                            "\n{label_s}: ********** WARNING: Filesystem still has errors **********\n\n"
                        )
                        .as_bytes(),
                    );
                }
                return Ok(FsckReport {
                    exit_code: 12,
                    log,
                    restart_from_pass0: false,
                    was_changed,
                    problems_fixed,
                    prompt_opt_yes: prompt.opt_yes,
                    prompt_yes_answers: prompt.yes_answers,
                });
            }
        }
    }

    // Recreate invalid resize_inode using lib/ext2fs/res_gdt.c goal & structure
    if allow_fix_now && opts.invalid_resize_inode && fs.sb.has_compat(COMPAT_RESIZE_INODE) {
        let mut sb_blk = fdb;
        if bsize == 1024 && sb_blk == 0 {
            sb_blk = 1;
        }
        let gdt_blks = fs.sb.gdt_blocks();
        let rsv_gdt = fs.sb.reserved_gdt_blocks() as usize;
        let goal = sb_blk + gdt_blks as u64 + rsv_gdt as u64 + 2 + it_blocks as u64;
        if let Some(dindir_blk) = alloc_from_seen(&mut seen_blocks, fs, goal) {
            if opts.invalid_bitmaps_pre {
                let _ = fs.set_block_bitmap_only(dindir_blk, true);
            }
            if let Some(dg) = fs.group_of_block(dindir_blk) {
                fs.groups[dg].free_blocks_count =
                    fs.groups[dg].free_blocks_count.saturating_sub(1);
                fs.groups[dg].flags &= !BG_BLOCK_UNINIT;
            }
            let fb_new = fs.sb.free_blocks_count().saturating_sub(cr);
            fs.sb.set_free_blocks_count(fb_new);
            fs.dirty_gdt = true;
            fs.dirty_sb = true;
            let apb = bsize / 4;
            let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
            let mut dindir_buf = vec![0u8; bsize];
            let mut total_ind_blks = 1u64;
            let mut backups = Vec::new();
            for bg in 1..ng {
                if has_super_backup(bg, sparse) {
                    backups.push(bg);
                }
            }
            for rsv_off in 0..rsv_gdt {
                let gdt_off = (gdt_blks + rsv_off) % apb;
                let gdt_blk = sb_blk + 1 + gdt_blks as u64 + rsv_off as u64;
                w32(&mut dindir_buf, gdt_off * 4, gdt_blk as u32);
                total_ind_blks += 1;
                let mut gdt_buf = vec![0u8; bsize];
                for (last, &grp) in backups.iter().enumerate() {
                    if last >= apb {
                        break;
                    }
                    let expect = gdt_blk + (grp as u64) * bpg;
                    w32(&mut gdt_buf, last * 4, expect as u32);
                    total_ind_blks += 1;
                }
                let _ = fs.write_block(gdt_blk, &gdt_buf);
            }
            let _ = fs.write_block(dindir_blk, &dindir_buf);
            let total_sz = ((apb as u64) * (apb as u64) + (apb as u64) + 12) * (bsize as u64);
            let mut r_inode = Inode {
                mode: S_IFREG | 0o600,
                links_count: 1,
                size: total_sz,
                blocks_512: total_ind_blks * cr * spb,
                atime: now_sec,
                ctime: now_sec,
                mtime: now_sec,
                ..Default::default()
            };
            r_inode.block[13] = dindir_blk as u32;
            let _ = fs.write_inode(EXT2_RESIZE_INO, &r_inode);
            if total_sz >= 0x8000_0000 {
                let rc = fs.sb.feature_ro_compat() | RO_COMPAT_LARGE_FILE;
                fs.sb.set_feature_ro_compat(rc);
                fs.dirty_sb = true;
            }
            was_changed = true;
            problems_fixed = true;
        }
    }

    // Pass 2: Check directory structure
    if opts.verbose {
        prompt.emit(fs.sys, &mut log, b"Pass 2: Checking directory structure\n");
    }
    let mut dir_dotdot: BTreeMap<u32, u32> = BTreeMap::new();
    let mut dir_parent: BTreeMap<u32, u32> = BTreeMap::new();
    dir_parent.insert(EXT2_ROOT_INO, EXT2_ROOT_INO);
    let mut pass2_rehash_dirs: BTreeSet<u32> = BTreeSet::new();
    let has_ft = fs.sb.has_incompat(INCOMPAT_FILETYPE);
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let mut pass2_restart = false;
    for &dir_ino in &dir_list_inos {
        let dir_inode = fs.read_inode(dir_ino)?;
        if (dir_inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            if let Ok(ents) = fs.dir_list(dir_ino) {
                for ent in ents {
                    let rec_ino = ent.inode;
                    if (rec_ino as usize) > inodes_count || !active_inodes.contains(&rec_ino) {
                        continue;
                    }
                    if ent.name != b"."
                        && ent.name != b".."
                        && inode_bad_map.contains(&rec_ino)
                        && e2fsck_process_bad_inode(
                            fs,
                            &mut prompt,
                            &mut log,
                            &mut fs_valid,
                            &mut problems_fixed,
                            &mut was_changed,
                            &mut seen_inodes,
                            &mut seen_blocks,
                            &mut active_inodes,
                            &mut active_ino_list,
                            &mut is_dir_inode,
                            &mut is_reg_inode,
                            &mut inode_bad_map,
                            &mut grp_used_dirs,
                            opts.invalid_bitmaps_pre,
                            dir_ino,
                            rec_ino,
                            now_sec,
                        )?
                    {
                        continue;
                    }
                    if ent.name == b"." {
                        let e = actual_links.entry(dir_ino).or_insert(0);
                        *e = e.saturating_add(1);
                    } else if ent.name == b".." {
                        dir_dotdot.insert(dir_ino, rec_ino);
                        let e = actual_links.entry(rec_ino).or_insert(0);
                        *e = e.saturating_add(1);
                    } else {
                        if is_dir_inode.contains(&rec_ino) && rec_ino != EXT2_ROOT_INO {
                            dir_parent.entry(rec_ino).or_insert(dir_ino);
                        }
                        let e = actual_links.entry(rec_ino).or_insert(0);
                        *e = e.saturating_add(1);
                    }
                }
            }
            continue;
        }
        let nblks = (dir_inode.size as usize).div_ceil(bsize);
        let is_dx = (dir_inode.flags & EXT4_INDEX_FL) != 0;
        let mut blk_buf = vec![0u8; bsize];
        'dir_blks: for lblk in 0..nblks {
            let pblk = fs.inode_bmap(&dir_inode, lblk as u64)?;
            if pblk == 0 || pblk < fdb || pblk >= blocks_count {
                continue;
            }
            fs.read_block(pblk, &mut blk_buf)?;
            let is_dx_int = is_dx
                && (lblk == 0
                    || (r32(&blk_buf, 0) == 0
                        && r16(&blk_buf, 4) as usize == bsize
                        && blk_buf[6] == 0));
            if lblk > 0 && is_dx_int {
                continue;
            }
            let mut de_csum_size = if has_mcsum && !is_dx_int { 12usize } else { 0usize };
            let mut failed_csum = false;
            if has_mcsum && !is_dx_int {
                let (_has_tail, csum_ok) =
                    verify_single_dir_leaf_csum(fs, dir_ino, dir_inode.generation, &blk_buf);
                failed_csum = !csum_ok;
                if failed_csum && !dirent_has_tail_or_corrupt(&blk_buf) {
                    de_csum_size = 0;
                    if !opts.optimize_dirs && !pass2_rehash_dirs.contains(&dir_ino) {
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!(
                                "Directory inode {dir_ino}, block #{lblk}, offset 0: directory has no checksum.\n"
                            ),
                            Some(PromptKind::Fix),
                            true,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            pass2_rehash_dirs.insert(dir_ino);
                            was_changed = true;
                        }
                    }
                    failed_csum = false;
                }
            }
            let max_block_size = if is_dx_int {
                bsize
            } else {
                bsize.saturating_sub(de_csum_size)
            };
            let mut dot_state: usize = if lblk == 0 { 0 } else { 2 };
            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;
            let mut last_valid_off: Option<usize> = None;
            let mut last_valid_rec: usize = 0;
            let mut salvaged_end = false;
            let mut dirty_blk = false;
            let mut aborted_blk = false;
            while off < max_block_size {
                let mut rec_ino = r32(&blk_buf, off);
                let mut rec_len = if max_block_size - off < 8 {
                    12usize
                } else {
                    r16(&blk_buf, off + 4) as usize
                };
                let mut name_len = blk_buf[off + 6] as usize;
                let min_rec = (8 + name_len + 3) & !3;
                let mut corrupt = off + rec_len > max_block_size
                    || rec_len < 8
                    || (rec_len & 3) != 0
                    || min_rec > rec_len;
                if corrupt
                    && off == 0
                    && rec_len == bsize
                    && rec_ino == 0
                    && pass2_rehash_dirs.contains(&dir_ino)
                {
                    corrupt = false;
                    aborted_blk = true;
                }
                if aborted_blk {
                    break;
                }
                if corrupt {
                    let ans = prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Directory inode {dir_ino}, block #{lblk}, offset {off}: directory corrupted\n"
                        ),
                        Some(PromptKind::Salvage),
                        false,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    );
                    if !ans {
                        aborted_blk = true;
                        break;
                    }
                    if !prompt.opt_no {
                        let left = max_block_size as isize - off as isize - rec_len as isize;
                        if prev_off.is_some()
                            && rec_len >= 8
                            && (rec_len & 3) == 0
                            && (rec_len as isize + left > 8)
                            && (min_rec as isize <= rec_len as isize + left)
                            && (rec_ino as usize) <= inodes_count
                            && !blk_buf[off + 8..off + 8 + name_len].contains(&0)
                        {
                            w16(&mut blk_buf, off + 4, (rec_len as isize + left) as u16);
                        } else if let Some(poff) = prev_off {
                            if rec_len >= 8 && (rec_len & 3) == 0 && off + rec_len <= max_block_size {
                                let plen = r16(&blk_buf, poff + 4) as usize;
                                w16(&mut blk_buf, poff + 4, (plen + rec_len) as u16);
                                last_valid_off = Some(poff);
                                last_valid_rec = plen + rec_len;
                                off += rec_len;
                            } else {
                                let plen = r16(&blk_buf, poff + 4) as usize;
                                let nplen = plen + max_block_size - off;
                                w16(&mut blk_buf, poff + 4, nplen as u16);
                                last_valid_off = Some(off);
                                last_valid_rec = rec_len;
                                salvaged_end = true;
                                off = bsize;
                            }
                        } else {
                            w16(&mut blk_buf, off + 4, (max_block_size - off) as u16);
                            blk_buf[off + 6] = 0;
                            blk_buf[off + 7] = 0;
                            w32(&mut blk_buf, off, 0);
                        }
                        dirty_blk = true;
                        was_changed = true;
                        continue;
                    }
                    aborted_blk = true;
                    break;
                }

                if dot_state == 0 {
                    let name_slice = &blk_buf[off + 8..off + 8 + name_len];
                    let mut created_dot = false;
                    if rec_ino == 0 {
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!("Missing '.' in directory inode {dir_ino}.\n"),
                            Some(PromptKind::Fix),
                            false,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            if rec_len < 12 {
                                w16(&mut blk_buf, off + 4, 12);
                            }
                            w32(&mut blk_buf, off, dir_ino);
                            blk_buf[off + 6] = 1;
                            blk_buf[off + 7] = if has_ft { EXT2_FT_DIR } else { 0 };
                            blk_buf[off + 8] = b'.';
                            blk_buf[off + 9] = 0;
                            dirty_blk = true;
                            was_changed = true;
                            created_dot = true;
                        }
                    } else if name_slice != b"." {
                        let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!(
                                "First entry '{}' (inode={rec_ino}) in directory inode {dir_ino} ({dir_p}) should be '.'\n",
                                safe_str(name_slice)
                            ),
                            Some(PromptKind::Fix),
                            false,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            if rec_len < 12 {
                                w16(&mut blk_buf, off + 4, 12);
                            }
                            w32(&mut blk_buf, off, dir_ino);
                            blk_buf[off + 6] = 1;
                            blk_buf[off + 7] = if has_ft { EXT2_FT_DIR } else { 0 };
                            blk_buf[off + 8] = b'.';
                            blk_buf[off + 9] = 0;
                            dirty_blk = true;
                            was_changed = true;
                            created_dot = true;
                        }
                    }
                    rec_ino = r32(&blk_buf, off);
                    rec_len = r16(&blk_buf, off + 4) as usize;
                    if rec_ino != 0 && rec_ino != dir_ino {
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!("Invalid inode number for '.' in directory inode {dir_ino}.\n"),
                            Some(PromptKind::Fix),
                            false,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            w32(&mut blk_buf, off, dir_ino);
                            dirty_blk = true;
                            was_changed = true;
                        }
                    }
                    if rec_len > 24 {
                        let do_split = if created_dot {
                            true
                        } else {
                            let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                            prompt.fix_problem(
                                fs.sys,
                                &mut log,
                                &format!("Directory entry for '.' in {dir_p} ({dir_ino}) is big.\n"),
                                Some(PromptKind::Split),
                                false,
                                true,
                                false,
                                None,
                                &mut fs_valid,
                                &mut problems_fixed,
                            )
                        };
                        if do_split && !prompt.opt_no {
                            let new_len = (rec_len - 12) as u16;
                            w16(&mut blk_buf, off + 4, 12);
                            if off + 23 <= bsize && &blk_buf[off + 20..off + 23] != b"..\0" {
                                w32(&mut blk_buf, off + 12, 0);
                                w16(&mut blk_buf, off + 16, new_len);
                                blk_buf[off + 18] = 0;
                                blk_buf[off + 19] = if has_ft { EXT2_FT_DIR } else { 0 };
                            }
                            dirty_blk = true;
                            was_changed = true;
                        }
                    }
                } else if dot_state == 1 {
                    let name_slice = &blk_buf[off + 8..off + 8 + name_len];
                    let mut dd_problem = false;
                    if rec_ino == 0 {
                        dd_problem = true;
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!("Missing '..' in directory inode {dir_ino}.\n"),
                            Some(PromptKind::Fix),
                            false,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            if rec_len < 12 {
                                w16(&mut blk_buf, off + 4, 12);
                            }
                            w32(&mut blk_buf, off, EXT2_ROOT_INO);
                            blk_buf[off + 6] = 2;
                            blk_buf[off + 7] = if has_ft { EXT2_FT_DIR } else { 0 };
                            blk_buf[off + 8] = b'.';
                            blk_buf[off + 9] = b'.';
                            blk_buf[off + 10] = 0;
                            dirty_blk = true;
                            was_changed = true;
                        }
                    } else if name_slice != b".." {
                        dd_problem = true;
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!(
                                "Second entry '{}' (inode={rec_ino}) in directory inode {dir_ino} should be '..'\n",
                                safe_str(name_slice)
                            ),
                            Some(PromptKind::Fix),
                            false,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            if rec_len < 12 {
                                w16(&mut blk_buf, off + 4, 12);
                            }
                            w32(&mut blk_buf, off, EXT2_ROOT_INO);
                            blk_buf[off + 6] = 2;
                            blk_buf[off + 7] = if has_ft { EXT2_FT_DIR } else { 0 };
                            blk_buf[off + 8] = b'.';
                            blk_buf[off + 9] = b'.';
                            blk_buf[off + 10] = 0;
                            dirty_blk = true;
                            was_changed = true;
                        }
                    }
                    if !dd_problem {
                        dir_dotdot.insert(dir_ino, rec_ino);
                    }
                }

                rec_ino = r32(&blk_buf, off);
                rec_len = r16(&blk_buf, off + 4) as usize;
                name_len = blk_buf[off + 6] as usize;
                let ftype = blk_buf[off + 7];
                last_valid_off = Some(off);
                last_valid_rec = rec_len;

                if rec_ino != 0 {
                    let name_copy = blk_buf[off + 8..(off + 8 + name_len).min(bsize)].to_vec();
                    let safe_name = safe_str(&name_copy);
                    let mut entry_cleared = false;
                    if rec_ino < EXT2_ROOT_INO || (rec_ino as usize) > inodes_count {
                        let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!(
                                "Entry '{safe_name}' in {dir_p} ({dir_ino}) has invalid inode #: {rec_ino}.\n"
                            ),
                            Some(PromptKind::Clear),
                            false,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            w32(&mut blk_buf, off, 0);
                            dirty_blk = true;
                            was_changed = true;
                        } else {
                            fs_valid = false;
                        }
                        entry_cleared = true;
                    } else if dot_state > 1 && name_len == 0 {
                        let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!(
                                "Entry '{safe_name}' in {dir_p} ({dir_ino}) has a zero-length name.\n"
                            ),
                            Some(PromptKind::Clear),
                            false,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            w32(&mut blk_buf, off, 0);
                            dirty_blk = true;
                            was_changed = true;
                        } else {
                            fs_valid = false;
                        }
                        entry_cleared = true;
                    } else if bb_inodes.contains(&rec_ino) {
                        let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!(
                                "Entry '{safe_name}' in {dir_p} ({dir_ino}) points to inode ({rec_ino}) located in a bad block.\n"
                            ),
                            Some(PromptKind::Clear),
                            false,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            w32(&mut blk_buf, off, 0);
                            dirty_blk = true;
                            was_changed = true;
                        } else {
                            fs_valid = false;
                        }
                        entry_cleared = true;
                    }

                    if !entry_cleared && inode_bad_map.contains(&rec_ino) {
                        if e2fsck_process_bad_inode(
                            fs,
                            &mut prompt,
                            &mut log,
                            &mut fs_valid,
                            &mut problems_fixed,
                            &mut was_changed,
                            &mut seen_inodes,
                            &mut seen_blocks,
                            &mut active_inodes,
                            &mut active_ino_list,
                            &mut is_dir_inode,
                            &mut is_reg_inode,
                            &mut inode_bad_map,
                            &mut grp_used_dirs,
                            opts.invalid_bitmaps_pre,
                            dir_ino,
                            rec_ino,
                            now_sec,
                        )? {
                            w32(&mut blk_buf, off, 0);
                            dirty_blk = true;
                            was_changed = true;
                            entry_cleared = true;
                        }
                    }

                    if !entry_cleared {
                        if let Some((rg, _)) = fs.group_of_inode(rec_ino) {
                            if (fs.groups[rg].flags & BG_INODE_UNINIT) != 0 {
                                let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                                let ans = prompt.fix_problem(
                                    fs.sys,
                                    &mut log,
                                    &format!(
                                        "Entry '{safe_name}' in {dir_p} ({dir_ino}) references inode {rec_ino} in group {rg} where _INODE_UNINIT is set.\n"
                                    ),
                                    Some(PromptKind::Fix),
                                    true,
                                    false,
                                    false,
                                    None,
                                    &mut fs_valid,
                                    &mut problems_fixed,
                                );
                                if ans && !prompt.opt_no {
                                    fs.groups[rg].flags &= !BG_INODE_UNINIT;
                                    fs.dirty_gdt = true;
                                    fs.dirty_sb = true;
                                    was_changed = true;
                                    pass2_restart = true;
                                } else {
                                    fs_valid = false;
                                }
                            } else if (fs.sb.has_ro_compat(RO_COMPAT_GDT_CSUM) || has_mcsum)
                                && (fs.groups[rg].itable_unused as usize) <= ipg
                            {
                                let first_unused_in_g =
                                    rg * ipg + 1 + ipg - (fs.groups[rg].itable_unused as usize);
                                if (rec_ino as usize) >= first_unused_in_g {
                                    let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                                    let ans = prompt.fix_problem(
                                        fs.sys,
                                        &mut log,
                                        &format!(
                                            "Entry '{safe_name}' in {dir_p} ({dir_ino}) references inode {rec_ino} found in group {rg}'s unused inodes area.\n"
                                        ),
                                        Some(PromptKind::Fix),
                                        true,
                                        false,
                                        false,
                                        None,
                                        &mut fs_valid,
                                        &mut problems_fixed,
                                    );
                                    if ans && !prompt.opt_no {
                                        fs.groups[rg].itable_unused = 0;
                                        fs.dirty_gdt = true;
                                        fs.dirty_sb = true;
                                        was_changed = true;
                                        pass2_restart = true;
                                    } else {
                                        fs_valid = false;
                                    }
                                }
                            }
                        }

                        let mut cleared_unused = false;
                        if !pass2_restart && !active_inodes.contains(&rec_ino) {
                            let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                            let ans = prompt.fix_problem(
                                fs.sys,
                                &mut log,
                                &format!(
                                    "Entry '{safe_name}' in {dir_p} ({dir_ino}) has deleted/unused inode {rec_ino}.  "
                                ),
                                Some(PromptKind::Clear),
                                true,
                                false,
                                false,
                                None,
                                &mut fs_valid,
                                &mut problems_fixed,
                            );
                            if ans && !prompt.opt_no {
                                w32(&mut blk_buf, off, 0);
                                if dot_state == 1 {
                                    dir_dotdot.insert(dir_ino, 0);
                                }
                                dirty_blk = true;
                                was_changed = true;
                                cleared_unused = true;
                            } else {
                                fs_valid = false;
                            }
                        }

                        if !cleared_unused {
                            // check_filetype applies to ALL entries including '.' and '..' (pass2.c:1619)
                            if has_ft {
                                let expected_ft = if is_dir_inode.contains(&rec_ino) {
                                    EXT2_FT_DIR
                                } else if is_reg_inode.contains(&rec_ino) {
                                    EXT2_FT_REG_FILE
                                } else if inode_bad_map.contains(&rec_ino) {
                                    0
                                } else {
                                    fs.read_inode(rec_ino)?.dir_file_type()
                                };
                                if ftype != expected_ft {
                                    let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                                    if ftype != 0 {
                                        let ans = prompt.fix_problem(
                                            fs.sys,
                                            &mut log,
                                            &format!(
                                                "Entry '{safe_name}' in {dir_p} ({dir_ino}) has an incorrect filetype (was {ftype}, should be {expected_ft}).\n"
                                            ),
                                            Some(PromptKind::Fix),
                                            false,
                                            false,
                                            false,
                                            None,
                                            &mut fs_valid,
                                            &mut problems_fixed,
                                        );
                                        if ans && !prompt.opt_no {
                                            blk_buf[off + 7] = expected_ft;
                                            dirty_blk = true;
                                            was_changed = true;
                                        }
                                    } else if !prompt.opt_no {
                                        let _ = prompt.fix_problem(
                                            fs.sys,
                                            &mut log,
                                            &format!(
                                                "Setting filetype for entry '{safe_name}' in {dir_p} ({dir_ino}) to {expected_ft}.\n"
                                            ),
                                            None,
                                            true,
                                            true,
                                            true,
                                            None,
                                            &mut fs_valid,
                                            &mut problems_fixed,
                                        );
                                        blk_buf[off + 7] = expected_ft;
                                        dirty_blk = true;
                                        was_changed = true;
                                    }
                                }
                            } else if ftype != 0 {
                                let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                                let ans = prompt.fix_problem(
                                    fs.sys,
                                    &mut log,
                                    &format!(
                                        "Entry '{safe_name}' in {dir_p} ({dir_ino}) has filetype set.\n"
                                    ),
                                    Some(PromptKind::Clear),
                                    true,
                                    false,
                                    false,
                                    None,
                                    &mut fs_valid,
                                    &mut problems_fixed,
                                );
                                if ans && !prompt.opt_no {
                                    blk_buf[off + 7] = 0;
                                    dirty_blk = true;
                                    was_changed = true;
                                }
                            }
                            if dot_state > 1 && is_dir_inode.contains(&rec_ino) {
                                dir_parent.entry(rec_ino).or_insert(dir_ino);
                            }
                            let e = actual_links.entry(rec_ino).or_insert(0);
                            *e = e.saturating_add(1);
                        }
                    }
                }
                prev_off = Some(off);
                off += rec_len;
                dot_state += 1;
                if prompt.preen_halted {
                    return Ok(finish_preen_halt(fs, log));
                }
            }
            if !aborted_blk && off != max_block_size {
                if let Some(loff) = last_valid_off {
                    let orig_rec = last_valid_rec;
                    let fixed_rec = if salvaged_end {
                        orig_rec + off - max_block_size
                    } else {
                        orig_rec + max_block_size - off
                    };
                    let dir_p = e2fsck_pathname(fs, dir_ino, 0);
                    let lname_len = blk_buf[loff + 6] as usize;
                    let lname = safe_str(&blk_buf[loff + 8..(loff + 8 + lname_len).min(bsize)]);
                    let ans = prompt.fix_problem(
                        fs.sys,
                        &mut log,
                        &format!(
                            "Entry '{lname}' in {dir_p} ({dir_ino}) has rec_len of {orig_rec}, should be {fixed_rec}.\n"
                        ),
                        Some(PromptKind::Fix),
                        false,
                        false,
                        false,
                        None,
                        &mut fs_valid,
                        &mut problems_fixed,
                    );
                    if ans && !prompt.opt_no {
                        w16(&mut blk_buf, loff + 4, fixed_rec as u16);
                        dirty_blk = true;
                        was_changed = true;
                    }
                }
            }
            if !aborted_blk && !dirty_blk && failed_csum {
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!(
                        "Directory inode {dir_ino}, block #{lblk}: directory passes checks but fails checksum.\n"
                    ),
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if ans && !prompt.opt_no {
                    dirty_blk = true;
                    was_changed = true;
                }
            }
            if dirty_blk && !prompt.opt_no {
                if has_mcsum && !is_dx_int && de_csum_size == 0 {
                    pass2_rehash_dirs.insert(dir_ino);
                    fs.write_block(pblk, &blk_buf)?;
                } else {
                    if has_mcsum && !is_dx_int && bsize >= 12 {
                        let tail = bsize - 12;
                        if r32(&blk_buf, tail) != 0
                            || r16(&blk_buf, tail + 4) != 12
                            || r16(&blk_buf, tail + 6) != 0xDE00
                        {
                            // Initialize missing dirent_tail after salvaging to max_block_size (pass2.c:876)
                            let mut cur = 0usize;
                            while cur < tail {
                                let rlen = r16(&blk_buf, cur + 4) as usize;
                                if rlen < 8 || (rlen & 3) != 0 {
                                    break;
                                }
                                cur += rlen;
                            }
                            if cur == tail {
                                w32(&mut blk_buf, tail, 0);
                                w16(&mut blk_buf, tail + 4, 12);
                                w16(&mut blk_buf, tail + 6, 0xDE00);
                            }
                        }
                    }
                    fs.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
                    fs.write_block(pblk, &blk_buf)?;
                }
            }
            if prompt.preen_halted {
                return Ok(finish_preen_halt(fs, log));
            }
            if aborted_blk {
                continue 'dir_blks;
            }
        }
    }
    if prompt.preen_halted {
        return Ok(finish_preen_halt(fs, log));
    }
    if pass2_restart && restart_count <= 2 {
        fs.skip_gdt_csum_update = false;
        let _ = fs.flush();
        prompt.emit(fs.sys, &mut log, b"Restarting e2fsck from the beginning...\n");
        continue 'restart_passes;
    }

    // Pass 3: Check directory connectivity
    if opts.verbose {
        prompt.emit(fs.sys, &mut log, b"Pass 3: Checking directory connectivity\n");
    }
    if !active_inodes.contains(&EXT2_ROOT_INO) {
        let ans = prompt.fix_problem(
            fs.sys,
            &mut log,
            "Root inode not allocated.  ",
            Some(PromptKind::Allocate),
            false,
            false,
            false,
            None,
            &mut fs_valid,
            &mut problems_fixed,
        );
        if prompt.preen_halted {
            return Ok(finish_preen_halt(fs, log));
        }
        if ans && !prompt.opt_no {
            let rblk = root_repair_blk
                .take()
                .or_else(|| alloc_from_seen(&mut seen_blocks, fs, fdb))
                .unwrap_or(0);
            if rblk != 0 {
                mark_seen_blk(&mut seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, rblk);
                let _ = fs.set_block_bitmap_only(rblk, true);
                let _ = fs.set_inode_bitmap_only(EXT2_ROOT_INO, true);
                let mut root_iv = Inode {
                    mode: S_IFDIR | 0o755,
                    size: bsize as u64,
                    links_count: 2,
                    blocks_512: spb * cr,
                    atime: now_sec,
                    ctime: now_sec,
                    mtime: now_sec,
                    ..Default::default()
                };
                root_iv.block[0] = rblk as u32;
                let _ = fs.write_inode(EXT2_ROOT_INO, &root_iv);
                let dir_data = fs.init_dir_block_data(EXT2_ROOT_INO, EXT2_ROOT_INO, 0);
                let _ = fs.write_block(rblk, &dir_data);
                if let Some((rg, roff)) = fs.group_of_inode(EXT2_ROOT_INO) {
                    set_bit(ensure_seen_ino(&mut seen_inodes, rg, bsize, ipg), roff);
                    grp_used_dirs[rg] += 1;
                }
                active_inodes.insert(EXT2_ROOT_INO);
                active_ino_list.push(EXT2_ROOT_INO);
                is_dir_inode.insert(EXT2_ROOT_INO);
                actual_links.insert(EXT2_ROOT_INO, 2);
                dir_list_inos.push(EXT2_ROOT_INO);
                dir_dotdot.insert(EXT2_ROOT_INO, EXT2_ROOT_INO);
                dir_parent.insert(EXT2_ROOT_INO, EXT2_ROOT_INO);
                was_changed = true;
            }
        }
    } else if let Some(rb) = root_repair_blk.take() {
        let g = ((rb - fdb) / bpg) as usize;
        let c = (((rb - fdb) % bpg) >> cr_bits) as usize;
        clear_seen_blk(&mut seen_blocks, fs, g, c);
    }

    let ensure_lost_and_found =
        |fs: &mut Ext2Fs<'_>,
         prompt: &mut FsckPrompt,
         seen_inodes: &mut [Option<Vec<u8>>],
         seen_blocks: &mut [Option<Vec<u8>>],
         pass1_lnf_repair_blk: &mut Option<u64>,
         active_inodes: &mut BTreeSet<u32>,
         active_ino_list: &mut Vec<u32>,
         is_dir_inode: &mut BTreeSet<u32>,
         grp_used_dirs: &mut [u32],
         actual_links: &mut BTreeMap<u32, u16>,
         dir_dotdot: &mut BTreeMap<u32, u32>,
         dir_parent: &mut BTreeMap<u32, u32>,
         dir_list_inos: &mut Vec<u32>,
         log: &mut Vec<u8>,
         fs_valid: &mut bool,
         problems_fixed: &mut bool,
         was_changed: &mut bool|
         -> Result<Option<u32>, i32> {
            if let Ok(Some(e)) = fs.dir_lookup(EXT2_ROOT_INO, b"lost+found") {
                return Ok(Some(e.inode));
            }
            if !active_inodes.contains(&EXT2_ROOT_INO) {
                return Ok(None);
            }
            let ans = prompt.fix_problem(
                fs.sys,
                log,
                "/lost+found not found.  ",
                Some(PromptKind::Create),
                true,
                false,
                false,
                None,
                fs_valid,
                problems_fixed,
            );
            if !ans || prompt.opt_no {
                return Ok(None);
            }
            let lblk = pass1_lnf_repair_blk
                .take()
                .or_else(|| alloc_from_seen(seen_blocks, fs, fdb))
                .ok_or(28)?;
            mark_seen_blk(seen_blocks, fs, fdb, blocks_count, bpg, cr_bits, lblk);
            let _ = fs.set_block_bitmap_only(lblk, true);
            if let Some(bg) = fs.group_of_block(lblk) {
                fs.groups[bg].free_blocks_count =
                    fs.groups[bg].free_blocks_count.saturating_sub(1);
                fs.groups[bg].flags &= !BG_BLOCK_UNINIT;
            }
            let sb_fb = fs.sb.free_blocks_count().saturating_sub(cr);
            fs.sb.set_free_blocks_count(sb_fb);
            let mut chosen_ino = 0u32;
            'ino_search: for g in 0..ng {
                for off in 0..ipg {
                    let candidate = (g * ipg + off + 1) as u32;
                    if candidate < first_ino || candidate as usize > inodes_count {
                        continue;
                    }
                    let used = match seen_inodes[g] {
                        Some(ref bm) => test_bit(bm, off),
                        None => false,
                    };
                    if !used {
                        set_bit(ensure_seen_ino(seen_inodes, g, bsize, ipg), off);
                        chosen_ino = candidate;
                        break 'ino_search;
                    }
                }
            }
            if chosen_ino == 0 {
                return Err(28);
            }
            let _ = fs.set_inode_bitmap_only(chosen_ino, true);
            if let Some((lg, _)) = fs.group_of_inode(chosen_ino) {
                fs.groups[lg].free_inodes_count =
                    fs.groups[lg].free_inodes_count.saturating_sub(1);
                fs.groups[lg].used_dirs_count += 1;
                fs.groups[lg].flags &= !BG_INODE_UNINIT;
                grp_used_dirs[lg] += 1;
            }
            let sb_fi = fs.sb.free_inodes_count().saturating_sub(1);
            fs.sb.set_free_inodes_count(sb_fi);
            fs.dirty_gdt = true;
            fs.dirty_sb = true;
            let now = e2fsck_now_sec(fs.sys);
            let mut lpf_iv = Inode {
                mode: S_IFDIR | 0o700,
                size: bsize as u64,
                links_count: 2,
                blocks_512: spb * cr,
                atime: now,
                ctime: now,
                mtime: now,
                ..Default::default()
            };
            lpf_iv.block[0] = lblk as u32;
            fs.write_inode(chosen_ino, &lpf_iv)?;
            let dir_data = fs.init_dir_block_data(chosen_ino, EXT2_ROOT_INO, 0);
            fs.write_block(lblk, &dir_data)?;
            let ft = if has_ft { EXT2_FT_DIR } else { 0 };
            fs.dir_add_entry(EXT2_ROOT_INO, b"lost+found", chosen_ino, ft)?;
            if let Ok(mut root_iv) = fs.read_inode(EXT2_ROOT_INO) {
                root_iv.links_count = root_iv.links_count.saturating_add(1);
                let _ = fs.write_inode(EXT2_ROOT_INO, &root_iv);
            }
            active_inodes.insert(chosen_ino);
            active_ino_list.push(chosen_ino);
            is_dir_inode.insert(chosen_ino);
            actual_links.insert(chosen_ino, 2);
            let re = actual_links.entry(EXT2_ROOT_INO).or_insert(2);
            *re = re.saturating_add(1);
            dir_dotdot.insert(chosen_ino, EXT2_ROOT_INO);
            dir_parent.insert(chosen_ino, EXT2_ROOT_INO);
            dir_list_inos.push(chosen_ino);
            *was_changed = true;
            Ok(Some(chosen_ino))
        };

    let adjust_link_count = |fs: &mut Ext2Fs<'_>,
                             active_inodes: &BTreeSet<u32>,
                             actual_links: &mut BTreeMap<u32, u16>,
                             ino: u32,
                             delta: i32| {
        if ino == 0 || (ino as usize) > inodes_count || !active_inodes.contains(&ino) {
            return;
        }
        let Ok(mut iv) = fs.read_inode(ino) else {
            return;
        };
        if delta > 0 {
            let e = actual_links.entry(ino).or_insert(0);
            *e = e.saturating_add(1);
            if iv.links_count != u16::MAX {
                iv.links_count = iv.links_count.saturating_add(1);
                let _ = fs.write_inode(ino, &iv);
            }
        } else if delta < 0 {
            if let Some(e) = actual_links.get_mut(&ino) {
                *e = e.saturating_sub(1);
            }
            if iv.links_count > 0 {
                iv.links_count = iv.links_count.saturating_sub(1);
                let _ = fs.write_inode(ino, &iv);
            }
        }
    };

    let fix_dotdot_entry = |fs: &mut Ext2Fs<'_>,
                            active_inodes: &BTreeSet<u32>,
                            actual_links: &mut BTreeMap<u32, u16>,
                            dir_dotdot: &mut BTreeMap<u32, u32>,
                            dir_ino: u32,
                            new_parent: u32| {
        let Ok(dir_iv) = fs.read_inode(dir_ino) else {
            return;
        };
        let target_ft = if has_ft { EXT2_FT_DIR } else { 0 };
        if (dir_iv.flags & EXT4_INLINE_DATA_FL) != 0 {
            return;
        }
        let nblks = (dir_iv.size as usize).div_ceil(bsize);
        let mut blk = vec![0u8; bsize];
        'scan: for lblk in 0..nblks {
            let Ok(pblk) = fs.inode_bmap(&dir_iv, lblk as u64) else {
                continue;
            };
            if pblk == 0 || fs.read_block(pblk, &mut blk).is_err() {
                continue;
            }
            let mut off = 0usize;
            while off + 8 <= bsize {
                let rino = r32(&blk, off);
                let rlen = r16(&blk, off + 4) as usize;
                let nlen = blk[off + 6] as usize;
                if rlen < 8 || (rlen & 3) != 0 || off + rlen > bsize {
                    break;
                }
                if nlen == 2 && off + 10 <= bsize && &blk[off + 8..off + 10] == b".." {
                    adjust_link_count(fs, active_inodes, actual_links, rino, -1);
                    adjust_link_count(fs, active_inodes, actual_links, new_parent, 1);
                    w32(&mut blk, off, new_parent);
                    blk[off + 7] = target_ft;
                    fs.update_dir_block_csum(&mut blk, dir_ino, dir_iv.generation);
                    let _ = fs.write_block(pblk, &blk);
                    dir_dotdot.insert(dir_ino, new_parent);
                    break 'scan;
                }
                off += rlen;
            }
        }
    };

    let mut done_dirs: BTreeSet<u32> = BTreeSet::new();
    if active_inodes.contains(&EXT2_ROOT_INO) {
        done_dirs.insert(EXT2_ROOT_INO);
    }
    let mut last_dir_pctx: u32 = if is_dir_inode.contains(&EXT2_ROOT_INO) {
        EXT2_ROOT_INO
    } else {
        0
    };
    let dir_snapshot = dir_list_inos.clone();
    for &dir_ino in &dir_snapshot {
        let mut cur = dir_ino;
        let mut visited_chain: BTreeSet<u32> = BTreeSet::new();
        loop {
            if !done_dirs.insert(cur) {
                break;
            }
            visited_chain.insert(cur);
            let parent = dir_parent.get(&cur).copied().unwrap_or(0);
            if parent == 0 || visited_chain.contains(&parent) {
                let was_ino = if parent != 0 {
                    parent
                } else {
                    match fs.dir_lookup(cur, b"..").ok().flatten().map(|e| e.inode) {
                        Some(dot_p) if dot_p != 0 => dot_p,
                        _ => match dir_dotdot.get(&cur).copied() {
                            Some(dp) if dp != 0 => dp,
                            _ => last_dir_pctx,
                        },
                    }
                };
                let was_path = e2fsck_pathname(fs, was_ino, 0);
                let msg = if parent == 0 {
                    format!("Unconnected directory inode {cur} (was in {was_path})\n")
                } else {
                    format!("Directory inode {cur} has a loop (parent {was_path}).\n")
                };
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &msg,
                    Some(PromptKind::Connect),
                    false,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if prompt.preen_halted {
                    return Ok(finish_preen_halt(fs, log));
                }
                if ans && !prompt.opt_no {
                    if let Some(lpf_ino) = ensure_lost_and_found(
                        fs,
                        &mut prompt,
                        &mut seen_inodes,
                        &mut seen_blocks,
                        &mut pass1_lnf_repair_blk,
                        &mut active_inodes,
                        &mut active_ino_list,
                        &mut is_dir_inode,
                        &mut grp_used_dirs,
                        &mut actual_links,
                        &mut dir_dotdot,
                        &mut dir_parent,
                        &mut dir_list_inos,
                        &mut log,
                        &mut fs_valid,
                        &mut problems_fixed,
                        &mut was_changed,
                    )? {
                        let name = format!("#{cur}").into_bytes();
                        let ft = if has_ft { EXT2_FT_DIR } else { 0 };
                        let _ = fs.dir_add_entry(lpf_ino, &name, cur, ft);
                        adjust_link_count(fs, &active_inodes, &mut actual_links, cur, 1);
                        fix_dotdot_entry(
                            fs,
                            &active_inodes,
                            &mut actual_links,
                            &mut dir_dotdot,
                            cur,
                            lpf_ino,
                        );
                        dir_parent.insert(cur, lpf_ino);
                        was_changed = true;
                    } else {
                        fs_valid = false;
                    }
                }
                break;
            }
            cur = parent;
        }
        let parent_ino = dir_parent.get(&dir_ino).copied().unwrap_or(0);
        let dotdot_ino = dir_dotdot.get(&dir_ino).copied().unwrap_or(0);
        if dotdot_ino != parent_ino {
            let dir_q = e2fsck_pathname(fs, parent_ino, dir_ino);
            let dotdot_p = e2fsck_pathname(fs, 0, dotdot_ino);
            let parent_q = e2fsck_pathname(fs, parent_ino, 0);
            let ans = prompt.fix_problem(
                fs.sys,
                &mut log,
                &format!(
                    "'..' in {dir_q} ({dir_ino}) is {dotdot_p} ({dotdot_ino}), should be {parent_q} ({parent_ino}).\n"
                ),
                Some(PromptKind::Fix),
                false,
                false,
                false,
                None,
                &mut fs_valid,
                &mut problems_fixed,
            );
            if prompt.preen_halted {
                return Ok(finish_preen_halt(fs, log));
            }
            if ans && !prompt.opt_no {
                fix_dotdot_entry(
                    fs,
                    &active_inodes,
                    &mut actual_links,
                    &mut dir_dotdot,
                    dir_ino,
                    parent_ino,
                );
                was_changed = true;
            }
        }
        if parent_ino != 0 {
            last_dir_pctx = parent_ino;
        }
    }

    if !prompt.opt_no && active_inodes.contains(&EXT2_ROOT_INO) {
        let _ = ensure_lost_and_found(
            fs,
            &mut prompt,
            &mut seen_inodes,
            &mut seen_blocks,
            &mut pass1_lnf_repair_blk,
            &mut active_inodes,
            &mut active_ino_list,
            &mut is_dir_inode,
            &mut grp_used_dirs,
            &mut actual_links,
            &mut dir_dotdot,
            &mut dir_parent,
            &mut dir_list_inos,
            &mut log,
            &mut fs_valid,
            &mut problems_fixed,
            &mut was_changed,
        );
    }

    // Pass 3A: Optimizing directories
    let mut rehash_dirs: Vec<u32> = Vec::new();
    if opts.optimize_dirs {
        rehash_dirs = dir_list_inos.clone();
    } else if !prompt.opt_no && fs.sb.has_compat(COMPAT_DIR_INDEX) {
        let lpf_ino = fs
            .dir_lookup(EXT2_ROOT_INO, b"lost+found")
            .ok()
            .flatten()
            .map(|e| e.inode)
            .unwrap_or(0);
        for &dir_ino in &dir_list_inos {
            if lpf_ino != 0 && dir_ino == lpf_ino {
                continue;
            }
            if let Ok(iv) = fs.read_inode(dir_ino) {
                if iv.is_dir()
                    && (iv.flags & EXT4_INLINE_DATA_FL) == 0
                    && (((iv.flags & EXT4_INDEX_FL) == 0 && (iv.size / (bsize as u64)) >= 3)
                        || !fs.dir_blocks_csum_ok(dir_ino)
                        || pass2_rehash_dirs.contains(&dir_ino))
                {
                    rehash_dirs.push(dir_ino);
                }
            }
        }
    } else if !prompt.opt_no && !pass2_rehash_dirs.is_empty() {
        for &d in &pass2_rehash_dirs {
            rehash_dirs.push(d);
        }
    }
    let mut dir_optimized = false;
    if !rehash_dirs.is_empty() {
        if opts.verbose {
            prompt.emit(fs.sys, &mut log, b"Pass 3A: Optimizing directories\n");
        }
        if !prompt.opt_no {
            let mut lnf_repair_blk: Option<u64> = None;
            if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && !fs.dir_blocks_csum_ok(EXT2_ROOT_INO) {
                'outer: for g in 0..ng {
                    let g_cl = (fs.group_blocks_count(g) as u64 >> cr_bits) as usize;
                    for c in 0..g_cl {
                        if !test_seen_blk(&seen_blocks, fs, g, c) {
                            let cand = fdb + (g as u64) * bpg + ((c as u64) << cr_bits);
                            if fs.mark_block(cand, true).is_ok() {
                                lnf_repair_blk = Some(cand);
                                break 'outer;
                            }
                        }
                    }
                }
            }
            let mut touched_any = false;
            for &dir_ino in &rehash_dirs {
                let Ok(old_iv) = fs.read_inode(dir_ino) else {
                    continue;
                };
                if !old_iv.is_dir() || old_iv.size == 0 || (old_iv.flags & EXT4_INLINE_DATA_FL) != 0 {
                    continue;
                }
                let mut old_pblks = Vec::new();
                if let Ok((o_exts, o_metas)) = fs.collect_inode_blocks(&old_iv) {
                    for lf in o_exts {
                        for k in 0..lf.actual_len() as u64 {
                            let b = lf.ee_start + k;
                            if b != 0 {
                                old_pblks.push(b);
                            }
                        }
                    }
                    for m in o_metas {
                        if m != 0 {
                            old_pblks.push(m);
                        }
                    }
                }
                if fs.rehash_directory(dir_ino).is_ok() {
                    touched_any = true;
                    for pblk in old_pblks {
                        if pblk >= fdb && pblk < blocks_count {
                            let rel = pblk - fdb;
                            let bg = (rel / bpg) as usize;
                            let cidx = ((rel % bpg) >> cr_bits) as usize;
                            clear_seen_blk(&mut seen_blocks, fs, bg, cidx);
                        }
                    }
                    if let Ok(new_iv) = fs.read_inode(dir_ino) {
                        if let Ok((n_exts, n_metas)) = fs.collect_inode_blocks(&new_iv) {
                            for lf in n_exts {
                                for k in 0..lf.actual_len() as u64 {
                                    let pblk = lf.ee_start + k;
                                    if pblk >= fdb && pblk < blocks_count {
                                        mark_seen_blk(
                                            &mut seen_blocks,
                                            fs,
                                            fdb,
                                            blocks_count,
                                            bpg,
                                            cr_bits,
                                            pblk,
                                        );
                                    }
                                }
                            }
                            for m in n_metas {
                                if m >= fdb && m < blocks_count {
                                    mark_seen_blk(
                                        &mut seen_blocks,
                                        fs,
                                        fdb,
                                        blocks_count,
                                        bpg,
                                        cr_bits,
                                        m,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if let Some(rb) = lnf_repair_blk {
                let _ = fs.free_block(rb);
            }
            if touched_any {
                was_changed = true;
                if opts.optimize_dirs {
                    dir_optimized = true;
                } else {
                    problems_fixed = true;
                }
                fs.dirty_sb = true;
                fs.dirty_gdt = true;
            }
        }
    }

    // Pass 4: Check reference counts
    if opts.verbose {
        prompt.emit(fs.sys, &mut log, b"Pass 4: Checking reference counts\n");
    }
    let orphan_ino = fs.sb.orphan_file_inum();
    if active_inodes.contains(&EXT2_JOURNAL_INO) && !actual_links.contains_key(&EXT2_JOURNAL_INO) {
        actual_links.insert(EXT2_JOURNAL_INO, 1);
    }
    for &q in &[usr_q_ino, grp_q_ino, prj_q_ino, orphan_ino] {
        if q != 0
            && (q as usize) <= inodes_count
            && active_inodes.contains(&q)
            && !actual_links.contains_key(&q)
        {
            actual_links.insert(q, 1);
        }
    }
    for ino_u32 in 1..=(inodes_count as u32) {
        if ino_u32 == EXT2_BAD_INO
            || (ino_u32 > EXT2_ROOT_INO
                && ino_u32 < first_ino
                && ino_u32 != EXT2_JOURNAL_INO
                && ino_u32 != usr_q_ino
                && ino_u32 != grp_q_ino
                && ino_u32 != prj_q_ino
                && ino_u32 != orphan_ino)
            || (prj_q_ino != 0 && ino_u32 == prj_q_ino)
            || (orphan_ino != 0 && ino_u32 == orphan_ino)
        {
            continue;
        }
        if !active_inodes.contains(&ino_u32) || bb_inodes.contains(&ino_u32) {
            continue;
        }
        prompt.cur_ino = ino_u32;
        let mut expected_links = *actual_links.get(&ino_u32).unwrap_or(&0);
        if expected_links == 0 {
            if inode_bad_map.contains(&ino_u32)
                && e2fsck_process_bad_inode(
                    fs,
                    &mut prompt,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                    &mut seen_inodes,
                    &mut seen_blocks,
                    &mut active_inodes,
                    &mut active_ino_list,
                    &mut is_dir_inode,
                    &mut is_reg_inode,
                    &mut inode_bad_map,
                    &mut grp_used_dirs,
                    opts.invalid_bitmaps_pre,
                    0,
                    ino_u32,
                    now_sec,
                )?
            {
                continue;
            }
            let iv = fs.read_inode(ino_u32)?;
            let has_ibody_ea =
                iv.inline_tail.len() >= 4 && r32(&iv.inline_tail, 0) == EXT2_EXT_ATTR_MAGIC;
            if iv.effective_blocks_512(&fs.sb) == 0
                && !has_ibody_ea
                && (iv.is_reg() || iv.is_dir())
                && prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!("Unattached zero-length inode {ino_u32}.  "),
                    Some(PromptKind::Clear),
                    true,
                    true,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                )
            {
                if !prompt.opt_no {
                    deallocate_inode_pass2(
                        fs,
                        &mut seen_inodes,
                        &mut seen_blocks,
                        &mut active_inodes,
                        &mut active_ino_list,
                        &mut is_dir_inode,
                        &mut is_reg_inode,
                        &mut inode_bad_map,
                        &mut grp_used_dirs,
                        opts.invalid_bitmaps_pre,
                        ino_u32,
                        now_sec,
                    )?;
                    was_changed = true;
                }
                continue;
            }

            let ans = prompt.fix_problem(
                fs.sys,
                &mut log,
                &format!("Unattached inode {ino_u32}\n"),
                Some(PromptKind::Connect),
                false,
                false,
                false,
                None,
                &mut fs_valid,
                &mut problems_fixed,
            );
            if prompt.preen_halted {
                return Ok(finish_preen_halt(fs, log));
            }
            if ans && !prompt.opt_no {
                if let Some(lpf_ino) = ensure_lost_and_found(
                    fs,
                    &mut prompt,
                    &mut seen_inodes,
                    &mut seen_blocks,
                    &mut pass1_lnf_repair_blk,
                    &mut active_inodes,
                    &mut active_ino_list,
                    &mut is_dir_inode,
                    &mut grp_used_dirs,
                    &mut actual_links,
                    &mut dir_dotdot,
                    &mut dir_parent,
                    &mut dir_list_inos,
                    &mut log,
                    &mut fs_valid,
                    &mut problems_fixed,
                    &mut was_changed,
                )? {
                    let target = fs.read_inode(ino_u32)?;
                    let name = format!("#{ino_u32}").into_bytes();
                    let ft = if has_ft { target.dir_file_type() } else { 0 };
                    let _ = fs.dir_add_entry(lpf_ino, &name, ino_u32, ft);
                    adjust_link_count(fs, &active_inodes, &mut actual_links, ino_u32, 1);
                    was_changed = true;
                    expected_links = *actual_links.get(&ino_u32).unwrap_or(&0);
                } else {
                    fs_valid = false;
                    continue;
                }
            } else {
                fs_valid = false;
                continue;
            }
        }
        let mut inode = fs.read_inode(ino_u32)?;
        if inode.links_count != expected_links {
            let ans = prompt.fix_problem(
                fs.sys,
                &mut log,
                &format!(
                    "Inode {ino_u32} ref count is {}, should be {expected_links}.  ",
                    inode.links_count
                ),
                Some(PromptKind::Fix),
                true,
                false,
                false,
                None,
                &mut fs_valid,
                &mut problems_fixed,
            );
            if ans && !prompt.opt_no {
                inode.links_count = expected_links;
                fs.write_inode(ino_u32, &inode)?;
                was_changed = true;
            }
        }
    }
    if let Some(lb) = pass1_lnf_repair_blk.take() {
        let g = ((lb - fdb) / bpg) as usize;
        let c = (((lb - fdb) % bpg) >> cr_bits) as usize;
        clear_seen_blk(&mut seen_blocks, fs, g, c);
    }

    // Pass 5: Check group summary information
    if opts.verbose {
        prompt.emit(fs.sys, &mut log, b"Pass 5: Checking group summary information\n");
    }
    let mut total_free_blocks = 0u64;
    let mut total_free_inodes = 0u32;
    let mut grp_free_b = vec![0u32; ng];
    let mut grp_free_i = vec![0u32; ng];

    let count_zero_bits = |bm: &[u8], nbits: usize| -> u32 {
        let full = nbits / 8;
        let rem = nbits % 8;
        let mut cnt: u32 = bm[..full].iter().map(|b| b.count_zeros()).sum();
        for bit in 0..rem {
            if (bm[full] & (1u8 << bit)) == 0 {
                cnt += 1;
            }
        }
        cnt
    };
    let bitmaps_differ = |a: &[u8], b: &[u8], nbits: usize| -> bool {
        let full = nbits / 8;
        let rem = nbits % 8;
        if a[..full] != b[..full] {
            return true;
        }
        if rem > 0 {
            let mask = (1u8 << rem) - 1;
            if (a[full] & mask) != (b[full] & mask) {
                return true;
            }
        }
        false
    };

    for g in 0..ng {
        let g_clusters = (fs.group_blocks_count(g) as u64 >> cr_bits) as usize;
        let free_b = match seen_blocks[g] {
            Some(ref bm) => count_zero_bits(bm, g_clusters),
            None => (g_clusters as u32).saturating_sub(fs.std_group_meta_clusters(g)),
        };
        let free_i = match seen_inodes[g] {
            Some(ref bm) => count_zero_bits(bm, ipg),
            None => ipg as u32,
        };
        grp_free_b[g] = free_b;
        grp_free_i[g] = free_i;
        total_free_blocks += (free_b as u64) << cr_bits;
        total_free_inodes += free_i;
    }

    let mut blk_ranges: Vec<(bool, u64, u64)> = Vec::new();
    let mut blk_diff_groups: Vec<usize> = Vec::new();
    let mut is_blk_diff = vec![false; ng];
    let mut is_blk_tail = vec![false; ng];
    let mut is_blk_eof_pad = vec![false; ng];
    let mut disk_grp_free_b = grp_free_b.clone();
    let blk_step = 1u64 << cr_bits;
    let cpg = fs.sb.clusters_per_group() as usize;

    let mut uninit_meta_by_grp: Vec<Vec<(u64, u64)>> = vec![Vec::new(); ng];
    {
        let mut add_uninit_range = |s: u64, count: u64| {
            if count == 0 || s < fdb || s >= blocks_count {
                return;
            }
            let end = s.saturating_add(count).min(blocks_count);
            let mut cur = s;
            while cur < end {
                let hg = ((cur - fdb) / bpg) as usize;
                if hg >= ng {
                    break;
                }
                let hg_end = (fdb + (hg as u64 + 1) * bpg).min(blocks_count);
                let seg_end = end.min(hg_end);
                if (fs.groups[hg].flags & BG_BLOCK_UNINIT) == 0 || seen_blocks[hg].is_some() {
                    uninit_meta_by_grp[hg].push((cur, seg_end));
                }
                cur = seg_end;
            }
        };
        for ug in 0..ng {
            if (fs.groups[ug].flags & BG_BLOCK_UNINIT) == 0 {
                continue;
            }
            add_uninit_range(fs.groups[ug].block_bitmap, 1);
            add_uninit_range(fs.groups[ug].inode_bitmap, 1);
            add_uninit_range(fs.groups[ug].inode_table, it_blocks as u64);
        }
    }

    for g in 0..ng {
        let mut blk_uninit = (fs.groups[g].flags & BG_BLOCK_UNINIT) != 0;
        if blk_uninit && seen_blocks[g].is_none() {
            continue;
        }
        let g_clusters = (fs.group_blocks_count(g) as u64 >> cr_bits) as usize;
        // When group is marked BLOCK_UNINIT, on-disk bitmap has only metadata bits set (pass5.c:420)
        let mut disk_bbm = if blk_uninit {
            fs.init_uninit_block_bitmap(g)?
        } else {
            fs.read_block_bitmap(g)?
        };
        let g_start = fs.group_first_block(g);
        for &(ms, me) in &uninit_meta_by_grp[g] {
            let cs = ((ms - g_start) >> cr_bits) as usize;
            let ce = (((me - 1 - g_start) >> cr_bits) + 1) as usize;
            for c in cs..ce.min(g_clusters) {
                set_bit(&mut disk_bbm, c);
            }
        }
        disk_grp_free_b[g] = count_zero_bits(&disk_bbm, g_clusters);
        let expected_bbm_owned;
        let expected_bbm: &[u8] = match seen_blocks[g] {
            Some(ref bm) => bm,
            None => {
                expected_bbm_owned = fs.init_uninit_block_bitmap(g)?;
                &expected_bbm_owned
            }
        };
        let bbm_diff = bitmaps_differ(&disk_bbm, expected_bbm, g_clusters);
        if bbm_diff {
            blk_diff_groups.push(g);
            is_blk_diff[g] = true;
            let mut cleared_uninit = false;
            for c in 0..g_clusters {
                let d_bit = (disk_bbm[c >> 3] & (1u8 << (c & 7))) != 0;
                let s_bit = (expected_bbm[c >> 3] & (1u8 << (c & 7))) != 0;
                if d_bit != s_bit {
                    let is_add = s_bit;
                    if is_add && blk_uninit && !cleared_uninit {
                        cleared_uninit = true;
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!("Group {g} block(s) in use but group is marked BLOCK_UNINIT\n"),
                            Some(PromptKind::Fix),
                            true,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            fs.groups[g].flags &= !BG_BLOCK_UNINIT;
                            fs.dirty_gdt = true;
                            blk_uninit = false;
                        }
                    }
                    let bnum = fdb + (g as u64) * bpg + ((c as u64) << cr_bits);
                    if let Some(last) = blk_ranges.last_mut() {
                        if last.0 == is_add && last.2 + blk_step == bnum {
                            last.2 = bnum;
                            continue;
                        }
                    }
                    blk_ranges.push((is_add, bnum, bnum));
                }
            }
        }
        if !blk_uninit {
            if cpg < bsize * 8 && check_and_fix_padding_bits(&mut disk_bbm, cpg, false) {
                is_blk_tail[g] = true;
            }
            if g_clusters < cpg && check_and_fix_padding_bits(&mut disk_bbm, g_clusters, false) {
                is_blk_eof_pad[g] = true;
            }
        }
    }
    let disk_total_free_blocks: u64 = disk_grp_free_b
        .iter()
        .map(|&v| (v as u64) << cr_bits)
        .sum();
    let mut blk_pad_groups: Vec<usize> = Vec::new();
    let mut is_blk_pad = vec![false; ng];
    for g in 0..ng {
        if is_blk_tail[g] || (is_blk_eof_pad[g] && !(!prompt.opt_no && !blk_diff_groups.is_empty())) {
            blk_pad_groups.push(g);
            is_blk_pad[g] = true;
        }
    }
    let mut bb_dirty = false;
    let mut fix_blk_bm = true;
    if !blk_ranges.is_empty() {
        let mut msg = b"Block bitmap differences: ".to_vec();
        for &(is_add, s, e) in &blk_ranges {
            let sign = if is_add { "+" } else { "-" };
            if s == e {
                msg.extend_from_slice(format!(" {sign}{s}").as_bytes());
            } else {
                msg.extend_from_slice(format!(" {sign}({s}--{e})").as_bytes());
            }
        }
        msg.push(b'\n');
        let msg_s = String_lossy(&msg);
        let ans = prompt.fix_problem(
            fs.sys,
            &mut log,
            &msg_s,
            Some(PromptKind::Fix),
            true,
            false,
            opts.preen,
            None,
            &mut fs_valid,
            &mut problems_fixed,
        );
        fix_blk_bm = ans && !prompt.opt_no;
        if fix_blk_bm {
            for &g in &blk_diff_groups {
                let g_clusters = (fs.group_blocks_count(g) as u64 >> cr_bits) as usize;
                let mut fixed_bm = match seen_blocks[g] {
                    Some(ref bm) => bm.clone(),
                    None => fs.init_uninit_block_bitmap(g)?,
                };
                let _ = check_and_fix_padding_bits(&mut fixed_bm, g_clusters, true);
                fs.write_block_bitmap(g, &fixed_bm)?;
            }
            bb_dirty = true;
            was_changed = true;
        }
    }
    for g in 0..ng {
        let free_b = if fix_blk_bm {
            grp_free_b[g]
        } else {
            disk_grp_free_b[g]
        };
        if fs.groups[g].free_blocks_count != free_b {
            let ans = prompt.fix_problem(
                fs.sys,
                &mut log,
                &format!(
                    "Free blocks count wrong for group #{g} ({}, counted={free_b}).\n",
                    fs.groups[g].free_blocks_count
                ),
                Some(PromptKind::Fix),
                true,
                false,
                opts.preen,
                None,
                &mut fs_valid,
                &mut problems_fixed,
            );
            if ans && !prompt.opt_no {
                fs.groups[g].free_blocks_count = free_b;
                fs.dirty_gdt = true;
                was_changed = true;
            }
        }
    }
    let exp_total_free_blocks = if fix_blk_bm {
        total_free_blocks
    } else {
        disk_total_free_blocks
    };
    if fs.sb.free_blocks_count() != exp_total_free_blocks {
        let ans = prompt.fix_problem(
            fs.sys,
            &mut log,
            &format!(
                "Free blocks count wrong ({}, counted={exp_total_free_blocks}).\n",
                fs.sb.free_blocks_count()
            ),
            Some(PromptKind::Fix),
            true,
            true, // PR_NO_OK (problem.c:2207)
            opts.preen,
            None,
            &mut fs_valid,
            &mut problems_fixed,
        );
        if ans && !prompt.opt_no {
            fs.sb.set_free_blocks_count(exp_total_free_blocks);
            fs.dirty_sb = true;
            was_changed = true;
        }
    }

    let mut ino_ranges: Vec<(bool, u64, u64)> = Vec::new();
    let mut ino_diff_groups: Vec<usize> = Vec::new();
    let mut ino_pad_groups: Vec<usize> = Vec::new();
    let mut is_ino_diff = vec![false; ng];
    let mut is_ino_pad = vec![false; ng];
    let mut disk_grp_free_i = grp_free_i.clone();
    let mut empty_ibm = vec![0u8; bsize];
    set_bits_to_end(&mut empty_ibm, ipg);
    for g in 0..ng {
        let free_i = grp_free_i[g];
        let mut ino_uninit = (fs.groups[g].flags & BG_INODE_UNINIT) != 0;
        if ino_uninit && free_i == ipg as u32 {
            disk_grp_free_i[g] = ipg as u32;
            continue;
        }
        let mut disk_ibm = if ino_uninit {
            empty_ibm.clone()
        } else {
            fs.read_inode_bitmap(g)?
        };
        disk_grp_free_i[g] = count_zero_bits(&disk_ibm, ipg);
        let expected_ibm: &[u8] = seen_inodes[g].as_deref().unwrap_or(&empty_ibm);
        if bitmaps_differ(&disk_ibm, expected_ibm, ipg) {
            ino_diff_groups.push(g);
            is_ino_diff[g] = true;
            let mut cleared_uninit = false;
            for bit in 0..ipg {
                let d_bit = (disk_ibm[bit >> 3] & (1u8 << (bit & 7))) != 0;
                let s_bit = (expected_ibm[bit >> 3] & (1u8 << (bit & 7))) != 0;
                if d_bit != s_bit {
                    let is_add = s_bit;
                    if is_add && ino_uninit && !cleared_uninit {
                        cleared_uninit = true;
                        let ans = prompt.fix_problem(
                            fs.sys,
                            &mut log,
                            &format!("Group {g} inode(s) in use but group is marked INODE_UNINIT\n"),
                            Some(PromptKind::Fix),
                            true,
                            false,
                            false,
                            None,
                            &mut fs_valid,
                            &mut problems_fixed,
                        );
                        if ans && !prompt.opt_no {
                            fs.groups[g].flags &= !BG_INODE_UNINIT;
                            fs.dirty_gdt = true;
                            ino_uninit = false;
                        }
                    }
                    let inum = (g * ipg + bit + 1) as u64;
                    if let Some(last) = ino_ranges.last_mut() {
                        if last.0 == is_add && last.2 + 1 == inum {
                            last.2 = inum;
                            continue;
                        }
                    }
                    ino_ranges.push((is_add, inum, inum));
                }
            }
        }
        if !ino_uninit && check_and_fix_padding_bits(&mut disk_ibm, ipg, false) {
            ino_pad_groups.push(g);
            is_ino_pad[g] = true;
        }
    }
    let disk_total_free_inodes: u32 = disk_grp_free_i.iter().sum();
    let mut ib_dirty = false;
    let mut fix_ino_bm = true;
    if !ino_ranges.is_empty() {
        let mut msg = b"Inode bitmap differences: ".to_vec();
        for &(is_add, s, e) in &ino_ranges {
            let sign = if is_add { "+" } else { "-" };
            if s == e {
                msg.extend_from_slice(format!(" {sign}{s}").as_bytes());
            } else {
                msg.extend_from_slice(format!(" {sign}({s}--{e})").as_bytes());
            }
        }
        msg.push(b'\n');
        let msg_s = String_lossy(&msg);
        let ans = prompt.fix_problem(
            fs.sys,
            &mut log,
            &msg_s,
            Some(PromptKind::Fix),
            true,
            false,
            opts.preen,
            None,
            &mut fs_valid,
            &mut problems_fixed,
        );
        fix_ino_bm = ans && !prompt.opt_no;
        if fix_ino_bm {
            for &g in &ino_diff_groups {
                let mut fixed_bm = seen_inodes[g].clone().unwrap_or_else(|| empty_ibm.clone());
                let _ = check_and_fix_padding_bits(&mut fixed_bm, ipg, true);
                fs.write_inode_bitmap(g, &fixed_bm)?;
            }
            ib_dirty = true;
            was_changed = true;
        }
    }
    for g in 0..ng {
        let free_i = if fix_ino_bm {
            grp_free_i[g]
        } else {
            disk_grp_free_i[g]
        };
        let used_dirs = grp_used_dirs[g];
        if fs.groups[g].free_inodes_count != free_i {
            let ans = prompt.fix_problem(
                fs.sys,
                &mut log,
                &format!(
                    "Free inodes count wrong for group #{g} ({}, counted={free_i}).\n",
                    fs.groups[g].free_inodes_count
                ),
                Some(PromptKind::Fix),
                true,
                false,
                opts.preen,
                None,
                &mut fs_valid,
                &mut problems_fixed,
            );
            if ans && !prompt.opt_no {
                fs.groups[g].free_inodes_count = free_i;
                fs.dirty_gdt = true;
                was_changed = true;
            }
        }
        if fs.groups[g].used_dirs_count != used_dirs {
            let ans = prompt.fix_problem(
                fs.sys,
                &mut log,
                &format!(
                    "Directories count wrong for group #{g} ({}, counted={used_dirs}).\n",
                    fs.groups[g].used_dirs_count
                ),
                Some(PromptKind::Fix),
                true,
                false,
                opts.preen,
                None,
                &mut fs_valid,
                &mut problems_fixed,
            );
            if ans && !prompt.opt_no {
                fs.groups[g].used_dirs_count = used_dirs;
                fs.dirty_gdt = true;
                was_changed = true;
            }
        }
    }
    let exp_total_free_inodes = if fix_ino_bm {
        total_free_inodes
    } else {
        disk_total_free_inodes
    };
    if fs.sb.free_inodes_count() != exp_total_free_inodes {
        let ans = prompt.fix_problem(
            fs.sys,
            &mut log,
            &format!(
                "Free inodes count wrong ({}, counted={exp_total_free_inodes}).\n",
                fs.sb.free_inodes_count()
            ),
            Some(PromptKind::Fix),
            true,
            true, // PR_NO_OK (problem.c:2197)
            opts.preen,
            None,
            &mut fs_valid,
            &mut problems_fixed,
        );
        if ans && !prompt.opt_no {
            fs.sb.set_free_inodes_count(exp_total_free_inodes);
            fs.dirty_sb = true;
            was_changed = true;
        }
    }
    // check_inode_end (e2fsck/pass5.c:60)
    if !ino_pad_groups.is_empty() {
        let ans = prompt.fix_problem(
            fs.sys,
            &mut log,
            "Padding at end of inode bitmap is not set. ",
            Some(PromptKind::Fix),
            true,
            false,
            false,
            None,
            &mut fs_valid,
            &mut problems_fixed,
        );
        if ans && !prompt.opt_no {
            for &g in &ino_pad_groups {
                let mut bm = if is_ino_diff[g] {
                    seen_inodes[g].clone().unwrap_or_else(|| empty_ibm.clone())
                } else {
                    fs.read_inode_bitmap(g)?
                };
                check_and_fix_padding_bits(&mut bm, ipg, true);
                fs.write_inode_bitmap(g, &bm)?;
            }
            ib_dirty = true;
            was_changed = true;
        }
    }
    // check_block_end (e2fsck/pass5.c:63)
    if !blk_pad_groups.is_empty() {
        let ans = prompt.fix_problem(
            fs.sys,
            &mut log,
            "Padding at end of block bitmap is not set. ",
            Some(PromptKind::Fix),
            true,
            false,
            false,
            None,
            &mut fs_valid,
            &mut problems_fixed,
        );
        if ans && !prompt.opt_no {
            for &g in &blk_pad_groups {
                let g_clusters = (fs.group_blocks_count(g) as u64 >> cr_bits) as usize;
                let mut bm = if is_blk_diff[g] {
                    match seen_blocks[g] {
                        Some(ref sbm) => sbm.clone(),
                        None => fs.init_uninit_block_bitmap(g)?,
                    }
                } else {
                    fs.read_block_bitmap(g)?
                };
                check_and_fix_padding_bits(&mut bm, g_clusters, true);
                fs.write_block_bitmap(g, &bm)?;
            }
            bb_dirty = true;
            was_changed = true;
        }
    }
    // check_inode_bitmap_checksum (e2fsck/pass5.c:82-134, PR_5_INODE_BITMAP_CSUM_INVALID)
    if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && !ib_dirty {
        let seed = fs.sb.csum_seed();
        let ibm_len = ipg.div_ceil(8).min(bsize);
        let mask = if fs.sb.has_incompat(INCOMPAT_64BIT) { !0u32 } else { 0xFFFF };
        for g in 0..ng {
            if (fs.groups[g].flags & BG_INODE_UNINIT) != 0 {
                continue;
            }
            let ibm = fs.read_inode_bitmap(g)?;
            let calc = crc32c_le(seed, &ibm[..ibm_len]);
            if (calc & mask) != (fs.groups[g].inode_bitmap_csum & mask) {
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!("Group {g} inode bitmap does not match checksum.\n"),
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    Some(LatchId::Ibitmap),
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if ans && !prompt.opt_no {
                    for rg in 0..ng {
                        if (fs.groups[rg].flags & BG_INODE_UNINIT) == 0 {
                            let rbm = fs.read_inode_bitmap(rg)?;
                            fs.groups[rg].inode_bitmap_csum = crc32c_le(seed, &rbm[..ibm_len]);
                            fs.dirty_gdt = true;
                        }
                    }
                    was_changed = true;
                    break;
                }
            }
        }
        prompt.latched.remove(&LatchId::Ibitmap);
    }
    // check_block_bitmap_checksum (e2fsck/pass5.c:136-180, PR_5_BLOCK_BITMAP_CSUM_INVALID)
    if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && !bb_dirty {
        let seed = fs.sb.csum_seed();
        let bbm_len = (fs.sb.clusters_per_group() as usize).div_ceil(8).min(bsize);
        let mask = if fs.sb.has_incompat(INCOMPAT_64BIT) { !0u32 } else { 0xFFFF };
        for g in 0..ng {
            if (fs.groups[g].flags & BG_BLOCK_UNINIT) != 0 {
                continue;
            }
            let bbm = fs.read_block_bitmap(g)?;
            let calc = crc32c_le(seed, &bbm[..bbm_len]);
            if (calc & mask) != (fs.groups[g].block_bitmap_csum & mask) {
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!("Group {g} block bitmap does not match checksum.\n"),
                    Some(PromptKind::Fix),
                    true,
                    false,
                    false,
                    Some(LatchId::Bbitmap),
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if ans && !prompt.opt_no {
                    for rg in 0..ng {
                        if (fs.groups[rg].flags & BG_BLOCK_UNINIT) == 0 {
                            let rbm = fs.read_block_bitmap(rg)?;
                            fs.groups[rg].block_bitmap_csum = crc32c_le(seed, &rbm[..bbm_len]);
                            fs.dirty_gdt = true;
                        }
                    }
                    was_changed = true;
                    break;
                }
            }
        }
        prompt.latched.remove(&LatchId::Bbitmap);
    }
    if prompt.preen_halted {
        return Ok(finish_preen_halt(fs, log));
    }

    if !prompt.opt_no && fs.sb.has_ro_compat(RO_COMPAT_GDT_CSUM | RO_COMPAT_METADATA_CSUM) {
        for g in 0..ng {
            let max_used_plus_1 = if let Some(ref bm) = seen_inodes[g] {
                let mut m = 0usize;
                for bit in 0..ipg {
                    if (bm[bit >> 3] & (1u8 << (bit & 7))) != 0 {
                        m = bit + 1;
                    }
                }
                m
            } else {
                0
            };
            let unused = (ipg - max_used_plus_1) as u32;
            if fs.groups[g].itable_unused != unused {
                fs.groups[g].itable_unused = unused;
                fs.dirty_gdt = true;
            }
            if max_used_plus_1 == 0 && (fs.groups[g].flags & BG_INODE_UNINIT) == 0 {
                fs.groups[g].flags |= BG_INODE_UNINIT;
                fs.dirty_gdt = true;
            }
        }
    }

    if opts.recreate_journal && fs_valid {
        let jblks: u32 = if blocks_count < 2048 {
            0
        } else if blocks_count < 32768 {
            1024
        } else if blocks_count < 262144 {
            4096
        } else if blocks_count < 524288 {
            8192
        } else if blocks_count < 4194304 {
            16384
        } else {
            32768
        };
        let ans = prompt.fix_problem(
            fs.sys,
            &mut log,
            "Recreate journal",
            Some(PromptKind::Null),
            true,
            true,
            false,
            None,
            &mut fs_valid,
            &mut problems_fixed,
        );
        if ans && !prompt.opt_no && jblks >= 1024 {
            prompt.emit(
                fs.sys,
                &mut log,
                format!("Creating journal ({jblks} blocks): ").as_bytes(),
            );
            match create_internal_journal(fs, jblks) {
                Ok(()) => {
                    prompt.emit(
                        fs.sys,
                        &mut log,
                        b" Done.\n\n*** journal has been regenerated ***\n",
                    );
                    was_changed = true;
                    problems_fixed = true;
                }
                Err(e) => {
                    prompt.emit(
                        fs.sys,
                        &mut log,
                        format!("{}: while trying to create journal\n", ext2_err_msg(e)).as_bytes(),
                    );
                }
            }
        }
    }

    if !prompt.opt_no {
        e2fsck_check_init_orphan_file(
            fs,
            &mut prompt,
            &mut log,
            &mut fs_valid,
            &mut problems_fixed,
            &mut was_changed,
        );
    }

    if !opts.invalid_bitmaps_pre && fs.sb.has_ro_compat(RO_COMPAT_QUOTA | RO_COMPAT_PROJECT) {
        let mut usr_live: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        let mut grp_live: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        let mut prj_live: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        let prj_q_cur = fs.sb.prj_quota_inum();
        let orp_cur = fs.sb.orphan_file_inum();
        for &ino in &active_ino_list {
            if !active_inodes.contains(&ino) {
                continue;
            }
            if ino != EXT2_ROOT_INO
                && (ino < first_ino || ino == prj_q_cur || (orp_cur != 0 && ino == orp_cur))
            {
                continue;
            }
            let Ok(iv) = fs.read_inode(ino) else {
                continue;
            };
            if iv.links_count == 0 || (iv.flags & EXT4_EA_INODE_FL) != 0 {
                continue;
            }
            let stat_blks = if fs.sb.has_ro_compat(RO_COMPAT_HUGE_FILE)
                && (iv.flags & EXT4_HUGE_FILE_FL) != 0
            {
                iv.blocks_512 * spb
            } else {
                iv.blocks_512
            };
            let space = stat_blks * 512;
            let u = usr_live.entry(iv.uid).or_insert((0, 0));
            u.0 += space;
            u.1 += 1;
            let g_ent = grp_live.entry(iv.gid).or_insert((0, 0));
            g_ent.0 += space;
            g_ent.1 += 1;
            let p_ent = prj_live.entry(iv.projid).or_insert((0, 0));
            p_ent.0 += space;
            p_ent.1 += 1;
        }
        let quota_specs = [
            (0u32, fs.sb.usr_quota_inum(), 0xd9c0_1f11u32, &usr_live),
            (1u32, fs.sb.grp_quota_inum(), 0xd9c0_1927u32, &grp_live),
            (
                2u32,
                if fs.sb.has_ro_compat(RO_COMPAT_PROJECT) {
                    fs.sb.prj_quota_inum()
                } else {
                    0
                },
                0xd9c0_3f14u32,
                &prj_live,
            ),
        ];
        for (qtype_idx, qino, magic, live_map) in quota_specs {
            if qino == 0 || (qino as usize) > inodes_count {
                continue;
            }
            let mut inconsistent = false;
            let disk_dquots = match fs.quota_scan_inode(qino) {
                Ok(v) => {
                    let mut seen_ids: BTreeSet<u32> = BTreeSet::new();
                    for dq in &v {
                        seen_ids.insert(dq.id);
                        let (act_space, act_inos) = live_map.get(&dq.id).copied().unwrap_or((0, 0));
                        if act_space != dq.curspace || act_inos != dq.curinodes {
                            prompt.emit_err(
                                fs.sys,
                                &mut log,
                                format!(
                                    "[QUOTA WARNING] Usage inconsistent for ID {}:actual ({act_space}, {act_inos}) != expected ({}, {})\n",
                                    dq.id, dq.curspace, dq.curinodes
                                )
                                .as_bytes(),
                            );
                            inconsistent = true;
                        }
                    }
                    for (&id, &(act_space, act_inos)) in live_map {
                        if !seen_ids.contains(&id) && (act_space > 0 || act_inos > 0) {
                            prompt.emit_err(
                                fs.sys,
                                &mut log,
                                format!("[QUOTA WARNING] Missing quota entry ID {id}\n").as_bytes(),
                            );
                            inconsistent = true;
                        }
                    }
                    v
                }
                Err(_) => {
                    inconsistent = true;
                    Vec::new()
                }
            };
            if inconsistent {
                let ans = prompt.fix_problem(
                    fs.sys,
                    &mut log,
                    &format!("Update quota info for quota type {qtype_idx}"),
                    Some(PromptKind::Null),
                    true,
                    false,
                    false,
                    None,
                    &mut fs_valid,
                    &mut problems_fixed,
                );
                if ans && !prompt.opt_no {
                    let mut merged_map: BTreeMap<u32, QuotaDquot> = BTreeMap::new();
                    for dq in disk_dquots {
                        let mut updated = dq;
                        updated.curspace = 0;
                        updated.curinodes = 0;
                        merged_map.insert(dq.id, updated);
                    }
                    for (&id, &(act_space, act_inos)) in live_map {
                        let entry = merged_map.entry(id).or_insert(QuotaDquot {
                            id,
                            ..Default::default()
                        });
                        entry.curspace = act_space;
                        entry.curinodes = act_inos;
                    }
                    let merged_vec: Vec<QuotaDquot> = merged_map
                        .into_values()
                        .filter(|d| {
                            d.curinodes > 0
                                || d.curspace > 0
                                || d.bhardlimit > 0
                                || d.bsoftlimit > 0
                                || d.ihardlimit > 0
                                || d.isoftlimit > 0
                                || d.btime > 0
                                || d.itime > 0
                        })
                        .collect();
                    if fs
                        .write_single_quota_inode(qino, magic, e2fsck_now_sec(fs.sys), merged_vec)
                        .is_ok()
                    {
                        was_changed = true;
                    }
                }
            }
        }
    }

    // Matching e2fsck/unix.c:2078-2150 cleanup sequence!
    let mut exit_code = 0i32;
    if !prompt.opt_no {
        if fs_valid {
            if !orig_valid_fs {
                exit_code |= 1;
            }
            fs.sb.set_state(EXT2_VALID_FS);
            if fs.master_sb_only && (fs.sb.state() & EXT2_ERROR_FS) == 0 {
                let mut need_backup_sync = opts.sb_specified;
                if !need_backup_sync {
                    for bg in 1..ng {
                        if !fs.sb.bg_has_super(bg) {
                            continue;
                        }
                        let Some(sb_blk) = fs.sb.super_and_bgd_loc(bg).0 else {
                            continue;
                        };
                        let mut bsb_raw = [0u8; 1024];
                        if pread_exact(fs.sys, fs.fd, &mut bsb_raw, fs.dev_offset + sb_blk * bsize as u64).is_err() {
                            continue;
                        }
                        let bsb = SuperBlock { raw: bsb_raw };
                        if bsb.magic() != EXT2_SUPER_MAGIC || bsb.rev_level() > 1 {
                            continue;
                        }
                        let isz_chk = if bsb.rev_level() >= 1 { bsb.inode_size() } else { 128 };
                        if isz_chk < 128 {
                            continue;
                        }
                        if bsb.feature_compat() != fs.sb.feature_compat()
                            || (bsb.feature_incompat() & !INCOMPAT_RECOVER)
                                != (fs.sb.feature_incompat() & !INCOMPAT_RECOVER)
                            || bsb.feature_ro_compat() != fs.sb.feature_ro_compat()
                            || bsb.blocks_count() != fs.sb.blocks_count()
                            || bsb.inodes_count() != fs.sb.inodes_count()
                            || bsb.uuid() != fs.sb.uuid()
                        {
                            need_backup_sync = true;
                        }
                        break;
                    }
                }
                if need_backup_sync {
                    fs.master_sb_only = false;
                    fs.dirty_gdt = true;
                    fs.skip_gdt_csum_update = false;
                }
            }
        } else {
            let st = fs.sb.state() & !EXT2_VALID_FS;
            fs.sb.set_state(st);
        }
        let now = e2fsck_now_sec(fs.sys);
        fs.sb.set_lastcheck(now);
        fs.sb.set_mnt_count(0);
        if dir_optimized && !problems_fixed {
            let bbm_flushes = fs
                .groups
                .iter()
                .filter(|gd| (gd.flags & BG_BLOCK_UNINIT) == 0)
                .count();
            fs.bytes_written = fs
                .bytes_written
                .saturating_add(((bbm_flushes + fs.sb.gdt_blocks()) * bsize) as u64);
        }
        fs.dirty_sb = true;
        fs.flush()?;
        fs.mmp_stop();
    }

    if was_changed {
        if problems_fixed {
            exit_code |= 1;
        }
        if !opts.preen {
            prompt.emit(
                fs.sys,
                &mut log,
                format!("\n{label_s}: ***** FILE SYSTEM WAS MODIFIED *****\n").as_bytes(),
            );
        }
    }
    if !fs_valid {
        if !opts.preen {
            prompt.emit(
                fs.sys,
                &mut log,
                format!("\n{label_s}: ********** WARNING: Filesystem still has errors **********\n\n")
                    .as_bytes(),
            );
        }
        exit_code |= 4;
        exit_code &= !1;
    }

    let used_inos = (inodes_count as u32).wrapping_sub(fs.sb.free_inodes_count());
    let used_blks = blocks_count.wrapping_sub(fs.sb.free_blocks_count());
    if !opts.show_verbose_stats {
        let frag_pct10 = if used_inos > 0 {
            ((fragmented * 10_000 / used_inos as usize) + 5) / 10
        } else {
            0
        };
        prompt.emit(
            fs.sys,
            &mut log,
            format!(
                "{label_s}: {used_inos}/{inodes_count} files ({}.{}% non-contiguous), {used_blks}/{blocks_count} blocks\n",
                frag_pct10 / 10,
                frag_pct10 % 10,
            )
            .as_bytes(),
        );
    } else {
        let mut reg_cnt = 0u32;
        let mut dir_cnt = 0u32;
        let mut chr_cnt = 0u32;
        let mut blk_cnt_s = 0u32;
        let mut fifo_cnt = 0u32;
        let mut sym_cnt = 0u32;
        let mut fast_sym_cnt = 0u32;
        let mut sock_cnt = 0u32;
        let mut ind_cnt = 0u32;
        let mut dind_cnt = 0u32;
        let mut tind_cnt = 0u32;
        let mut large_cnt = 0u32;
        for &ino_u32 in &active_ino_list {
            if !active_inodes.contains(&ino_u32) || (ino_u32 != EXT2_ROOT_INO && ino_u32 < first_ino)
            {
                continue;
            }
            let Ok(iv) = fs.read_inode(ino_u32) else {
                continue;
            };
            match iv.mode & S_IFMT {
                S_IFREG => {
                    reg_cnt += 1;
                    if (iv.size >> 31) != 0 {
                        large_cnt += 1;
                    }
                }
                S_IFDIR => dir_cnt += 1,
                S_IFCHR => chr_cnt += 1,
                S_IFBLK => blk_cnt_s += 1,
                S_IFIFO => fifo_cnt += 1,
                S_IFLNK => {
                    sym_cnt += 1;
                    let a_sects = if iv.file_acl != 0 { spb } else { 0 };
                    if (iv.flags & EXT4_INLINE_DATA_FL) == 0 && iv.blocks_512 == a_sects {
                        fast_sym_cnt += 1;
                    }
                }
                S_IFSOCK => sock_cnt += 1,
                _ => {}
            }
            if (iv.flags & EXT4_EXTENTS_FL) == 0 && (iv.flags & EXT4_INLINE_DATA_FL) == 0 {
                if iv.block[12] != 0 {
                    ind_cnt += 1;
                }
                if iv.block[13] != 0 {
                    dind_cnt += 1;
                }
                if iv.block[14] != 0 {
                    tind_cnt += 1;
                }
            }
        }
        let badblocks_cnt = bad_blocks.len() as u32;
        let mut total_cnt = 0u32;
        let mut links_cnt = 0u32;
        for (&ino_k, &lnk) in &actual_links {
            if lnk > 0
                && active_inodes.contains(&ino_k)
                && (ino_k == EXT2_ROOT_INO || ino_k >= first_ino)
            {
                total_cnt += lnk as u32;
                links_cnt += (lnk as u32) - 1;
            }
        }
        let dir_links = (2 * dir_cnt).saturating_sub(1);
        let num_links = links_cnt.saturating_sub(dir_links);
        let num_files = total_cnt.saturating_sub(dir_links);
        let ino_pct = if inodes_count > 0 {
            100.0 * (used_inos as f64) / (inodes_count as f64)
        } else {
            0.0
        };
        let blk_pct = if blocks_count > 0 {
            100.0 * (used_blks as f64) / (blocks_count as f64)
        } else {
            0.0
        };
        let frag_pct_file = if used_inos > 0 {
            ((frag_files * 10_000 / used_inos as usize) + 5) / 10
        } else {
            0
        };
        let frag_pct_dir = if used_inos > 0 {
            ((frag_dirs * 10_000 / used_inos as usize) + 5) / 10
        } else {
            0
        };
        let mut stats = alloc::string::String::new();
        use core::fmt::Write;
        let _ = writeln!(
            stats,
            "\n{:12} {} ({:.2}%, out of {})",
            used_inos,
            if used_inos == 1 { "inode used" } else { "inodes used" },
            ino_pct,
            inodes_count
        );
        let _ = writeln!(
            stats,
            "{:12} {} ({}.{}%)",
            frag_files,
            if frag_files == 1 {
                "non-contiguous file"
            } else {
                "non-contiguous files"
            },
            frag_pct_file / 10,
            frag_pct_file % 10
        );
        let _ = writeln!(
            stats,
            "{:12} {} ({}.{}%)",
            frag_dirs,
            if frag_dirs == 1 {
                "non-contiguous directory"
            } else {
                "non-contiguous directories"
            },
            frag_pct_dir / 10,
            frag_pct_dir % 10
        );
        let _ = writeln!(
            stats,
            "             # of inodes with ind/dind/tind blocks: {ind_cnt}/{dind_cnt}/{tind_cnt}"
        );
        if let Some(hi) = extent_depth_count.iter().rposition(|&c| c > 0) {
            let _ = write!(stats, "             Extent depth histogram: ");
            for d_idx in 0..=hi {
                if d_idx > 0 {
                    let _ = write!(stats, "/");
                }
                let _ = write!(stats, "{}", extent_depth_count[d_idx]);
            }
            let _ = writeln!(stats);
        }
        let _ = writeln!(
            stats,
            "{:12} {} ({:.2}%, out of {})",
            used_blks,
            if used_blks == 1 { "block used" } else { "blocks used" },
            blk_pct,
            blocks_count
        );
        let _ = writeln!(
            stats,
            "{:12} {}",
            badblocks_cnt,
            if badblocks_cnt == 1 { "bad block" } else { "bad blocks" }
        );
        let _ = writeln!(
            stats,
            "{:12} {}",
            large_cnt,
            if large_cnt == 1 { "large file" } else { "large files" }
        );
        let _ = writeln!(
            stats,
            "\n{:12} {}",
            reg_cnt,
            if reg_cnt == 1 { "regular file" } else { "regular files" }
        );
        let _ = writeln!(
            stats,
            "{:12} {}",
            dir_cnt,
            if dir_cnt == 1 { "directory" } else { "directories" }
        );
        let _ = writeln!(
            stats,
            "{:12} {}",
            chr_cnt,
            if chr_cnt == 1 {
                "character device file"
            } else {
                "character device files"
            }
        );
        let _ = writeln!(
            stats,
            "{:12} {}",
            blk_cnt_s,
            if blk_cnt_s == 1 {
                "block device file"
            } else {
                "block device files"
            }
        );
        let _ = writeln!(
            stats,
            "{:12} {}",
            fifo_cnt,
            if fifo_cnt == 1 { "fifo" } else { "fifos" }
        );
        let _ = writeln!(
            stats,
            "{:12} {}",
            num_links,
            if num_links == 1 { "link" } else { "links" }
        );
        let _ = writeln!(
            stats,
            "{:12} {} ({} {})",
            sym_cnt,
            if sym_cnt == 1 { "symbolic link" } else { "symbolic links" },
            fast_sym_cnt,
            if fast_sym_cnt == 1 {
                "fast symbolic link"
            } else {
                "fast symbolic links"
            }
        );
        let _ = writeln!(
            stats,
            "{:12} {}",
            sock_cnt,
            if sock_cnt == 1 { "socket" } else { "sockets" }
        );
        let _ = writeln!(stats, "------------");
        let _ = writeln!(
            stats,
            "{:12} {}",
            num_files,
            if num_files == 1 { "file" } else { "files" }
        );
        prompt.emit(fs.sys, &mut log, stats.as_bytes());
    }

    return Ok(FsckReport {
        exit_code,
        log,
        restart_from_pass0: false,
        was_changed,
        problems_fixed,
        prompt_opt_yes: prompt.opt_yes,
        prompt_yes_answers: prompt.yes_answers,
    });
    }
}

// ---- Resizing (full 5-phase resize2fs engine, sparse bitmaps, minimum size) ----

pub const RSZ_PASS_EXTEND_ITABLE: u32 = 1;
pub const RSZ_PASS_BLOCK_RELOC: u32 = 2;
pub const RSZ_PASS_INODE_SCAN: u32 = 3;
pub const RSZ_PASS_INODE_REF_UPD: u32 = 4;
pub const RSZ_PASS_MOVE_ITABLE: u32 = 5;

pub const RSZ_FLAG_PERCENT_COMPLETE: u32 = 0x0100;
pub const RSZ_FLAG_ENABLE_64BIT: u32 = 0x0400;
pub const RSZ_FLAG_DISABLE_64BIT: u32 = 0x0800;

/// Sparse interval bitmap storing disjoint coalesced half-open `[start, end)` intervals.
#[derive(Clone, Default)]
pub struct SparseBitmap {
    map: BTreeMap<u64, u64>,
}

impl SparseBitmap {
    pub fn new() -> Self {
        Self { map: BTreeMap::new() }
    }

    pub fn test(&self, bit: u64) -> bool {
        if let Some((_, &end)) = self.map.range(..=bit).next_back() {
            bit < end
        } else {
            false
        }
    }

    pub fn mark(&mut self, bit: u64) {
        self.mark_range(bit, 1);
    }

    pub fn unmark(&mut self, bit: u64) {
        self.unmark_range(bit, 1);
    }

    pub fn mark_range(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        let mut s = start;
        let mut e = start.saturating_add(len);
        if let Some((&prev_s, &prev_e)) = self.map.range(..=s).next_back() {
            if prev_e >= s {
                s = prev_s;
                e = e.max(prev_e);
                self.map.remove(&prev_s);
            }
        }
        let mut to_remove = Vec::new();
        for (&cur_s, &cur_e) in self.map.range(s..=e) {
            e = e.max(cur_e);
            to_remove.push(cur_s);
        }
        for k in to_remove {
            self.map.remove(&k);
        }
        self.map.insert(s, e);
    }

    pub fn unmark_range(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        let end = start.saturating_add(len);
        let mut inserts: Vec<(u64, u64)> = Vec::new();
        let mut removes: Vec<u64> = Vec::new();
        if let Some((&prev_s, &prev_e)) = self.map.range(..start).next_back() {
            if prev_e > start {
                removes.push(prev_s);
                inserts.push((prev_s, start));
                if prev_e > end {
                    inserts.push((end, prev_e));
                }
            }
        }
        for (&cur_s, &cur_e) in self.map.range(start..end) {
            removes.push(cur_s);
            if cur_e > end {
                inserts.push((end, cur_e));
            }
        }
        for k in removes {
            self.map.remove(&k);
        }
        for (ks, ke) in inserts {
            self.map.insert(ks, ke);
        }
    }

    pub fn load_slice(&mut self, base: u64, nbits: usize, buf: &[u8]) {
        let mut i = 0usize;
        while i < nbits {
            if (i & 7) == 0 && (i + 8) <= nbits {
                let b = buf[i >> 3];
                if b == 0 {
                    i += 8;
                    continue;
                }
                if b == 0xFF {
                    let s = i;
                    i += 8;
                    while (i + 8) <= nbits && buf[i >> 3] == 0xFF {
                        i += 8;
                    }
                    self.mark_range(base + s as u64, (i - s) as u64);
                    continue;
                }
            }
            if test_bit(buf, i) {
                let s = i;
                i += 1;
                while i < nbits && test_bit(buf, i) {
                    i += 1;
                }
                self.mark_range(base + s as u64, (i - s) as u64);
            } else {
                i += 1;
            }
        }
    }

    pub fn extract_slice(&self, base: u64, nbits: usize, out: &mut [u8]) {
        if nbits == 0 {
            return;
        }
        let end = base.saturating_add(nbits as u64);
        if let Some((&_ps, &pe)) = self.map.range(..base).next_back() {
            if pe > base {
                let hi = pe.min(end);
                for u in base..hi {
                    set_bit(out, (u - base) as usize);
                }
            }
        }
        for (&s, &e) in self.map.range(base..end) {
            let hi = e.min(end);
            for u in s..hi {
                set_bit(out, (u - base) as usize);
            }
        }
    }

    pub fn count_in_range(&self, base: u64, len: u64) -> u64 {
        if len == 0 {
            return 0;
        }
        let end = base.saturating_add(len);
        let mut total = 0u64;
        if let Some((&_ps, &pe)) = self.map.range(..base).next_back() {
            if pe > base {
                total += pe.min(end) - base;
            }
        }
        for (&s, &e) in self.map.range(base..end) {
            total += e.min(end) - s;
        }
        total
    }

    /// Find the first `u` in `[start, max_start]` such that `[u, u + run_len)` is completely clear
    /// and `u + run_len <= total_limit`.
    pub fn find_first_zero_run(
        &self,
        start: u64,
        max_start: u64,
        total_limit: u64,
        run_len: u64,
    ) -> Option<u64> {
        if run_len == 0 || start > max_start || start.saturating_add(run_len) > total_limit {
            return None;
        }
        let mut cur = start;
        loop {
            if cur > max_start || cur.saturating_add(run_len) > total_limit {
                return None;
            }
            if let Some((&_ps, &pe)) = self.map.range(..=cur).next_back() {
                if pe > cur {
                    cur = pe;
                    continue;
                }
            }
            let win_end = cur.saturating_add(run_len);
            if let Some((&_ns, &ne)) = self.map.range(cur..win_end).next() {
                cur = ne;
                continue;
            }
            return Some(cur);
        }
    }

    pub fn last_set_in_range(&self, base: u64, len: u64) -> Option<u64> {
        if len == 0 {
            return None;
        }
        let end = base.saturating_add(len);
        if let Some((&_s, &e)) = self.map.range(..end).next_back() {
            if e > base {
                return Some(e.min(end) - 1);
            }
        }
        None
    }

    pub fn resize_padded(&mut self, valid_end: u64, real_end: u64) {
        self.unmark_range(valid_end, u64::MAX - valid_end);
        if real_end > valid_end {
            self.mark_range(valid_end, real_end - valid_end);
        }
    }

    pub fn first_set_from(&self, from: u64) -> Option<u64> {
        if let Some((&_s, &e)) = self.map.range(..=from).next_back() {
            if e > from {
                return Some(from);
            }
        }
        self.map.range(from..).next().map(|(&s, _)| s)
    }

    pub fn iter_set_in_range(&self, base: u64, end: u64) -> Vec<(u64, u64)> {
        let mut runs = Vec::new();
        if base >= end {
            return runs;
        }
        if let Some((&_s, &e)) = self.map.range(..base).next_back() {
            if e > base {
                runs.push((base, e.min(end)));
            }
        }
        for (&s, &e) in self.map.range(base..end) {
            runs.push((s, e.min(end)));
        }
        runs
    }
}

/// Sparse relocation table mapping contiguous old locations to contiguous new locations.
#[derive(Clone, Default)]
struct ExtentMap {
    entries: Vec<(u64, u64, u64)>, // (old_loc, new_loc, size)
}

impl ExtentMap {
    fn new() -> Self {
        Self { entries: Vec::new() }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn add(&mut self, old_loc: u64, new_loc: u64) {
        if let Some(last) = self.entries.last_mut() {
            if last.0 + last.2 == old_loc && last.1 + last.2 == new_loc {
                last.2 += 1;
                return;
            }
            if old_loc > last.0 + last.2 {
                self.entries.push((old_loc, new_loc, 1));
                return;
            }
        } else {
            self.entries.push((old_loc, new_loc, 1));
            return;
        }
        let idx = self.entries.partition_point(|e| e.0 <= old_loc);
        if idx > 0 {
            let prev = &mut self.entries[idx - 1];
            if prev.0 + prev.2 == old_loc && prev.1 + prev.2 == new_loc {
                prev.2 += 1;
                return;
            }
        }
        self.entries.insert(idx, (old_loc, new_loc, 1));
    }

    fn translate(&self, old_loc: u64) -> Option<u64> {
        let idx = self.entries.partition_point(|e| e.0 <= old_loc);
        if idx == 0 {
            return None;
        }
        let (os, ns, len) = self.entries[idx - 1];
        if old_loc < os + len {
            Some(ns + (old_loc - os))
        } else {
            None
        }
    }

    fn translate_blk(&self, sb: &SuperBlock, old_blk: u64) -> Option<u64> {
        let cr_bits = sb.cluster_ratio_bits();
        let cmask = (1u64 << cr_bits) - 1;
        let old_c = old_blk >> cr_bits;
        self.translate(old_c).map(|nc| (nc << cr_bits) + (old_blk & cmask))
    }

    fn iter(&self) -> &[(u64, u64, u64)] {
        &self.entries
    }
}

#[derive(Clone)]
struct FsView {
    sb: SuperBlock,
    groups: Vec<GroupDesc>,
    stride: u32,
    block_map: SparseBitmap,
    inode_map: SparseBitmap,
}

impl FsView {
    fn from_fs(fs: &Ext2Fs<'_>) -> Self {
        Self {
            sb: fs.sb.clone(),
            groups: fs.groups.clone(),
            stride: fs.sb.raid_stride() as u32,
            block_map: SparseBitmap::new(),
            inode_map: SparseBitmap::new(),
        }
    }

    fn cr_bits(&self) -> u32 {
        self.sb.cluster_ratio_bits()
    }

    fn cr(&self) -> u64 {
        1u64 << self.cr_bits()
    }

    fn b2c(&self, blk: u64) -> u64 {
        blk >> self.cr_bits()
    }

    fn c2b(&self, clu: u64) -> u64 {
        clu << self.cr_bits()
    }

    fn fdb_c(&self) -> u64 {
        self.b2c(self.sb.first_data_block() as u64)
    }

    fn has_gdt_csum(&self) -> bool {
        self.sb.has_ro_compat(RO_COMPAT_GDT_CSUM | RO_COMPAT_METADATA_CSUM)
    }

    fn group_first_block(&self, g: usize) -> u64 {
        self.sb.first_data_block() as u64 + (g as u64) * (self.sb.blocks_per_group() as u64)
    }

    fn group_blocks_count(&self, g: usize) -> u64 {
        let start = self.group_first_block(g);
        let total = self.sb.blocks_count();
        if start >= total {
            0
        } else {
            (total - start).min(self.sb.blocks_per_group() as u64)
        }
    }

    fn group_last_block(&self, g: usize) -> u64 {
        let cnt = self.group_blocks_count(g);
        if cnt == 0 {
            self.group_first_block(g)
        } else {
            self.group_first_block(g) + cnt - 1
        }
    }

    fn group_of_blk(&self, blk: u64) -> Option<usize> {
        let fdb = self.sb.first_data_block() as u64;
        let bpg = self.sb.blocks_per_group() as u64;
        if blk < fdb || blk >= self.sb.blocks_count() || bpg == 0 {
            return None;
        }
        let g = ((blk - fdb) / bpg) as usize;
        if g < self.groups.len() { Some(g) } else { None }
    }

    fn block_alloc_stats(&mut self, blk: u64, inuse: i32) {
        if blk < self.sb.first_data_block() as u64 || blk >= self.sb.blocks_count() {
            return;
        }
        let c = self.b2c(blk);
        if inuse > 0 {
            self.block_map.mark(c);
        } else {
            self.block_map.unmark(c);
        }
        if let Some(g) = self.group_of_blk(blk) {
            if inuse > 0 {
                self.groups[g].free_blocks_count =
                    self.groups[g].free_blocks_count.wrapping_sub(inuse as u32);
            } else {
                self.groups[g].free_blocks_count =
                    self.groups[g].free_blocks_count.wrapping_add((-inuse) as u32);
            }
            self.groups[g].flags &= !BG_BLOCK_UNINIT;
            self.groups[g].update_checksum(&self.sb, g as u32);
        }
        let delta = (inuse as i64) * (self.cr() as i64);
        let cur = self.sb.free_blocks_count() as i64 - delta;
        self.sb.set_free_blocks_count(cur.max(0) as u64);
    }

    fn inode_alloc_stats(&mut self, ino: u32, inuse: i32, is_dir: bool) {
        if ino == 0 || ino > self.sb.inodes_count() {
            return;
        }
        let ipg = self.sb.inodes_per_group();
        let g = ((ino - 1) / ipg) as usize;
        if g >= self.groups.len() {
            return;
        }
        if inuse > 0 {
            self.inode_map.mark(ino as u64);
        } else {
            self.inode_map.unmark(ino as u64);
        }
        if inuse > 0 {
            self.groups[g].free_inodes_count =
                self.groups[g].free_inodes_count.wrapping_sub(inuse as u32);
            if is_dir {
                self.groups[g].used_dirs_count =
                    self.groups[g].used_dirs_count.wrapping_add(inuse as u32);
            }
        } else {
            self.groups[g].free_inodes_count =
                self.groups[g].free_inodes_count.wrapping_add((-inuse) as u32);
            if is_dir {
                self.groups[g].used_dirs_count =
                    self.groups[g].used_dirs_count.wrapping_sub((-inuse) as u32);
            }
        }
        self.groups[g].flags &= !BG_INODE_UNINIT;
        if self.has_gdt_csum() {
            let g_base = (g as u32) * ipg;
            let first_unused = ipg - self.groups[g].itable_unused + g_base + 1;
            if ino >= first_unused {
                self.groups[g].itable_unused = g_base + ipg - ino;
            }
            self.groups[g].update_checksum(&self.sb, g as u32);
        }
        let total = self.sb.free_inodes_count() as i64 - inuse as i64;
        self.sb.set_free_inodes_count(total.max(0) as u32);
    }

    fn reserve_super_and_bgd(&self, group: usize, bmap: &mut SparseBitmap) {
        let (super_blk, old_desc, new_desc, _) = self.sb.super_and_bgd_loc(group);
        let old_desc_blocks = if self.sb.has_incompat(INCOMPAT_META_BG) {
            self.sb.first_meta_bg() as u64
        } else {
            (self.sb.gdt_blocks() + self.sb.reserved_gdt_blocks() as usize) as u64
        };
        let bsize = self.sb.block_size();
        let total = self.sb.blocks_count();
        if let Some(sb_blk) = super_blk {
            bmap.mark(self.b2c(sb_blk));
        } else if group == 0 {
            bmap.mark(self.b2c(0));
        }
        if group == 0 && bsize == 1024 && self.cr() > 1 {
            bmap.mark(self.b2c(0));
        }
        if let Some((ob, _)) = old_desc {
            let cnt = old_desc_blocks.min(total.saturating_sub(ob));
            let s_c = self.b2c(ob);
            let e_c = self.b2c(ob + cnt.saturating_sub(1));
            if cnt > 0 {
                bmap.mark_range(s_c, e_c - s_c + 1);
            }
        }
        if let Some(nb) = new_desc {
            bmap.mark(self.b2c(nb));
        }
    }

    fn mark_table_blocks(&self, bmap: &mut SparseBitmap) {
        let it_blocks = self.sb.itable_blocks_per_group() as u64;
        let ng = self.groups.len();
        for i in 0..ng {
            self.reserve_super_and_bgd(i, bmap);
            let it = self.groups[i].inode_table;
            if it != 0 && it_blocks > 0 {
                let s_c = self.b2c(it);
                let e_c = self.b2c(it + it_blocks - 1);
                bmap.mark_range(s_c, e_c - s_c + 1);
            }
            let bbm = self.groups[i].block_bitmap;
            if bbm != 0 {
                bmap.mark(self.b2c(bbm));
            }
            let ibm = self.groups[i].inode_bitmap;
            if ibm != 0 {
                bmap.mark(self.b2c(ibm));
            }
        }
        if self.sb.has_incompat(INCOMPAT_MMP) {
            let mmp = self.sb.mmp_block();
            if mmp > self.sb.first_data_block() as u64 && mmp < self.sb.blocks_count() {
                bmap.mark(self.b2c(mmp));
            }
        }
    }

    fn fix_uninit_block_bitmaps(&mut self) {
        if !self.has_gdt_csum() {
            return;
        }
        let it_blocks = self.sb.itable_blocks_per_group() as u64;
        let ng = self.groups.len();
        let mut scratch = Vec::new();
        for g in 0..ng {
            if (self.groups[g].flags & BG_BLOCK_UNINIT) == 0 {
                continue;
            }
            let blk = self.group_first_block(g);
            let lblk = self.group_last_block(g);
            let c_start = self.b2c(blk);
            let c_end = self.b2c(lblk);
            self.block_map.unmark_range(c_start, c_end - c_start + 1);
            scratch.push(g);
        }
        let mut tmp_bmap = core::mem::take(&mut self.block_map);
        for g in scratch {
            self.reserve_super_and_bgd(g, &mut tmp_bmap);
            let bbm = self.groups[g].block_bitmap;
            if bbm != 0 {
                tmp_bmap.mark(self.b2c(bbm));
            }
            let ibm = self.groups[g].inode_bitmap;
            if ibm != 0 {
                tmp_bmap.mark(self.b2c(ibm));
            }
            let it = self.groups[g].inode_table;
            if it != 0 && it_blocks > 0 {
                let s_c = self.b2c(it);
                let e_c = self.b2c(it + it_blocks - 1);
                tmp_bmap.mark_range(s_c, e_c - s_c + 1);
            }
        }
        self.block_map = tmp_bmap;
    }

    fn get_free_blocks(
        &self,
        start: u64,
        finish: u64,
        num: u64,
        map: &SparseBitmap,
    ) -> Option<u64> {
        let cr_bits = self.cr_bits();
        let cr = 1u64 << cr_bits;
        let total = self.sb.blocks_count();
        let fdb = self.sb.first_data_block() as u64;
        let c_start = if start < fdb {
            self.b2c(fdb)
        } else {
            self.b2c(start)
        };
        let c_finish = self.b2c(finish.min(total.saturating_sub(1)));
        let total_c = self.b2c(total.saturating_sub(1)) + 1;
        let mut clen = num >> cr_bits;
        if (num & (cr - 1)) != 0 {
            clen += 1;
        }
        clen = clen.max(1);
        let c_found = map.find_first_zero_run(c_start, c_finish, total_c, clen)?;
        let mut blk = self.c2b(c_found);
        if blk < start && blk + (cr - 1) >= start {
            blk = start;
        }
        if blk + num <= total { Some(blk) } else { None }
    }

    fn flexbg_offset(
        &self,
        group: usize,
        prev_block: u64,
        bmap: &SparseBitmap,
        rem_grp: usize,
        elem_size: usize,
    ) -> u64 {
        let flexbg_size = 1usize << (self.sb.log_groups_per_flex() as usize).min(20);
        let flexbg = group / flexbg_size;
        let mut size = rem_grp.saturating_mul(elem_size);
        let max_s = (self.sb.blocks_per_group() as usize) / 4;
        if size > max_s {
            size = max_s;
        }
        if prev_block != 0 && prev_block < self.sb.blocks_count() {
            if let Some(first_free) = self.get_free_blocks(
                prev_block,
                prev_block.saturating_add(size as u64),
                elem_size as u64,
                bmap,
            ) {
                return first_free;
            }
        }
        let start_blk = self.group_first_block(flexbg * flexbg_size);
        let last_grp = (group | (flexbg_size - 1)).min(self.groups.len() - 1);
        let last_blk = self.group_last_block(last_grp);
        if let Some(b) = self.get_free_blocks(start_blk, last_blk, size as u64, bmap) {
            return b;
        }
        if let Some(b) = self.get_free_blocks(start_blk, last_blk, elem_size as u64, bmap) {
            return b;
        }
        self.get_free_blocks(0, last_blk, elem_size as u64, bmap).unwrap_or(0)
    }

    fn allocate_group_table(
        &mut self,
        group: usize,
        mut ext_bmap: Option<&mut SparseBitmap>,
    ) -> Result<(), i32> {
        let group_blk = self.group_first_block(group);
        let mut last_blk = self.group_last_block(group);
        let it_blocks = self.sb.itable_blocks_per_group();
        let ng = self.groups.len();
        let flexbg_size = if self.sb.has_incompat(INCOMPAT_FLEX_BG)
            && self.sb.log_groups_per_flex() > 0
        {
            1usize << (self.sb.log_groups_per_flex() as usize).min(20)
        } else {
            0
        };
        let mut last_grp = 0usize;
        let mut rem_grps = 0usize;
        let mut table_offset = 0usize;
        if flexbg_size > 0 {
            last_grp = (group | (flexbg_size - 1)).min(ng - 1);
            rem_grps = last_grp - group + 1;
        }

        let mut start_blk = if self.stride > 0 && flexbg_size == 0 {
            let s0 = {
                let map_ref = ext_bmap.as_deref().unwrap_or(&self.block_map);
                self.get_free_blocks(group_blk, last_blk, 1, map_ref).ok_or(28)?
            };
            let span = (last_blk - s0 + 1).max(1);
            let mut sb_adj = s0
                + it_blocks as u64
                + (((self.stride as u64).saturating_mul(group as u64)) % span);
            if sb_adj >= last_blk {
                sb_adj = group_blk;
            }
            sb_adj
        } else {
            group_blk
        };

        if flexbg_size > 0 {
            let prev_block = if (group % flexbg_size) != 0 {
                self.groups[group - 1].block_bitmap + 1
            } else {
                if last_grp == ng - 1 {
                    table_offset = last_grp & (flexbg_size - 1);
                    if table_offset == 0 {
                        table_offset = flexbg_size;
                    } else {
                        table_offset += 1;
                    }
                } else {
                    table_offset = flexbg_size;
                }
                0
            };
            let map_ref = ext_bmap.as_deref().unwrap_or(&self.block_map);
            start_blk = self.flexbg_offset(group, prev_block, map_ref, rem_grps, 1);
            last_blk = self.group_last_block(last_grp);
        }

        if self.groups[group].block_bitmap == 0 {
            let new_blk = {
                let map_ref = ext_bmap.as_deref().unwrap_or(&self.block_map);
                self.get_free_blocks(start_blk, last_blk, 1, map_ref)
                    .or_else(|| self.get_free_blocks(group_blk, last_blk, 1, map_ref))
                    .ok_or(28)?
            };
            let c = self.b2c(new_blk);
            match ext_bmap.as_deref_mut() {
                Some(m) => m.mark(c),
                None => self.block_map.mark(c),
            }
            self.groups[group].block_bitmap = new_blk;
            if flexbg_size > 0 {
                if let Some(gr) = self.group_of_blk(new_blk) {
                    self.groups[gr].free_blocks_count =
                        self.groups[gr].free_blocks_count.wrapping_sub(1);
                    let tf = self.sb.free_blocks_count().saturating_sub(1);
                    self.sb.set_free_blocks_count(tf);
                    self.groups[gr].flags &= !BG_BLOCK_UNINIT;
                    self.groups[gr].update_checksum(&self.sb, gr as u32);
                }
            }
        }

        if flexbg_size > 0 {
            let prev_block = if (group % flexbg_size) != 0 {
                self.groups[group - 1].inode_bitmap + 1
            } else {
                self.groups[group].block_bitmap + table_offset as u64
            };
            let map_ref = ext_bmap.as_deref().unwrap_or(&self.block_map);
            start_blk = self.flexbg_offset(group, prev_block, map_ref, rem_grps, 1);
            last_blk = self.group_last_block(last_grp);
        }

        if self.groups[group].inode_bitmap == 0 {
            let new_blk = {
                let map_ref = ext_bmap.as_deref().unwrap_or(&self.block_map);
                self.get_free_blocks(start_blk, last_blk, 1, map_ref)
                    .or_else(|| self.get_free_blocks(group_blk, last_blk, 1, map_ref))
                    .ok_or(28)?
            };
            let c = self.b2c(new_blk);
            match ext_bmap.as_deref_mut() {
                Some(m) => m.mark(c),
                None => self.block_map.mark(c),
            }
            self.groups[group].inode_bitmap = new_blk;
            if flexbg_size > 0 {
                if let Some(gr) = self.group_of_blk(new_blk) {
                    self.groups[gr].free_blocks_count =
                        self.groups[gr].free_blocks_count.wrapping_sub(1);
                    let tf = self.sb.free_blocks_count().saturating_sub(1);
                    self.sb.set_free_blocks_count(tf);
                    self.groups[gr].flags &= !BG_BLOCK_UNINIT;
                    self.groups[gr].update_checksum(&self.sb, gr as u32);
                }
            }
        }

        let mut it_start = group_blk;
        if flexbg_size > 0 {
            let prev_block = if (group % flexbg_size) != 0 {
                self.groups[group - 1].inode_table + it_blocks as u64
            } else {
                self.groups[group].inode_bitmap + table_offset as u64
            };
            let map_ref = ext_bmap.as_deref().unwrap_or(&self.block_map);
            it_start = self.flexbg_offset(group, prev_block, map_ref, rem_grps, it_blocks);
            last_blk = self.group_last_block(last_grp);
        }

        if self.groups[group].inode_table == 0 {
            let new_blk = {
                let map_ref = ext_bmap.as_deref().unwrap_or(&self.block_map);
                self.get_free_blocks(it_start, last_blk, it_blocks as u64, map_ref)
                    .ok_or(28)?
            };
            let s_c = self.b2c(new_blk);
            let e_c = self.b2c(new_blk + it_blocks as u64 - 1);
            match ext_bmap.as_deref_mut() {
                Some(m) => m.mark_range(s_c, e_c - s_c + 1),
                None => self.block_map.mark_range(s_c, e_c - s_c + 1),
            }
            if flexbg_size > 0 {
                let cr = self.cr();
                let mut num = it_blocks as u64;
                let mut blk = new_blk;
                while num > 0 {
                    let Some(gr) = self.group_of_blk(blk) else {
                        break;
                    };
                    let glast = self.group_last_block(gr);
                    let n = num.min(glast - blk + 1);
                    let nc = (n / cr) as u32;
                    self.groups[gr].free_blocks_count =
                        self.groups[gr].free_blocks_count.saturating_sub(nc);
                    self.groups[gr].flags &= !BG_BLOCK_UNINIT;
                    self.groups[gr].update_checksum(&self.sb, gr as u32);
                    let tf = self.sb.free_blocks_count().saturating_sub(n);
                    self.sb.set_free_blocks_count(tf);
                    blk += n;
                    num -= n;
                }
            }
            self.groups[group].inode_table = new_blk;
        }
        self.groups[group].update_checksum(&self.sb, group as u32);
        Ok(())
    }

    fn read_raw_inode(
        &self,
        sys: &mut dyn Sys,
        fd: i32,
        dev_offset: u64,
        ino: u32,
    ) -> Result<Vec<u8>, i32> {
        let ipg = self.sb.inodes_per_group();
        if ino == 0 || ino > self.sb.inodes_count() {
            return Err(2);
        }
        let g = ((ino - 1) / ipg) as usize;
        let off = ((ino - 1) % ipg) as usize;
        let isize = self.sb.inode_size();
        let bsize = self.sb.block_size();
        let itable_blk = self.groups[g].inode_table;
        let byte_off = dev_offset + itable_blk * bsize as u64 + (off * isize) as u64;
        let mut buf = vec![0u8; isize];
        pread_exact(sys, fd, &mut buf, byte_off)?;
        Ok(buf)
    }

    fn write_raw_inode(
        &self,
        sys: &mut dyn Sys,
        fd: i32,
        dev_offset: u64,
        ino: u32,
        raw: &mut [u8],
        undo: Option<&mut UndoRecorder>,
    ) -> Result<(), i32> {
        let ipg = self.sb.inodes_per_group();
        if ino == 0 || ino > self.sb.inodes_count() {
            return Err(2);
        }
        let g = ((ino - 1) / ipg) as usize;
        let off = ((ino - 1) % ipg) as usize;
        let isize = self.sb.inode_size();
        let bsize = self.sb.block_size();
        let itable_blk = self.groups[g].inode_table;
        let byte_off = dev_offset + itable_blk * bsize as u64 + (off * isize) as u64;
        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            let gen_num = r32(raw, 0x64);
            w16(raw, 0x7C, 0);
            if raw.len() >= 0x84 {
                w16(raw, 0x82, 0);
            }
            let mut crc = crc32c_le(self.sb.csum_seed(), &ino.to_le_bytes());
            crc = crc32c_le(crc, &gen_num.to_le_bytes());
            crc = crc32c_le(crc, raw);
            w16(raw, 0x7C, crc as u16);
            if raw.len() >= 0x84 {
                w16(raw, 0x82, (crc >> 16) as u16);
            }
        }
        pwrite_exact_undo(sys, fd, dev_offset, byte_off - dev_offset, raw, undo)
    }

    fn read_blk(
        &self,
        sys: &mut dyn Sys,
        fd: i32,
        dev_offset: u64,
        blk: u64,
        buf: &mut [u8],
    ) -> Result<(), i32> {
        let bsize = self.sb.block_size();
        pread_exact(sys, fd, &mut buf[..bsize], dev_offset + blk * bsize as u64)
    }

    fn write_blk(
        &self,
        sys: &mut dyn Sys,
        fd: i32,
        dev_offset: u64,
        blk: u64,
        buf: &[u8],
        undo: Option<&mut UndoRecorder>,
    ) -> Result<(), i32> {
        let bsize = self.sb.block_size();
        pwrite_exact_undo(sys, fd, dev_offset, blk * bsize as u64, &buf[..bsize], undo)
    }

    fn update_ext_blk_csum(&self, blk: &mut [u8], ino: u32, gen_num: u32) {
        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && blk.len() >= 16 {
            let tail = blk.len() - 4;
            let mut crc = crc32c_le(self.sb.csum_seed(), &ino.to_le_bytes());
            crc = crc32c_le(crc, &gen_num.to_le_bytes());
            crc = crc32c_le(crc, &blk[..tail]);
            w32(blk, tail, crc);
        }
    }

    fn update_dir_blk_csum(&self, blk: &mut [u8], dir_ino: u32, dir_gen: u32) {
        if !self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) || blk.len() < 12 {
            return;
        }
        let tail = blk.len() - 12;
        if r32(blk, tail) == 0 && r16(blk, tail + 4) == 12 && r16(blk, tail + 6) == 0xDE00 {
            let mut crc = crc32c_le(self.sb.csum_seed(), &dir_ino.to_le_bytes());
            crc = crc32c_le(crc, &dir_gen.to_le_bytes());
            crc = crc32c_le(crc, &blk[..tail]);
            w32(blk, tail + 8, crc);
            return;
        }
        if let Some(off) = Ext2Fs::dx_countlimit_offset(blk) {
            let limit = r16(blk, off + 2) as usize;
            let tail_off = off + limit * 8;
            if tail_off + 8 <= blk.len() {
                let data_len = off + 4 + (r16(blk, off) as usize) * 8;
                let data_len = data_len.min(tail_off);
                let mut crc = crc32c_le(self.sb.csum_seed(), &dir_ino.to_le_bytes());
                crc = crc32c_le(crc, &dir_gen.to_le_bytes());
                crc = crc32c_le(crc, &blk[..data_len]);
                crc = crc32c_le(crc, &[0u8; 4]);
                w32(blk, tail_off, crc);
            }
        }
    }

    fn orphan_blk_csum(&self, ino: u32, gen_num: u32, blk: u64, buf: &[u8]) -> u32 {
        let inodes_per_ob = (self.sb.block_size().saturating_sub(8)) / 4;
        let mut crc = crc32c_le(self.sb.csum_seed(), &ino.to_le_bytes());
        crc = crc32c_le(crc, &gen_num.to_le_bytes());
        crc = crc32c_le(crc, &blk.to_le_bytes());
        crc32c_le(crc, &buf[..inodes_per_ob * 4])
    }
}

pub struct ResizeOpts<'a, 'b> {
    pub flags: u32,
    pub stride: Option<u32>,
    pub undo: Option<&'a mut UndoRecorder>,
    pub progress: Option<&'b mut dyn FnMut(&mut dyn Sys, u32, u64, u64)>,
}

fn calc_group_overhead_min(sb: &SuperBlock, grp: usize, old_desc_blocks: u64) -> u64 {
    let mut overhead = sb.itable_blocks_per_group() as u64 + 2;
    let (super_blk, old_desc, new_desc, _) = sb.super_and_bgd_loc(grp);
    if grp == 0 || super_blk.is_some() {
        overhead += 1;
    }
    if old_desc.is_some() {
        overhead += old_desc_blocks;
    } else if new_desc.is_some() {
        overhead += 1;
    }
    overhead
}

pub fn calculate_minimum_resize_size(fs: &Ext2Fs<'_>) -> u64 {
    let ng = fs.groups.len();
    let bpg = fs.sb.blocks_per_group() as u64;
    let ipg = fs.sb.inodes_per_group();
    let total_blocks = fs.sb.blocks_count();
    let fdb = fs.sb.first_data_block() as u64;
    let cr = fs.sb.cluster_ratio();
    let bsize = fs.block_size() as u64;

    let inode_count = fs.sb.inodes_count().saturating_sub(fs.sb.free_inodes_count());
    let mut groups = (inode_count.div_ceil(ipg)).max(1) as usize;
    let old_desc_blocks = if fs.sb.has_incompat(INCOMPAT_META_BG) {
        fs.sb.first_meta_bg() as u64
    } else {
        (fs.sb.gdt_blocks() + fs.sb.reserved_gdt_blocks() as usize) as u64
    };

    let mut data_needed = total_blocks;
    for grp in 0..ng {
        let n = (fs.groups[grp].free_blocks_count as u64 * cr).min(bpg)
            + calc_group_overhead_min(&fs.sb, grp, old_desc_blocks);
        if data_needed < n {
            return total_blocks;
        }
        data_needed -= n;
    }

    let flexbg_size = 1usize << (fs.sb.log_groups_per_flex() as usize).min(20);
    let mut flex_groups = groups;
    if fs.sb.has_incompat(INCOMPAT_FLEX_BG) {
        let rem = groups & (flexbg_size - 1);
        flex_groups = (groups + flexbg_size - rem).min(ng);
    }

    let mut data_blocks = (groups as u64) * bpg;
    let mut last_start = 0u64;
    for grp in 0..flex_groups {
        let ovh = calc_group_overhead_min(&fs.sb, grp, old_desc_blocks);
        if grp + 1 < groups {
            last_start += bpg.saturating_sub(ovh);
        }
        data_blocks = data_blocks.saturating_sub(ovh);
    }

    while data_needed > data_blocks {
        let rem = data_needed - data_blocks;
        let extra = rem.div_ceil(bpg) as usize;
        data_blocks += (extra as u64) * bpg;
        let ovh_prev = calc_group_overhead_min(&fs.sb, groups - 1, old_desc_blocks);
        last_start += bpg.saturating_sub(ovh_prev);
        let start_grp = flex_groups;
        groups += extra;
        flex_groups = if !fs.sb.has_incompat(INCOMPAT_FLEX_BG) {
            groups
        } else if groups > flex_groups {
            let r = groups & (flexbg_size - 1);
            (groups + flexbg_size - r).min(ng)
        } else {
            flex_groups
        };
        for grp in start_grp..flex_groups {
            let ovh = calc_group_overhead_min(&fs.sb, grp, old_desc_blocks);
            if grp + 1 < groups {
                last_start += bpg.saturating_sub(ovh);
            }
            data_blocks = data_blocks.saturating_sub(ovh);
        }
    }

    let mut grp = groups - 1;
    if fs.sb.has_incompat(INCOMPAT_FLEX_BG) && (grp & !(flexbg_size - 1)) == 0 {
        grp &= !(flexbg_size - 1);
    }
    let mut overhead = 0u64;
    for g in grp..flex_groups {
        overhead += calc_group_overhead_min(&fs.sb, g, old_desc_blocks);
    }
    if last_start < data_needed {
        let rem = data_needed - last_start;
        overhead += if rem > 50 { rem } else { 50 };
    } else {
        overhead += 50;
    }
    overhead += fdb;
    if cr > 1 {
        overhead += cr * 2;
    }

    let mut blks_needed = ((groups - 1) as u64) * bpg + overhead;
    if groups - 1 < fs.groups.len() {
        let it_end = fs.groups[groups - 1].inode_table + fs.sb.itable_blocks_per_group() as u64;
        if blks_needed < it_end {
            blks_needed = it_end;
        }
    }
    if blks_needed >= total_blocks {
        return total_blocks;
    }
    if fs.sb.has_incompat(INCOMPAT_EXTENTS) {
        let safe_margin = (total_blocks - blks_needed) / 500;
        let exts_per_blk = (bsize / 12).saturating_sub(1).max(1);
        let worst_case = data_needed.div_ceil(exts_per_blk).max(inode_count as u64);
        blks_needed += safe_margin.min(worst_case);
    }
    blks_needed.min(total_blocks)
}

pub fn estimate_min_blocks(fs: &mut Ext2Fs<'_>) -> Result<u64, i32> {
    Ok(calculate_minimum_resize_size(fs))
}

pub fn adjust_new_size(sb: &SuperBlock, mut size: u64) -> u64 {
    let fdb = sb.first_data_block() as u64;
    let bpg = sb.blocks_per_group() as u64;
    let bsize = sb.block_size();
    let dpb = (bsize / sb.desc_size()).max(1);
    let ipg = sb.inodes_per_group() as u64;
    let it_blocks = sb.itable_blocks_per_group() as u64;
    let sparse = sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
    let sparse2 = sb.has_compat(COMPAT_SPARSE_SUPER2);
    let (bk0, bk1) = sb.backup_bgs();
    let rsv_gdt = sb.reserved_gdt_blocks() as u64;

    loop {
        if size <= fdb {
            return size;
        }
        let gcount = (size - fdb).div_ceil(bpg);
        if gcount == 0 {
            return size;
        }
        let desc_blocks = (gcount as usize).div_ceil(dpb) as u64;
        let mut overhead = 2 + it_blocks;
        let has_bg = if sparse2 {
            if gcount == 2 { bk0 != 0 } else { bk1 != 0 }
        } else {
            has_super_backup((gcount - 1) as usize, sparse)
        };
        if has_bg {
            overhead += 1 + desc_blocks + rsv_gdt;
        }
        let rem = (size - fdb) % bpg;
        if gcount == 1 && rem != 0 && rem < overhead {
            return size;
        }
        if gcount > 1 && rem != 0 && rem < overhead + 50 {
            size -= rem;
            continue;
        }
        let new_inodes = ipg.saturating_mul(gcount);
        if new_inodes > u32::MAX as u64 {
            let prev_inodes = ipg.saturating_mul(gcount - 1);
            if prev_inodes > u32::MAX as u64 {
                return size;
            }
            size = bpg * (gcount - 1) + fdb;
            continue;
        }
        return size;
    }
}

fn adjust_reserved_gdt_blocks_sb(old_gdt_blocks: usize, sb: &mut SuperBlock) {
    let new_gdt_blocks = sb.gdt_blocks();
    if sb.has_compat(COMPAT_RESIZE_INODE) && old_gdt_blocks != new_gdt_blocks {
        let cur = sb.reserved_gdt_blocks() as i64;
        let updated = (cur + old_gdt_blocks as i64 - new_gdt_blocks as i64)
            .clamp(0, (sb.block_size() / 4) as i64);
        w16(&mut sb.raw, 0xCE, updated as u16);
    }
}

fn list_backup_groups(sb: &SuperBlock, gcount: usize) -> Vec<usize> {
    if sb.has_compat(COMPAT_SPARSE_SUPER2) {
        let (b0, b1) = sb.backup_bgs();
        let mut res = Vec::new();
        if b0 != 0 && (b0 as usize) < gcount {
            res.push(b0 as usize);
        }
        if b1 != 0 && (b1 as usize) < gcount && b1 != b0 {
            res.push(b1 as usize);
        }
        return res;
    }
    let sparse = sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
    (1..gcount).filter(|&g| has_super_backup(g, sparse)).collect()
}

struct Resizer<'a, 'b> {
    sys: &'a mut dyn Sys,
    fd: i32,
    dev_offset: u64,
    undo: Option<&'a mut UndoRecorder>,
    old: FsView,
    new: FsView,
    reserve_blocks: SparseBitmap,
    move_blocks: SparseBitmap,
    bmap: ExtentMap,
    imap: ExtentMap,
    dblist: Vec<(u32, u64, u64)>, // (dir_ino, phys_blk, lblk)
    flags: u32,
    needed_blocks: u64,
    alloc_state: u8,
    new_blk: u64,
    progress: Option<&'b mut dyn FnMut(&mut dyn Sys, u32, u64, u64)>,
}

impl<'a, 'b> Resizer<'a, 'b> {
    fn emit_progress(&mut self, pass: u32, cur: u64, max: u64) {
        if (self.flags & RSZ_FLAG_PERCENT_COMPLETE) != 0 {
            if let Some(ref mut cb) = self.progress {
                cb(self.sys, pass, cur, max);
            }
        }
    }

    fn load_initial_bitmaps(&mut self) -> Result<(), i32> {
        let bsize = self.old.sb.block_size();
        let cpg = self.old.sb.clusters_per_group() as usize;
        let ipg = self.old.sb.inodes_per_group() as usize;
        let has_csum = self.old.has_gdt_csum();
        let fdb_c = self.old.fdb_c();
        let mut buf = vec![0u8; bsize];

        for g in 0..self.old.groups.len() {
            if !has_csum || (self.old.groups[g].flags & BG_BLOCK_UNINIT) == 0 {
                let bbm_blk = self.old.groups[g].block_bitmap;
                self.old
                    .read_blk(self.sys, self.fd, self.dev_offset, bbm_blk, &mut buf)?;
                let base_c = fdb_c + (g as u64) * (cpg as u64);
                let g_c = (self.old.group_blocks_count(g) >> self.old.cr_bits()) as usize;
                self.old.block_map.load_slice(base_c, g_c.min(cpg), &buf);
            }
            if !has_csum || (self.old.groups[g].flags & BG_INODE_UNINIT) == 0 {
                let ibm_blk = self.old.groups[g].inode_bitmap;
                self.old
                    .read_blk(self.sys, self.fd, self.dev_offset, ibm_blk, &mut buf)?;
                let base_ino = 1u64 + (g as u64) * (ipg as u64);
                self.old.inode_map.load_slice(base_ino, ipg, &buf);
            }
        }
        // Pad any trailing bits in block_map beyond blocks_count
        let total_c = self.old.b2c(self.old.sb.blocks_count() - 1) + 1;
        let real_end_c = fdb_c + (self.old.groups.len() as u64) * (cpg as u64);
        self.old.block_map.resize_padded(total_c, real_end_c);
        Ok(())
    }

    fn flush_master_sb(&mut self, sb: &SuperBlock) -> Result<(), i32> {
        let mut out = sb.clone();
        out.update_checksum();
        let sb_off = if out.block_size() == 1024 { 1024 } else { 1024 };
        pwrite_exact_undo(
            self.sys,
            self.fd,
            self.dev_offset,
            sb_off,
            &out.raw,
            self.undo.as_deref_mut(),
        )
    }

    fn resize_group_descriptors(&mut self, new_size: u64) -> Result<(), i32> {
        let toggle = self.flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT);
        if toggle == 0 {
            return Ok(());
        }
        if new_size != self.new.sb.blocks_count()
            || self.new.sb.blocks_count() >= (1u64 << 32)
            || toggle == (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)
        {
            return Err(22);
        }
        let old_desc_sz = self.old.sb.desc_size();
        let old_gdt_blks = self.old.sb.gdt_blocks();
        let inc = self.new.sb.feature_incompat();
        if (self.flags & RSZ_FLAG_DISABLE_64BIT) != 0 {
            self.new.sb.set_feature_incompat(inc & !INCOMPAT_64BIT);
            w16(&mut self.new.sb.raw, 0xFE, 32);
        } else {
            self.new.sb.set_feature_incompat(inc | INCOMPAT_64BIT);
            w16(&mut self.new.sb.raw, 0xFE, 64);
        }
        if old_desc_sz == self.new.sb.desc_size() {
            return Ok(());
        }
        for i in 0..self.new.groups.len() {
            self.new.groups[i].update_checksum(&self.new.sb, i as u32);
        }
        adjust_reserved_gdt_blocks_sb(old_gdt_blks, &mut self.new.sb);
        Ok(())
    }

    fn move_bg_metadata(&mut self) -> Result<(), i32> {
        if (self.flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) == 0 {
            return Ok(());
        }
        let mut old_map = SparseBitmap::new();
        let mut new_map = SparseBitmap::new();
        let old_desc_blocks = if self.old.sb.has_incompat(INCOMPAT_META_BG) {
            self.old.sb.first_meta_bg() as u64
        } else {
            (self.old.sb.gdt_blocks() + self.old.sb.reserved_gdt_blocks() as usize) as u64
        };
        let new_desc_blocks = if self.new.sb.has_incompat(INCOMPAT_META_BG) {
            self.new.sb.first_meta_bg() as u64
        } else {
            (self.new.sb.gdt_blocks() + self.new.sb.reserved_gdt_blocks() as usize) as u64
        };

        for i in 0..self.old.groups.len() {
            let (ob, oc, od, _) = self.old.sb.super_and_bgd_loc(i);
            if let Some(b) = ob {
                old_map.mark(self.old.b2c(b));
            }
            if let Some((c, _)) = oc {
                for j in 0..old_desc_blocks {
                    old_map.mark(self.old.b2c(c + j));
                }
            }
            if let Some(d) = od {
                old_map.mark(self.old.b2c(d));
            }

            let (nb, nc, nd, _) = self.new.sb.super_and_bgd_loc(i);
            if let Some(b) = nb {
                new_map.mark(self.new.b2c(b));
            }
            if let Some((c, _)) = nc {
                for j in 0..new_desc_blocks {
                    new_map.mark(self.new.b2c(c + j));
                }
            }
            if let Some(d) = nd {
                new_map.mark(self.new.b2c(d));
            }
        }

        let cr = self.new.cr();
        let mut b = self.new.c2b(self.old.fdb_c());
        let total = self.new.sb.blocks_count();
        while b < total {
            let c = self.new.b2c(b);
            let in_old = old_map.test(c);
            let in_new = new_map.test(c);
            if in_old && !in_new {
                if cr == 1 {
                    self.new.block_map.unmark(c);
                }
            } else if !in_old && in_new {
                // Keep marked in new_map
            } else {
                old_map.unmark(c);
                new_map.unmark(c);
            }
            b += cr;
        }

        let it_blocks = self.new.sb.itable_blocks_per_group() as u64;
        for i in 0..self.old.groups.len() {
            let bb = self.new.groups[i].block_bitmap;
            if bb != 0 {
                let c = self.new.b2c(bb);
                if new_map.test(c) {
                    self.new.groups[i].block_bitmap = 0;
                } else if old_map.test(c) {
                    old_map.unmark(c);
                }
            }
            let ib = self.new.groups[i].inode_bitmap;
            if ib != 0 {
                let c = self.new.b2c(ib);
                if new_map.test(c) {
                    self.new.groups[i].inode_bitmap = 0;
                } else if old_map.test(c) {
                    old_map.unmark(c);
                }
            }
            let it = self.new.groups[i].inode_table;
            for k in 0..it_blocks {
                let blk = it + k;
                let c = self.new.b2c(blk);
                if new_map.test(c) {
                    self.new.groups[i].inode_table = 0;
                } else if old_map.test(c) {
                    old_map.unmark(c);
                }
            }
        }
        if cr > 1 {
            let mut b2 = 0u64;
            while b2 < total {
                let c = self.new.b2c(b2);
                if old_map.test(c) {
                    self.new.block_map.unmark(c);
                }
                b2 += cr;
            }
        }
        Ok(())
    }

    fn zero_high_bits_extents(
        &mut self,
        ino: u32,
        gen_num: u32,
        raw_ino: &mut [u8],
    ) -> Result<bool, i32> {
        if (r32(raw_ino, 0x20) & EXT4_EXTENTS_FL) == 0 {
            return Ok(false);
        }
        let bsize = self.old.sb.block_size();
        fn mask_node(
            r: &mut Resizer<'_, '_>,
            node: &mut [u8],
            ino: u32,
            gen_num: u32,
            bsize: usize,
        ) -> Result<bool, i32> {
            if node.len() < 12 || r16(node, 0) != EXT3_EXT_MAGIC {
                return Ok(false);
            }
            let entries = r16(node, 2) as usize;
            let depth = r16(node, 6);
            let mut changed = false;
            if depth == 0 {
                for idx in 0..entries {
                    let off = 12 + idx * 12;
                    if off + 12 > node.len() {
                        break;
                    }
                    let lo = r32(node, off + 8) as u64;
                    let hi = r16(node, off + 6) as u64;
                    let pblk = lo | (hi << 32);
                    if pblk >= (1u64 << 32) {
                        w16(node, off + 6, 0);
                        changed = true;
                    }
                }
            } else {
                for idx in 0..entries {
                    let off = 12 + idx * 12;
                    if off + 12 > node.len() {
                        break;
                    }
                    let leaf_lo = r32(node, off + 4) as u64;
                    let leaf_hi = r16(node, off + 8) as u64;
                    let mut child_blk = leaf_lo | (leaf_hi << 32);
                    if child_blk >= (1u64 << 32) {
                        w16(node, off + 8, 0);
                        child_blk &= (1u64 << 32) - 1;
                        changed = true;
                    }
                    if child_blk != 0 {
                        let mut cbuf = vec![0u8; bsize];
                        r.old.read_blk(r.sys, r.fd, r.dev_offset, child_blk, &mut cbuf)?;
                        if mask_node(r, &mut cbuf, ino, gen_num, bsize)? {
                            r.old.update_ext_blk_csum(&mut cbuf, ino, gen_num);
                            r.old.write_blk(
                                r.sys,
                                r.fd,
                                r.dev_offset,
                                child_blk,
                                &cbuf,
                                r.undo.as_deref_mut(),
                            )?;
                        }
                    }
                }
            }
            Ok(changed)
        }
        mask_node(self, &mut raw_ino[0x28..0x64], ino, gen_num, bsize)
    }

    fn zero_high_bits_in_inodes(&mut self) -> Result<(), i32> {
        if (self.flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) == 0 {
            return Ok(());
        }
        if self.old.sb.creator_os() == 1 {
            return Ok(());
        }
        let max_ino = self.old.sb.inodes_count() as u64;
        let runs = self.old.inode_map.iter_set_in_range(1, max_ino + 1);
        for (rs, re) in runs {
            for ino_u in rs..re {
                let ino = ino_u as u32;
                let mut raw = self.old.read_raw_inode(self.sys, self.fd, self.dev_offset, ino)?;
                let mut dirty = false;
                if r16(&raw, 0x76) != 0 {
                    w16(&mut raw, 0x76, 0);
                    dirty = true;
                }
                let gen_num = r32(&raw, 0x64);
                if self.zero_high_bits_extents(ino, gen_num, &mut raw)? {
                    dirty = true;
                }
                if dirty {
                    self.old.write_raw_inode(
                        self.sys,
                        self.fd,
                        self.dev_offset,
                        ino,
                        &mut raw,
                        self.undo.as_deref_mut(),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn free_gdp_blocks(&mut self, from_group: usize) {
        let new_blocks = self.new.sb.blocks_count();
        let it_blocks = self.old.sb.itable_blocks_per_group() as u64;
        let mut bg_map = None;
        if self.new.cr() > 1 {
            let mut m = SparseBitmap::new();
            self.new.mark_table_blocks(&mut m);
            bg_map = Some(m);
        }
        for i in from_group..self.old.groups.len() {
            for blk in [
                self.old.groups[i].block_bitmap,
                self.old.groups[i].inode_bitmap,
            ] {
                if blk != 0
                    && blk < new_blocks
                    && !bg_map
                        .as_ref()
                        .is_some_and(|m| m.test(self.new.b2c(blk)))
                {
                    self.new.block_alloc_stats(blk, -1);
                    self.reserve_blocks.mark(self.new.b2c(blk));
                }
            }
            let it = self.old.groups[i].inode_table;
            for k in 0..it_blocks {
                let blk = it + k;
                if blk >= new_blocks {
                    continue;
                }
                if bg_map
                    .as_ref()
                    .is_some_and(|m| m.test(self.new.b2c(blk)))
                {
                    continue;
                }
                self.new.block_alloc_stats(blk, -1);
                self.reserve_blocks.mark(self.new.b2c(blk));
            }
        }
    }

    fn adjust_fs_info(&mut self, new_size: u64) -> Result<bool, i32> {
        let old_desc_sz = self.old.sb.desc_size();
        let old_gdt_blocks = self.old.sb.gdt_blocks();
        let old_blocks = self.old.sb.blocks_count();
        let old_gcount = self.old.groups.len();
        self.new.sb.set_blocks_count(new_size);
        self.new.sb.set_overhead_clusters(0);

        let fdb = self.new.sb.first_data_block() as u64;
        let bpg = self.new.sb.blocks_per_group() as u64;
        let bsize = self.new.sb.block_size();
        let dpb = (bsize / self.new.sb.desc_size()).max(1);
        let ipg = self.new.sb.inodes_per_group() as u64;
        let it_blocks = self.new.sb.itable_blocks_per_group() as u64;
        let sparse = self.new.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
        let sparse2 = self.new.sb.has_compat(COMPAT_SPARSE_SUPER2);
        let rsv_gdt = self.new.sb.reserved_gdt_blocks() as u64;

        let gcount: usize;
        loop {
            let cur_blocks = self.new.sb.blocks_count();
            if cur_blocks <= fdb {
                return Err(28);
            }
            let gc = (cur_blocks - fdb).div_ceil(bpg);
            if gc == 0 {
                return Err(28);
            }
            let desc_blocks = (gc as usize).div_ceil(dpb) as u64;
            let mut overhead = 2 + it_blocks;
            let has_bg = if sparse2 {
                let (bk0, bk1) = self.new.sb.backup_bgs();
                if gc == 2 { bk0 != 0 } else { bk1 != 0 }
            } else {
                has_super_backup((gc - 1) as usize, sparse)
            };
            if has_bg {
                overhead += 1 + desc_blocks + rsv_gdt;
            }
            let rem = (cur_blocks - fdb) % bpg;
            if gc == 1 && rem != 0 && rem < overhead {
                return Err(28);
            }
            if gc > 1 && rem != 0 && rem < overhead + 50 {
                self.new.sb.set_blocks_count(cur_blocks - rem);
                continue;
            }
            let new_inodes = ipg.saturating_mul(gc);
            if new_inodes > u32::MAX as u64 {
                let prev_inodes = ipg.saturating_mul(gc - 1);
                if prev_inodes <= u32::MAX as u64 {
                    self.new.sb.set_blocks_count(bpg * (gc - 1) + fdb);
                    continue;
                }
                return Err(28);
            }
            self.new.sb.set_inodes_count(new_inodes as u32);
            gcount = gc as usize;
            break;
        }

        let cur_blocks = self.new.sb.blocks_count();
        let free_b = if old_blocks > cur_blocks {
            self.new
                .sb
                .free_blocks_count()
                .saturating_sub(old_blocks - cur_blocks)
        } else {
            self.new
                .sb
                .free_blocks_count()
                .saturating_add(cur_blocks - old_blocks)
        };
        self.new.sb.set_free_blocks_count(free_b);

        let percent = (self.old.sb.r_blocks_count() as f64 * 100.0) / (old_blocks as f64);
        let new_r_blks = (percent * (cur_blocks as f64) / 100.0) as u64;
        self.new.sb.set_r_blocks_count(new_r_blks);

        let ino_cnt = self.new.sb.inodes_count() as u64;
        self.new.inode_map.unmark_range(ino_cnt + 1, u64::MAX - (ino_cnt + 1));

        let cpg = self.new.sb.clusters_per_group() as u64;
        let old_valid_c = self.old.b2c(old_blocks - 1) + 1;
        let valid_end_c = self.new.b2c(cur_blocks - 1) + 1;
        let real_end_c = self.new.fdb_c() + (gcount as u64) * cpg;
        if valid_end_c > old_valid_c {
            self.new.block_map.unmark_range(old_valid_c, valid_end_c - old_valid_c);
        }
        self.new.block_map.resize_padded(valid_end_c, real_end_c);
        if cur_blocks > old_blocks {
            if valid_end_c > old_valid_c {
                self.reserve_blocks.unmark_range(old_valid_c, valid_end_c - old_valid_c);
            }
            self.reserve_blocks.resize_padded(valid_end_c, real_end_c);
        }

        if old_desc_sz == self.new.sb.desc_size() {
            adjust_reserved_gdt_blocks_sb(old_gdt_blocks, &mut self.new.sb);
        }
        let desc_blocks = self.new.sb.gdt_blocks();
        if self.new.sb.has_incompat(INCOMPAT_META_BG)
            && (self.new.sb.first_meta_bg() as usize) > desc_blocks
        {
            let inc = self.new.sb.feature_incompat();
            self.new.sb.set_feature_incompat(inc & !INCOMPAT_META_BG);
            self.new.sb.set_first_meta_bg(0);
        }

        if sparse2 {
            let last_bg = (gcount - 1) as u32;
            let old_last_bg = (old_gcount - 1) as u32;
            let (mut b0, mut b1) = self.new.sb.backup_bgs();
            let (_ob0, ob1) = self.old.sb.backup_bgs();
            if last_bg > old_last_bg {
                if old_gcount == 1 {
                    b0 = 1;
                }
                if (old_gcount < 3 && gcount > 2) || b1 != 0 {
                    b1 = last_bg;
                }
            } else if last_bg < old_last_bg {
                if b0 > last_bg {
                    b0 = 0;
                }
                if b1 > last_bg {
                    b1 = 0;
                }
                if last_bg > 1 && ob1 == old_last_bg {
                    b1 = last_bg;
                }
            }
            self.new.sb.set_backup_bgs(b0, b1);
        }

        if old_gcount > gcount {
            self.new.groups.truncate(gcount);
            self.free_gdp_blocks(gcount);
            return Ok(false);
        }

        let old_numblocks = ((old_blocks - fdb) % bpg).max(0);
        let old_numblocks = if old_numblocks == 0 { bpg } else { old_numblocks };
        let new_numblocks = if old_gcount == gcount {
            let rem = (cur_blocks - fdb) % bpg;
            if rem == 0 { bpg } else { rem }
        } else {
            bpg
        };
        let last_old = old_gcount - 1;
        let delta_clusters =
            (new_numblocks as i64 - old_numblocks as i64) >> self.new.cr_bits();
        self.new.groups[last_old].free_blocks_count =
            (self.new.groups[last_old].free_blocks_count as i64 + delta_clusters).max(0) as u32;
        self.new.groups[last_old].update_checksum(&self.new.sb, last_old as u32);

        if old_gcount >= gcount {
            return Ok(false);
        }

        let csum_flag = self.new.has_gdt_csum();
        let lazy_itable_init = self.sys.env_var(b"RESIZE2FS_FORCE_LAZY_ITABLE_INIT").is_some()
            || (self.sys.env_var(b"RESIZE2FS_FORCE_ITABLE_INIT").is_none()
                && self.sys.stat(b"/sys/fs/ext4/features/lazy_itable_init", true).is_ok());

        for i in 0..old_gcount {
            let mut bm = core::mem::take(&mut self.new.block_map);
            self.new.reserve_super_and_bgd(i, &mut bm);
            self.new.block_map = bm;
        }

        let old_desc_blocks = if self.new.sb.has_incompat(INCOMPAT_META_BG) {
            self.new.sb.first_meta_bg() as usize
        } else {
            desc_blocks + self.new.sb.reserved_gdt_blocks() as usize
        };
        let meta_bg_size = (bsize / self.new.sb.desc_size()).max(1);
        let cr = self.new.cr();
        let mut group_block = fdb + (old_gcount as u64) * bpg;

        self.new.groups.resize(gcount, GroupDesc::default());
        for i in old_gcount..gcount {
            let mut gd = GroupDesc::default();
            if csum_flag {
                gd.flags |= BG_INODE_UNINIT;
                if !lazy_itable_init {
                    gd.flags |= BG_INODE_ZEROED;
                }
                gd.itable_unused = ipg as u32;
            }
            if i + 1 < gcount && csum_flag {
                gd.flags |= BG_BLOCK_UNINIT;
            }
            self.new.groups[i] = gd;

            let mut adjblocks = 0u64;
            let has_super = self.new.sb.bg_has_super(i);
            if has_super {
                self.new.block_alloc_stats(group_block, 1);
                adjblocks += 1;
            }
            let meta_bg = i / meta_bg_size;
            if !self.new.sb.has_incompat(INCOMPAT_META_BG)
                || meta_bg < (self.new.sb.first_meta_bg() as usize)
            {
                if has_super {
                    for j in 0..old_desc_blocks {
                        self.new.block_alloc_stats(group_block + 1 + j as u64, 1);
                    }
                    adjblocks += old_desc_blocks as u64;
                }
            } else {
                let hs = if has_super { 1u64 } else { 0 };
                let rem = i % meta_bg_size;
                if rem == 0 || rem == 1 || rem == meta_bg_size - 1 {
                    self.new.block_alloc_stats(group_block + hs, 1);
                }
            }
            adjblocks += 2 + it_blocks;
            let numblocks = self.new.group_blocks_count(i).saturating_sub(adjblocks);
            let numclusters = (numblocks / cr) as u32;

            let tfb = self.new.sb.free_blocks_count().saturating_sub(adjblocks);
            self.new.sb.set_free_blocks_count(tfb);
            let tfi = self.new.sb.free_inodes_count().saturating_add(ipg as u32);
            self.new.sb.set_free_inodes_count(tfi);
            self.new.groups[i].free_blocks_count = numclusters;
            self.new.groups[i].free_inodes_count = ipg as u32;
            self.new.groups[i].used_dirs_count = 0;
            self.new.groups[i].update_checksum(&self.new.sb, i as u32);

            self.new.allocate_group_table(i, None)?;
            group_block += bpg;
        }
        self.new.mark_table_blocks(&mut self.reserve_blocks);
        Ok(!(lazy_itable_init && csum_flag))
    }

    fn adjust_superblock(&mut self, new_size: u64) -> Result<(), i32> {
        let extend_itable = self.adjust_fs_info(new_size)?;
        let used_old = self.old.sb.inodes_count() - self.old.sb.free_inodes_count();
        if used_old > self.new.sb.inodes_count() {
            return Err(28);
        }
        if !extend_itable {
            return Ok(());
        }
        let old_gcount = self.old.groups.len();
        let new_gcount = self.new.groups.len();
        let bsize = self.new.sb.block_size();
        let it_blocks = self.new.sb.itable_blocks_per_group();
        let zeros = vec![0u8; it_blocks * bsize];
        let max_group = (new_gcount - old_gcount) as u64;
        self.emit_progress(RSZ_PASS_EXTEND_ITABLE, 0, max_group);
        for i in old_gcount..new_gcount {
            let it_blk = self.new.groups[i].inode_table;
            pwrite_exact_undo(
                self.sys,
                self.fd,
                self.dev_offset,
                it_blk * bsize as u64,
                &zeros,
                self.undo.as_deref_mut(),
            )?;
            self.emit_progress(RSZ_PASS_EXTEND_ITABLE, (i - old_gcount + 1) as u64, max_group);
        }
        Ok(())
    }

    fn mark_fs_metablock(&mut self, meta_bmap: &SparseBitmap, group: usize, blk: u64) {
        let c = self.new.b2c(blk);
        self.reserve_blocks.mark(c);
        self.new.block_alloc_stats(blk, 1);

        let it_blocks = self.new.sb.itable_blocks_per_group() as u64;
        let check_group = |fs: &mut FsView, g: usize, needed: &mut u64| -> bool {
            if blk == fs.groups[g].block_bitmap && fs.groups[g].block_bitmap != 0 {
                fs.groups[g].block_bitmap = 0;
                *needed += 1;
                return true;
            }
            if blk == fs.groups[g].inode_bitmap && fs.groups[g].inode_bitmap != 0 {
                fs.groups[g].inode_bitmap = 0;
                *needed += 1;
                return true;
            }
            let it = fs.groups[g].inode_table;
            if it != 0 && blk >= it && blk < it + it_blocks {
                fs.groups[g].inode_table = 0;
                *needed += 1;
                return true;
            }
            false
        };

        if check_group(&mut self.new, group, &mut self.needed_blocks) {
            return;
        }
        if self.new.sb.has_incompat(INCOMPAT_FLEX_BG) {
            for i in 0..self.old.groups.len() {
                if check_group(&mut self.new, i, &mut self.needed_blocks) {
                    return;
                }
            }
        }
        if self.new.has_gdt_csum() && (self.new.groups[group].flags & BG_BLOCK_UNINIT) != 0 {
            return;
        }
        let old_c = self.old.b2c(blk);
        if blk < self.old.sb.blocks_count()
            && self.old.block_map.test(old_c)
            && !meta_bmap.test(old_c)
        {
            self.move_blocks.mark(old_c);
            self.needed_blocks += 1;
        }
    }

    fn reserve_sparse_super2_last_group(&mut self, meta_bmap: &SparseBitmap) -> Result<(), i32> {
        if !self.new.sb.has_compat(COMPAT_SPARSE_SUPER2) {
            return Ok(());
        }
        let last_bg = self.new.groups.len() - 1;
        let old_last_bg = self.old.groups.len() - 1;
        if last_bg >= old_last_bg {
            return Ok(());
        }
        if self.new.sb.backup_bgs() == self.old.sb.backup_bgs() {
            return Ok(());
        }
        let (nb0, nb1) = self.new.sb.backup_bgs();
        let (ob0, ob1) = self.old.sb.backup_bgs();
        if nb0 != last_bg as u32 && nb1 != last_bg as u32 {
            return Ok(());
        }
        if ob0 == last_bg as u32 || ob1 == last_bg as u32 {
            return Ok(());
        }
        let (sb_opt, old_desc, _, mut num) = self.new.sb.super_and_bgd_loc(last_bg);
        let Some(sb_blk) = sb_opt else {
            return Ok(());
        };
        if old_desc.is_none() {
            num = 1;
        }
        let s_c = self.new.b2c(sb_blk);
        let e_c = self.new.b2c(sb_blk + num as u64 - 1);
        self.new.block_map.mark_range(s_c, e_c - s_c + 1);

        let it_blocks = self.new.sb.itable_blocks_per_group() as u64;
        for g in 0..self.new.groups.len() {
            let mut realloc = false;
            let bb = self.new.groups[g].block_bitmap;
            if bb >= sb_blk && bb < sb_blk + num as u64 {
                self.new.groups[g].block_bitmap = 0;
                realloc = true;
            }
            let ib = self.new.groups[g].inode_bitmap;
            if ib >= sb_blk && ib < sb_blk + num as u64 {
                self.new.groups[g].inode_bitmap = 0;
                realloc = true;
            }
            let it = self.new.groups[g].inode_table;
            if it < sb_blk + num as u64 && sb_blk < it + it_blocks {
                self.new.groups[g].inode_table = 0;
                realloc = true;
            }
            if realloc {
                self.new.allocate_group_table(g, None)?;
            }
        }
        for i in 0..num as u64 {
            let blk = sb_blk + i;
            let c = self.old.b2c(blk);
            if self.old.block_map.test(c) && !meta_bmap.test(c) {
                self.move_blocks.mark(c);
                self.needed_blocks += 1;
            }
            self.reserve_blocks.mark(c);
        }
        Ok(())
    }

    fn blocks_to_move(&mut self) -> Result<(), i32> {
        let mut meta_bmap = SparseBitmap::new();
        self.old.mark_table_blocks(&mut meta_bmap);

        let new_size = self.new.sb.blocks_count();
        let old_size = self.old.sb.blocks_count();
        let it_blocks = self.new.sb.itable_blocks_per_group() as u64;

        if new_size < old_size {
            for g in 0..self.new.groups.len() {
                let mut realloc = false;
                if self.new.groups[g].block_bitmap >= new_size {
                    self.new.groups[g].block_bitmap = 0;
                    realloc = true;
                }
                if self.new.groups[g].inode_bitmap >= new_size {
                    self.new.groups[g].inode_bitmap = 0;
                    realloc = true;
                }
                if self.new.groups[g].inode_table + it_blocks > new_size {
                    self.new.groups[g].inode_table = 0;
                    realloc = true;
                }
                if realloc {
                    self.new.allocate_group_table(g, None)?;
                }
            }
        }

        let mut blk = new_size;
        while blk < old_size {
            if let Some(g) = self.old.group_of_blk(blk) {
                if self.old.has_gdt_csum() && (self.old.groups[g].flags & BG_BLOCK_UNINIT) != 0 {
                    blk = self.old.group_last_block(g) + 1;
                    continue;
                }
            }
            let c = self.old.b2c(blk);
            if self.old.block_map.test(c) && !meta_bmap.test(c) {
                self.move_blocks.mark(c);
                self.needed_blocks += 1;
            }
            self.reserve_blocks.mark(c);
            blk += 1;
        }

        let old_blocks = if self.old.sb.has_incompat(INCOMPAT_META_BG) {
            self.old.sb.first_meta_bg() as u64
        } else {
            (self.old.sb.gdt_blocks() + self.old.sb.reserved_gdt_blocks() as usize) as u64
        };
        let new_blocks = if self.new.sb.has_incompat(INCOMPAT_META_BG) {
            self.new.sb.first_meta_bg() as u64
        } else {
            (self.new.sb.gdt_blocks() + self.new.sb.reserved_gdt_blocks() as usize) as u64
        };

        self.reserve_sparse_super2_last_group(&meta_bmap)?;

        if self.old.sb.desc_size() == self.new.sb.desc_size() && old_blocks == new_blocks {
            return Ok(());
        }

        let max_groups = self.new.groups.len().min(self.old.groups.len());
        let bpg = self.new.sb.blocks_per_group() as u64;
        let mut group_blk = self.old.sb.first_data_block() as u64;

        if old_blocks > new_blocks {
            let new_meta_bmap = if self.new.cr() > 1 {
                let mut m = SparseBitmap::new();
                self.new.mark_table_blocks(&mut m);
                Some(m)
            } else {
                None
            };
            let cr = self.new.cr();
            let cmask = cr - 1;
            for i in 0..max_groups {
                if !self.old.sb.bg_has_super(i) {
                    group_blk += bpg;
                    continue;
                }
                let group_end = group_blk + 1 + old_blocks;
                let mut b = group_blk + 1 + new_blocks;
                while b < group_end {
                    let is_meta = new_meta_bmap
                        .as_ref()
                        .is_some_and(|m| m.test(self.new.b2c(b)));
                    if !is_meta {
                        let cluster_freed = (cr - (b & cmask)).min(group_end - b);
                        self.new.block_alloc_stats(b, -1);
                        b += cr;
                        self.needed_blocks = self.needed_blocks.saturating_sub(cluster_freed);
                        continue;
                    }
                    self.needed_blocks = self.needed_blocks.saturating_sub(1);
                    b += 1;
                }
                group_blk += bpg;
            }
            return Ok(());
        }

        let meta_bg_size = (self.new.sb.block_size() / self.new.sb.desc_size()).max(1);
        let flex_bg = self.new.sb.has_incompat(INCOMPAT_FLEX_BG);
        for i in 0..max_groups {
            let has_super = self.new.sb.bg_has_super(i);
            if has_super {
                self.mark_fs_metablock(&meta_bmap, i, group_blk);
            }
            let meta_bg = i / meta_bg_size;
            if !self.new.sb.has_incompat(INCOMPAT_META_BG)
                || meta_bg < (self.new.sb.first_meta_bg() as usize)
            {
                if has_super {
                    for b in (group_blk + 1)..(group_blk + 1 + new_blocks) {
                        self.mark_fs_metablock(&meta_bmap, i, b);
                    }
                }
            } else {
                let hs = if has_super { 1u64 } else { 0 };
                let rem = i % meta_bg_size;
                if rem == 0 || rem == 1 || rem == meta_bg_size - 1 {
                    self.mark_fs_metablock(&meta_bmap, i, group_blk + hs);
                }
            }

            let bb = self.new.groups[i].block_bitmap;
            if bb != 0 {
                self.reserve_blocks.mark(self.new.b2c(bb));
            } else if flex_bg && i < self.old.groups.len() {
                let obb = self.old.groups[i].block_bitmap;
                if obb != 0 {
                    self.reserve_blocks.mark(self.new.b2c(obb));
                }
            }

            let ib = self.new.groups[i].inode_bitmap;
            if ib != 0 {
                self.reserve_blocks.mark(self.new.b2c(ib));
            } else if flex_bg && i < self.old.groups.len() {
                let oib = self.old.groups[i].inode_bitmap;
                if oib != 0 {
                    self.reserve_blocks.mark(self.new.b2c(oib));
                }
            }

            let it = self.new.groups[i].inode_table;
            if it != 0 {
                let s_c = self.new.b2c(it);
                let e_c = self.new.b2c(it + it_blocks - 1);
                self.reserve_blocks.mark_range(s_c, e_c - s_c + 1);
            } else if flex_bg && i < self.old.groups.len() {
                let oit = self.old.groups[i].inode_table;
                if oit != 0 {
                    let s_c = self.new.b2c(oit);
                    let e_c = self.new.b2c(oit + it_blocks - 1);
                    self.reserve_blocks.mark_range(s_c, e_c - s_c + 1);
                }
            }
            group_blk += bpg;
        }

        for i in 0..max_groups {
            if self.new.groups[i].inode_table != 0
                && self.new.groups[i].inode_bitmap != 0
                && self.new.groups[i].block_bitmap != 0
            {
                continue;
            }
            let mut rsv = core::mem::take(&mut self.reserve_blocks);
            let alloc_res = self.new.allocate_group_table(i, Some(&mut rsv));
            self.reserve_blocks = rsv;
            alloc_res?;

            let nbb = self.new.groups[i].block_bitmap;
            if self.old.groups[i].block_bitmap != nbb {
                self.new.block_alloc_stats(nbb, 1);
                let c = self.old.b2c(nbb);
                if nbb < old_size && self.old.block_map.test(c) && !meta_bmap.test(c) {
                    self.move_blocks.mark(c);
                }
            }
            let nib = self.new.groups[i].inode_bitmap;
            if self.old.groups[i].inode_bitmap != nib {
                self.new.block_alloc_stats(nib, 1);
                let c = self.old.b2c(nib);
                if nib < old_size && self.old.block_map.test(c) && !meta_bmap.test(c) {
                    self.move_blocks.mark(c);
                }
            }

            let nit = self.new.groups[i].inode_table;
            if nit == self.old.groups[i].inode_table {
                continue;
            }
            self.needed_blocks += it_blocks;
            for j in 0..it_blocks {
                let b = nit + j;
                self.new.block_alloc_stats(b, 1);
                let c = self.old.b2c(b);
                if b < old_size && self.old.block_map.test(c) && !meta_bmap.test(c) {
                    self.move_blocks.mark(c);
                }
            }
            let oit = self.old.groups[i].inode_table;
            let s_c = self.new.b2c(oit);
            let e_c = self.new.b2c(oit + it_blocks - 1);
            self.reserve_blocks.mark_range(s_c, e_c - s_c + 1);
        }
        Ok(())
    }

    fn get_new_block(&mut self) -> Result<u64, i32> {
        let cr_bits = self.new.cr_bits();
        let total = self.new.sb.blocks_count();
        let old_total = self.old.sb.blocks_count();
        let max_start_c = self.new.b2c(total - 1);
        let limit_c = max_start_c + 1;
        let fdb_c = self.new.b2c(self.new.sb.first_data_block() as u64);

        loop {
            let mut cur_c = self.new.b2c(self.new_blk);
            if cur_c < fdb_c {
                cur_c = fdb_c;
            }
            while cur_c < limit_c {
                if let Some(nxt_bm) = self.new.block_map.find_first_zero_run(cur_c, max_start_c, limit_c, 1) {
                    if nxt_bm > cur_c {
                        cur_c = nxt_bm;
                        continue;
                    }
                } else {
                    cur_c = limit_c;
                    break;
                }
                if self.reserve_blocks.test(cur_c) {
                    cur_c = self.reserve_blocks.find_first_zero_run(cur_c, max_start_c, limit_c, 1).unwrap_or(limit_c);
                    continue;
                }
                if self.alloc_state == 1 {
                    let cand_blk = cur_c << cr_bits;
                    if cand_blk < old_total && self.old.block_map.test(cur_c) {
                        cur_c = self
                            .old
                            .block_map
                            .find_first_zero_run(cur_c, max_start_c, limit_c, 1)
                            .unwrap_or(limit_c);
                        continue;
                    }
                }
                let blk = cur_c << cr_bits;
                self.new_blk = blk;
                return Ok(blk);
            }
            if self.alloc_state == 2 {
                return Err(28);
            }
            self.alloc_state = 2;
            self.new_blk = self.new.sb.first_data_block() as u64;
        }
    }

    fn alloc_extra_block(&mut self) -> Result<u64, i32> {
        let blk = self.get_new_block()?;
        let c = self.new.b2c(blk);
        self.old.block_map.mark(c);
        self.new.block_map.mark(c);
        if let Some(g) = self.old.group_of_blk(blk) {
            self.old.groups[g].flags &= !BG_BLOCK_UNINIT;
        }
        if let Some(g) = self.new.group_of_blk(blk) {
            self.new.groups[g].flags &= !BG_BLOCK_UNINIT;
        }
        Ok(blk)
    }

    fn block_mover(&mut self) -> Result<(), i32> {
        let bsize = self.new.sb.block_size();
        let old_total = self.old.sb.blocks_count();
        let fdb_c = self.old.b2c(self.old.sb.first_data_block() as u64);
        let max_c = self.old.b2c(old_total - 1) + 1;
        let cr = self.new.cr();
        let cr_bits = self.new.cr_bits();

        // Check badblocks inode (inode 1) if allocated
        let mut badblocks: BTreeSet<u64> = BTreeSet::new();
        if self.old.inode_map.test(EXT2_BAD_INO as u64) {
            if let Ok(raw_bb) = self.old.read_raw_inode(self.sys, self.fd, self.dev_offset, EXT2_BAD_INO) {
                let bb_iv = Inode::decode(&raw_bb);
                let mut blk_ptrs = Vec::new();
                for k in 0..12 {
                    if bb_iv.block[k] != 0 {
                        blk_ptrs.push(bb_iv.block[k] as u64);
                    }
                }
                for b in blk_ptrs {
                    badblocks.insert(b);
                }
            }
        }

        self.alloc_state = 1;
        self.new_blk = self.new.sb.first_data_block() as u64;
        let mut to_move = 0u64;
        let runs = self.move_blocks.iter_set_in_range(fdb_c, max_c);
        for (rs, re) in runs {
            for c in rs..re {
                if !self.old.block_map.test(c) {
                    continue;
                }
                let old_blk = c << cr_bits;
                if badblocks.contains(&old_blk) {
                    badblocks.remove(&old_blk);
                    continue;
                }
                let nb = self.get_new_block()?;
                self.new.block_alloc_stats(nb, 1);
                let new_c = nb >> cr_bits;
                self.bmap.add(c, new_c);
                to_move += 1;
            }
        }

        if to_move == 0 {
            self.bmap = ExtentMap::new();
            return Ok(());
        }

        let it_blocks = (self.new.sb.itable_blocks_per_group() as u64).max(1);
        let mut buf = vec![0u8; (it_blocks as usize) * bsize];
        let mut moved = 0u64;
        self.emit_progress(RSZ_PASS_BLOCK_RELOC, 0, to_move);

        let ext_list = self.bmap.iter().to_vec();
        for (old_c, new_c, clen) in ext_list {
            let mut old_blk = old_c << cr_bits;
            let mut new_blk = new_c << cr_bits;
            let mut rem = clen << cr_bits;
            if rem > 0 && old_blk < self.old.sb.first_data_block() as u64 {
                old_blk = self.old.sb.first_data_block() as u64;
            }
            if rem > 0 && new_blk < self.new.sb.first_data_block() as u64 {
                new_blk = self.new.sb.first_data_block() as u64;
            }
            while rem > 0 {
                let c = rem.min(it_blocks);
                let bytes = (c as usize) * bsize;
                pread_exact(
                    self.sys,
                    self.fd,
                    &mut buf[..bytes],
                    self.dev_offset + old_blk * bsize as u64,
                )?;
                pwrite_exact_undo(
                    self.sys,
                    self.fd,
                    self.dev_offset,
                    new_blk * bsize as u64,
                    &buf[..bytes],
                    self.undo.as_deref_mut(),
                )?;
                rem -= c;
                old_blk += c;
                new_blk += c;
                moved = (moved + c.div_ceil(cr)).min(to_move);
                self.emit_progress(RSZ_PASS_BLOCK_RELOC, moved, to_move);
            }
        }
        Ok(())
    }

    fn remap_indirect_blk(
        &mut self,
        level: u8,
        blk_nr: &mut u64,
        lblk_base: u64,
        dir_ino: Option<u32>,
        bsize: usize,
    ) -> Result<bool, i32> {
        if *blk_nr == 0 {
            return Ok(false);
        }
        let mut pchanged = false;
        if let Some(nb) = self.bmap.translate_blk(&self.old.sb, *blk_nr) {
            *blk_nr = nb;
            pchanged = true;
        }
        let cur_blk = *blk_nr;
        let ptrs = (bsize / 4) as u64;
        let mut buf = vec![0u8; bsize];
        self.old
            .read_blk(self.sys, self.fd, self.dev_offset, cur_blk, &mut buf)?;
        let mut buf_changed = false;
        let mut stride = 1u64;
        for _ in 1..level {
            stride *= ptrs;
        }
        for idx in 0..ptrs as usize {
            let mut val = r32(&buf, idx * 4) as u64;
            if val == 0 {
                continue;
            }
            let child_lblk = lblk_base + (idx as u64) * stride;
            if level == 1 {
                if let Some(nb) = self.bmap.translate_blk(&self.old.sb, val) {
                    val = nb;
                    w32(&mut buf, idx * 4, nb as u32);
                    buf_changed = true;
                }
                if let Some(dino) = dir_ino {
                    self.dblist.push((dino, val, child_lblk));
                }
            } else if self.remap_indirect_blk(level - 1, &mut val, child_lblk, dir_ino, bsize)? {
                w32(&mut buf, idx * 4, val as u32);
                buf_changed = true;
            }
        }
        if buf_changed {
            self.old.write_blk(
                self.sys,
                self.fd,
                self.dev_offset,
                cur_blk,
                &buf,
                self.undo.as_deref_mut(),
            )?;
        }
        Ok(pchanged)
    }

    fn remap_extent_node(
        &mut self,
        node: &mut [u8],
        new_ino: u32,
        gen_num: u32,
        is_root: bool,
        dir_ino: Option<u32>,
        ino_moved: bool,
        bsize: usize,
    ) -> Result<(bool, Vec<ExtentLeaf>), i32> {
        if node.len() < 12 || r16(node, 0) != EXT3_EXT_MAGIC {
            return Ok((false, Vec::new()));
        }
        let entries = r16(node, 2) as usize;
        let depth = r16(node, 6);
        let mut changed = false;
        let mut split_leaves: Vec<ExtentLeaf> = Vec::new();
        let mut needs_rebuild = false;

        if depth == 0 {
            let mut new_rows: Vec<(u32, u16, bool, u64)> = Vec::new();
            for idx in 0..entries {
                let off = 12 + idx * 12;
                if off + 12 > node.len() {
                    break;
                }
                let ee_block = r32(node, off);
                let raw_len = r16(node, off + 4);
                let uninit = raw_len > 32768;
                let len = if uninit { raw_len - 32768 } else { raw_len };
                let pblk = (r32(node, off + 8) as u64) | ((r16(node, off + 6) as u64) << 32);

                let mut seg_start = None::<u64>;
                let mut seg_lblk = ee_block;
                let mut seg_len = 0u16;
                let mut cur_segs: Vec<(u32, u16, bool, u64)> = Vec::new();

                for k in 0..len as u64 {
                    let orig = pblk + k;
                    let mapped = self.bmap.translate_blk(&self.old.sb, orig).unwrap_or(orig);
                    if !uninit {
                        if let Some(dino) = dir_ino {
                            self.dblist.push((dino, mapped, ee_block as u64 + k));
                        }
                    }
                    if let Some(ss) = seg_start {
                        if ss + seg_len as u64 == mapped {
                            seg_len += 1;
                        } else {
                            cur_segs.push((seg_lblk, seg_len, uninit, ss));
                            seg_start = Some(mapped);
                            seg_lblk = ee_block + k as u32;
                            seg_len = 1;
                        }
                    } else {
                        seg_start = Some(mapped);
                        seg_lblk = ee_block + k as u32;
                        seg_len = 1;
                    }
                }
                if let Some(ss) = seg_start {
                    cur_segs.push((seg_lblk, seg_len, uninit, ss));
                }
                if cur_segs.len() > 1 {
                    needs_rebuild = true;
                } else if cur_segs.len() == 1 && cur_segs[0].3 != pblk {
                    let nb = cur_segs[0].3;
                    w16(node, off + 6, ((nb >> 32) & 0xFFFF) as u16);
                    w32(node, off + 8, nb as u32);
                    changed = true;
                }
                new_rows.extend(cur_segs);
            }
            if needs_rebuild {
                for (lb, ln, un, pb) in new_rows {
                    split_leaves.push(ExtentLeaf {
                        ee_block: lb,
                        ee_len: if un { ln + 32768 } else { ln },
                        ee_start: pb,
                    });
                }
                return Ok((true, split_leaves));
            }
        } else {
            for idx in 0..entries {
                let off = 12 + idx * 12;
                if off + 12 > node.len() {
                    break;
                }
                let leaf_lo = r32(node, off + 4) as u64;
                let leaf_hi = r16(node, off + 8) as u64;
                let mut child_blk = leaf_lo | (leaf_hi << 32);
                if let Some(nb) = self.bmap.translate_blk(&self.old.sb, child_blk) {
                    child_blk = nb;
                    w32(node, off + 4, nb as u32);
                    w16(node, off + 8, ((nb >> 32) & 0xFFFF) as u16);
                    changed = true;
                }
                if child_blk != 0 {
                    let mut cbuf = vec![0u8; bsize];
                    self.old
                        .read_blk(self.sys, self.fd, self.dev_offset, child_blk, &mut cbuf)?;
                    let (child_changed, child_splits) = self.remap_extent_node(
                        &mut cbuf,
                        new_ino,
                        gen_num,
                        false,
                        dir_ino,
                        ino_moved,
                        bsize,
                    )?;
                    if !child_splits.is_empty() {
                        needs_rebuild = true;
                        split_leaves.extend(child_splits);
                    } else if child_changed || ino_moved {
                        self.old.update_ext_blk_csum(&mut cbuf, new_ino, gen_num);
                        self.old.write_blk(
                            self.sys,
                            self.fd,
                            self.dev_offset,
                            child_blk,
                            &cbuf,
                            self.undo.as_deref_mut(),
                        )?;
                    }
                }
            }
            if needs_rebuild {
                // Collect remaining leaf rows if some subtrees did not trigger split_leaves
                return Ok((true, split_leaves));
            }
        }
        let _ = is_root;
        Ok((changed, Vec::new()))
    }

    fn collect_all_leaf_rows(&mut self, node: &[u8], bsize: usize, out: &mut Vec<ExtentLeaf>) -> Result<(), i32> {
        if node.len() < 12 || r16(node, 0) != EXT3_EXT_MAGIC {
            return Ok(());
        }
        let entries = r16(node, 2) as usize;
        let depth = r16(node, 6);
        if depth == 0 {
            for idx in 0..entries {
                let off = 12 + idx * 12;
                if off + 12 > node.len() {
                    break;
                }
                let ee_block = r32(node, off);
                let ee_len = r16(node, off + 4);
                let uninit = ee_len > 32768;
                let len = if uninit { ee_len - 32768 } else { ee_len };
                let pblk = (r32(node, off + 8) as u64) | ((r16(node, off + 6) as u64) << 32);
                let mut cur_start = None::<u64>;
                let mut cur_lblk = ee_block;
                let mut cur_len = 0u16;
                for k in 0..len as u64 {
                    let mapped = self.bmap.translate_blk(&self.old.sb, pblk + k).unwrap_or(pblk + k);
                    if let Some(ss) = cur_start {
                        if ss + cur_len as u64 == mapped {
                            cur_len += 1;
                        } else {
                            out.push(ExtentLeaf {
                                ee_block: cur_lblk,
                                ee_len: if uninit { cur_len + 32768 } else { cur_len },
                                ee_start: ss,
                            });
                            cur_start = Some(mapped);
                            cur_lblk = ee_block + k as u32;
                            cur_len = 1;
                        }
                    } else {
                        cur_start = Some(mapped);
                        cur_lblk = ee_block + k as u32;
                        cur_len = 1;
                    }
                }
                if let Some(ss) = cur_start {
                    out.push(ExtentLeaf {
                        ee_block: cur_lblk,
                        ee_len: if uninit { cur_len + 32768 } else { cur_len },
                        ee_start: ss,
                    });
                }
            }
        } else {
            for idx in 0..entries {
                let off = 12 + idx * 12;
                if off + 12 > node.len() {
                    break;
                }
                let leaf_lo = r32(node, off + 4) as u64;
                let leaf_hi = r16(node, off + 8) as u64;
                let mut child_blk = leaf_lo | (leaf_hi << 32);
                if let Some(nb) = self.bmap.translate_blk(&self.old.sb, child_blk) {
                    child_blk = nb;
                }
                if child_blk != 0 {
                    let mut cbuf = vec![0u8; bsize];
                    self.old.read_blk(self.sys, self.fd, self.dev_offset, child_blk, &mut cbuf)?;
                    self.collect_all_leaf_rows(&cbuf, bsize, out)?;
                }
            }
        }
        Ok(())
    }

    fn free_old_extent_blocks(&mut self, node: &[u8], bsize: usize) -> Result<u64, i32> {
        if node.len() < 12 || r16(node, 0) != EXT3_EXT_MAGIC {
            return Ok(0);
        }
        let entries = r16(node, 2) as usize;
        let depth = r16(node, 6);
        let mut freed = 0u64;
        if depth > 0 {
            for idx in 0..entries {
                let off = 12 + idx * 12;
                if off + 12 > node.len() {
                    break;
                }
                let leaf_lo = r32(node, off + 4) as u64;
                let leaf_hi = r16(node, off + 8) as u64;
                let mut child_blk = leaf_lo | (leaf_hi << 32);
                if let Some(nb) = self.bmap.translate_blk(&self.old.sb, child_blk) {
                    child_blk = nb;
                }
                if child_blk != 0 {
                    let mut cbuf = vec![0u8; bsize];
                    if self.old.read_blk(self.sys, self.fd, self.dev_offset, child_blk, &mut cbuf).is_ok() {
                        freed += self.free_old_extent_blocks(&cbuf, bsize)?;
                    }
                    self.old.block_alloc_stats(child_blk, -1);
                    self.new.block_alloc_stats(child_blk, -1);
                    freed += 1;
                }
            }
        }
        Ok(freed)
    }

    fn rebuild_extent_tree(
        &mut self,
        new_ino: u32,
        gen_num: u32,
        raw_ino: &mut [u8],
        leaves: Vec<ExtentLeaf>,
        bsize: usize,
    ) -> Result<(), i32> {
        let old_root = raw_ino[0x28..0x64].to_vec();
        let freed_meta = self.free_old_extent_blocks(&old_root, bsize)?;

        // Coalesce adjacent leaves where possible
        let mut merged: Vec<ExtentLeaf> = Vec::new();
        for r in leaves {
            let uninit = r.ee_len > 32768;
            let len = if uninit { r.ee_len - 32768 } else { r.ee_len };
            if let Some(last) = merged.last_mut() {
                let lu = last.ee_len > 32768;
                let llen = if lu { last.ee_len - 32768 } else { last.ee_len };
                if lu == uninit
                    && last.ee_block + llen as u32 == r.ee_block
                    && last.ee_start + llen as u64 == r.ee_start
                    && (llen as u32 + len as u32) <= 32768
                {
                    let nlen = llen + len;
                    last.ee_len = if uninit { nlen + 32768 } else { nlen };
                    continue;
                }
            }
            merged.push(r);
        }

        let spb = (bsize / 512) as u64;
        let max_per_blk = (bsize.saturating_sub(16) / 12).max(1);
        let mut added_meta = 0u64;
        if merged.len() <= 4 {
            let mut root = [0u8; 60];
            w16(&mut root, 0, EXT3_EXT_MAGIC);
            w16(&mut root, 2, merged.len() as u16);
            w16(&mut root, 4, 4);
            w16(&mut root, 6, 0);
            for (idx, e) in merged.iter().enumerate() {
                let off = 12 + idx * 12;
                w32(&mut root, off, e.ee_block);
                w16(&mut root, off + 4, e.ee_len);
                w16(&mut root, off + 6, ((e.ee_start >> 32) & 0xFFFF) as u16);
                w32(&mut root, off + 8, e.ee_start as u32);
            }
            raw_ino[0x28..0x64].copy_from_slice(&root);
            let cur_b512 = (r32(raw_ino, 0x1C) as u64) | ((r16(raw_ino, 0x74) as u64) << 32);
            let nb512 = cur_b512.saturating_sub(freed_meta * spb * self.new.cr());
            w32(raw_ino, 0x1C, nb512 as u32);
            w16(raw_ino, 0x74, (nb512 >> 32) as u16);
            return Ok(());
        }

        // Build balanced bottom-up extent tree
        let mut cur_nodes: Vec<(u32, u64)> = Vec::new();
        for chunk in merged.chunks(max_per_blk) {
            let blk = self.alloc_extra_block()?;
            added_meta += 1;
            let mut nbuf = vec![0u8; bsize];
            w16(&mut nbuf, 0, EXT3_EXT_MAGIC);
            w16(&mut nbuf, 2, chunk.len() as u16);
            w16(&mut nbuf, 4, max_per_blk as u16);
            w16(&mut nbuf, 6, 0);
            for (idx, e) in chunk.iter().enumerate() {
                let off = 12 + idx * 12;
                w32(&mut nbuf, off, e.ee_block);
                w16(&mut nbuf, off + 4, e.ee_len);
                w16(&mut nbuf, off + 6, ((e.ee_start >> 32) & 0xFFFF) as u16);
                w32(&mut nbuf, off + 8, e.ee_start as u32);
            }
            self.old.update_ext_blk_csum(&mut nbuf, new_ino, gen_num);
            self.old.write_blk(self.sys, self.fd, self.dev_offset, blk, &nbuf, self.undo.as_deref_mut())?;
            cur_nodes.push((chunk[0].ee_block, blk));
        }

        let mut depth = 1u16;
        while cur_nodes.len() > 4 {
            let mut next_nodes = Vec::new();
            for chunk in cur_nodes.chunks(max_per_blk) {
                let blk = self.alloc_extra_block()?;
                added_meta += 1;
                let mut nbuf = vec![0u8; bsize];
                w16(&mut nbuf, 0, EXT3_EXT_MAGIC);
                w16(&mut nbuf, 2, chunk.len() as u16);
                w16(&mut nbuf, 4, max_per_blk as u16);
                w16(&mut nbuf, 6, depth);
                for (idx, &(lblk, cblk)) in chunk.iter().enumerate() {
                    let off = 12 + idx * 12;
                    w32(&mut nbuf, off, lblk);
                    w32(&mut nbuf, off + 4, cblk as u32);
                    w16(&mut nbuf, off + 8, ((cblk >> 32) & 0xFFFF) as u16);
                }
                self.old.update_ext_blk_csum(&mut nbuf, new_ino, gen_num);
                self.old.write_blk(self.sys, self.fd, self.dev_offset, blk, &nbuf, self.undo.as_deref_mut())?;
                next_nodes.push((chunk[0].0, blk));
            }
            cur_nodes = next_nodes;
            depth += 1;
        }

        let mut root = [0u8; 60];
        w16(&mut root, 0, EXT3_EXT_MAGIC);
        w16(&mut root, 2, cur_nodes.len() as u16);
        w16(&mut root, 4, 4);
        w16(&mut root, 6, depth);
        for (idx, &(lblk, cblk)) in cur_nodes.iter().enumerate() {
            let off = 12 + idx * 12;
            w32(&mut root, off, lblk);
            w32(&mut root, off + 4, cblk as u32);
            w16(&mut root, off + 8, ((cblk >> 32) & 0xFFFF) as u16);
        }
        raw_ino[0x28..0x64].copy_from_slice(&root);
        let cur_b512 = (r32(raw_ino, 0x1C) as u64) | ((r16(raw_ino, 0x74) as u64) << 32);
        let nb512 = cur_b512
            .saturating_add(added_meta * spb * self.new.cr())
            .saturating_sub(freed_meta * spb * self.new.cr());
        w32(raw_ino, 0x1C, nb512 as u32);
        w16(raw_ino, 0x74, (nb512 >> 32) as u16);
        Ok(())
    }

    fn fix_ea_entries_slice(
        &self,
        buf: &mut [u8],
        start: usize,
        end: usize,
        last_ino: u32,
    ) -> bool {
        let mut modified = false;
        let mut off = start;
        while off + 16 <= end {
            let name_len = buf[off];
            let entry_len = (16 + name_len as usize + 3) & !3;
            if name_len == 0 && r16(buf, off + 2) == 0 && r32(buf, off) == 0 {
                break;
            }
            let e_value_inum = r32(buf, off + 4);
            if e_value_inum > last_ino {
                if let Some(new_i) = self.imap.translate(e_value_inum as u64) {
                    w32(buf, off + 4, new_i as u32);
                    modified = true;
                }
            }
            if entry_len == 0 {
                break;
            }
            off += entry_len;
        }
        modified
    }

    fn fix_ea_inode_refs(&mut self, last_ino: u32) -> Result<(), i32> {
        let isize = self.new.sb.inode_size();
        let bsize = self.new.sb.block_size();
        let max_ino = self.new.sb.inodes_count() as u64;
        let runs = self.new.inode_map.iter_set_in_range(1, max_ino + 1);
        let mut ea_cache = Vec::<u64>::new();
        for (rs, re) in runs {
            for ino_u in rs..re {
                let ino = ino_u as u32;
                let mut raw = self.old.read_raw_inode(self.sys, self.fd, self.dev_offset, ino)?;
                let links = r16(&raw, 0x1A);
                if links == 0 && ino != EXT2_RESIZE_INO {
                    continue;
                }
                if isize > 0x80 && r16(&raw, 0x80) > 0 {
                    let extra = r16(&raw, 0x80) as usize;
                    let ea_off = 0x80 + extra;
                    if ea_off + 4 <= raw.len() && r32(&raw, ea_off) == EXT2_EXT_ATTR_MAGIC {
                        let rlen = raw.len();
                        if self.fix_ea_entries_slice(&mut raw, ea_off + 4, rlen, last_ino) {
                            self.old.write_raw_inode(
                                self.sys,
                                self.fd,
                                self.dev_offset,
                                ino,
                                &mut raw,
                                self.undo.as_deref_mut(),
                            )?;
                        }
                    }
                }
                let file_acl = (r32(&raw, 0x68) as u64) | ((r16(&raw, 0x76) as u64) << 32);
                if file_acl != 0 && !ea_cache.contains(&file_acl) {
                    let mut ebuf = vec![0u8; bsize];
                    self.old
                        .read_blk(self.sys, self.fd, self.dev_offset, file_acl, &mut ebuf)?;
                    if self.fix_ea_entries_slice(&mut ebuf, 32, bsize, last_ino) {
                        if self.new.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                            w32(&mut ebuf, 0x10, 0);
                            let mut crc = crc32c_le(self.old.sb.csum_seed(), &file_acl.to_le_bytes());
                            crc = crc32c_le(crc, &ebuf);
                            w32(&mut ebuf, 0x10, crc);
                        }
                        self.old.write_blk(
                            self.sys,
                            self.fd,
                            self.dev_offset,
                            file_acl,
                            &ebuf,
                            self.undo.as_deref_mut(),
                        )?;
                        if r32(&ebuf, 4) > 1 {
                            if ea_cache.len() >= 4 {
                                ea_cache.remove(0);
                            }
                            ea_cache.push(file_acl);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn inode_scan_and_fix(&mut self) -> Result<(), i32> {
        let old_gcount = self.old.groups.len();
        let new_gcount = self.new.groups.len();
        if old_gcount <= new_gcount && self.bmap.is_empty() {
            return Ok(());
        }
        let ipg = self.new.sb.inodes_per_group();
        let start_to_move = (new_gcount as u32).saturating_mul(ipg);
        let first_ino = self.new.sb.first_ino();
        let bsize = self.old.sb.block_size();
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        let has_csum = self.old.has_gdt_csum();
        let mut update_ea_inode_refs = false;

        self.emit_progress(RSZ_PASS_INODE_SCAN, 0, old_gcount as u64);

        for g in 0..old_gcount {
            if !has_csum || (self.old.groups[g].flags & BG_INODE_UNINIT) == 0 {
                let base_ino = (g as u64) * (ipg as u64) + 1;
                let end_ino = (base_ino + ipg as u64).min(self.old.sb.inodes_count() as u64 + 1);
                let runs = self.old.inode_map.iter_set_in_range(base_ino, end_ino);
                for (rs, re) in runs {
                    for ino_u in rs..re {
                        let ino = ino_u as u32;
                        let mut raw = self.old.read_raw_inode(
                            self.sys,
                            self.fd,
                            self.dev_offset,
                            ino,
                        )?;
                        let links = r16(&raw, 0x1A);
                        if links == 0 && ino != EXT2_RESIZE_INO {
                            continue;
                        }
                        let mode = r16(&raw, 0x00);
                        let is_dir = (mode & S_IFMT) == S_IFDIR;
                        let flags = r32(&raw, 0x20);
                        let gen_num = r32(&raw, 0x64);
                        let mut changed = false;

                        // Migrate EA block if moved
                        let file_acl =
                            (r32(&raw, 0x68) as u64) | ((r16(&raw, 0x76) as u64) << 32);
                        if file_acl != 0 && !self.bmap.is_empty() {
                            if let Some(new_acl) = self.bmap.translate_blk(&self.old.sb, file_acl) {
                                w32(&mut raw, 0x68, new_acl as u32);
                                if self.old.sb.creator_os() != 1 {
                                    w16(&mut raw, 0x76, (new_acl >> 32) as u16);
                                }
                                if self.new.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                                    let mut ebuf = vec![0u8; bsize];
                                    self.old.read_blk(
                                        self.sys,
                                        self.fd,
                                        self.dev_offset,
                                        new_acl,
                                        &mut ebuf,
                                    )?;
                                    w32(&mut ebuf, 0x10, 0);
                                    let mut crc = crc32c_le(
                                        self.old.sb.csum_seed(),
                                        &new_acl.to_le_bytes(),
                                    );
                                    crc = crc32c_le(crc, &ebuf);
                                    w32(&mut ebuf, 0x10, crc);
                                    self.old.write_blk(
                                        self.sys,
                                        self.fd,
                                        self.dev_offset,
                                        new_acl,
                                        &ebuf,
                                        self.undo.as_deref_mut(),
                                    )?;
                                }
                                changed = true;
                            }
                        }

                        let new_inode = if ino > start_to_move {
                            let new_ino_u = self
                                .new
                                .inode_map
                                .find_first_zero_run(
                                    first_ino as u64,
                                    start_to_move as u64,
                                    start_to_move as u64 + 1,
                                    1,
                                )
                                .ok_or(28)?;
                            let new_ino = new_ino_u as u32;
                            self.new.inode_alloc_stats(new_ino, 1, is_dir);
                            if (flags & EXT4_EA_INODE_FL) != 0 {
                                update_ea_inode_refs = true;
                            } else {
                                w32(&mut raw, 0x0C, now);
                            }
                            self.old.write_raw_inode(
                                self.sys,
                                self.fd,
                                self.dev_offset,
                                new_ino,
                                &mut raw,
                                self.undo.as_deref_mut(),
                            )?;
                            changed = false;
                            self.imap.add(ino as u64, new_ino as u64);
                            new_ino
                        } else {
                            ino
                        };

                        if changed {
                            self.old.write_raw_inode(
                                self.sys,
                                self.fd,
                                self.dev_offset,
                                new_inode,
                                &mut raw,
                                self.undo.as_deref_mut(),
                            )?;
                            changed = false;
                        }

                        let blocks_512 =
                            (r32(&raw, 0x1C) as u64) | ((r16(&raw, 0x74) as u64) << 32);
                        let is_reg = (mode & S_IFMT) == S_IFREG;
                        let is_lnk = (mode & S_IFMT) == S_IFLNK;
                        let has_valid_blocks = (flags & EXT4_INLINE_DATA_FL) == 0
                            && (is_dir
                                || is_reg
                                || (is_lnk && blocks_512 > 0)
                                || ino == EXT2_RESIZE_INO
                                || ino == EXT2_JOURNAL_INO);

                        let dir_ino_opt = if is_dir { Some(new_inode) } else { None };
                        if has_valid_blocks && (!self.bmap.is_empty() || is_dir) {
                            if (flags & EXT4_EXTENTS_FL) != 0 {
                                let (root_changed, splits) = self.remap_extent_node(
                                    &mut raw[0x28..0x64],
                                    new_inode,
                                    gen_num,
                                    true,
                                    dir_ino_opt,
                                    new_inode != ino,
                                    bsize,
                                )?;
                                if !splits.is_empty() {
                                    let mut all_rows = Vec::new();
                                    self.collect_all_leaf_rows(&raw[0x28..0x64], bsize, &mut all_rows)?;
                                    self.rebuild_extent_tree(
                                        new_inode,
                                        gen_num,
                                        &mut raw,
                                        all_rows,
                                        bsize,
                                    )?;
                                    changed = true;
                                } else if root_changed {
                                    changed = true;
                                }
                            } else {
                                let ptrs = (bsize / 4) as u64;
                                for k in 0..12 {
                                    let b = r32(&raw, 0x28 + k * 4) as u64;
                                    if b != 0 {
                                        let mapped = if let Some(nb) =
                                            self.bmap.translate_blk(&self.old.sb, b)
                                        {
                                            w32(&mut raw, 0x28 + k * 4, nb as u32);
                                            changed = true;
                                            nb
                                        } else {
                                            b
                                        };
                                        if let Some(dino) = dir_ino_opt {
                                            self.dblist.push((dino, mapped, k as u64));
                                        }
                                    }
                                }
                                let mut ind = r32(&raw, 0x28 + 12 * 4) as u64;
                                if ind != 0
                                    && self.remap_indirect_blk(1, &mut ind, 12, dir_ino_opt, bsize)?
                                {
                                    w32(&mut raw, 0x28 + 12 * 4, ind as u32);
                                    changed = true;
                                }
                                let mut dind = r32(&raw, 0x28 + 13 * 4) as u64;
                                if dind != 0
                                    && self.remap_indirect_blk(
                                        2,
                                        &mut dind,
                                        12 + ptrs,
                                        dir_ino_opt,
                                        bsize,
                                    )?
                                {
                                    w32(&mut raw, 0x28 + 13 * 4, dind as u32);
                                    changed = true;
                                }
                                let mut tind = r32(&raw, 0x28 + 14 * 4) as u64;
                                if tind != 0
                                    && self.remap_indirect_blk(
                                        3,
                                        &mut tind,
                                        12 + ptrs + ptrs * ptrs,
                                        dir_ino_opt,
                                        bsize,
                                    )?
                                {
                                    w32(&mut raw, 0x28 + 14 * 4, tind as u32);
                                    changed = true;
                                }
                            }
                            if changed {
                                self.old.write_raw_inode(
                                    self.sys,
                                    self.fd,
                                    self.dev_offset,
                                    new_inode,
                                    &mut raw,
                                    self.undo.as_deref_mut(),
                                )?;
                            }
                        } else if (flags & EXT4_INLINE_DATA_FL) != 0 && is_dir {
                            self.dblist.push((new_inode, 0, 0));
                        }
                    }
                }
            }
            self.emit_progress(RSZ_PASS_INODE_SCAN, (g + 1) as u64, old_gcount as u64);
        }

        if update_ea_inode_refs && (self.new.sb.feature_incompat() & 0x0400) != 0 {
            self.fix_ea_inode_refs(start_to_move)?;
        }
        Ok(())
    }

    fn inode_ref_fix(&mut self) -> Result<(), i32> {
        if self.imap.is_empty() {
            return Ok(());
        }
        let max_dirs = self.dblist.len() as u64;
        self.dblist.sort_unstable_by_key(|&(ino, _, lblk)| (ino, lblk));
        self.emit_progress(RSZ_PASS_INODE_REF_UPD, 0, max_dirs);

        let bsize = self.old.sb.block_size();
        let has_mcsum = self.old.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        let dblist = core::mem::take(&mut self.dblist);

        for (num, (dir_ino, phys_blk, _lblk)) in dblist.iter().copied().enumerate() {
            self.emit_progress(RSZ_PASS_INODE_REF_UPD, (num + 1) as u64, max_dirs);
            let mut raw_dir =
                self.old.read_raw_inode(self.sys, self.fd, self.dev_offset, dir_ino)?;
            let dir_gen = r32(&raw_dir, 0x64);
            let mut changed = has_mcsum && !self.old.inode_map.test(dir_ino as u64);
            let mut mtime_bump = false;

            if phys_blk == 0 {
                // Inline dir in inode body (parent at 0x28..0x2C, entries at 0x2C..0x64 and EA idata)
                let parent_ino = r32(&raw_dir, 0x28);
                if parent_ino != 0 {
                    if let Some(new_p) = self.imap.translate(parent_ino as u64) {
                        w32(&mut raw_dir, 0x28, new_p as u32);
                        changed = true;
                        mtime_bump = true;
                    }
                }
                let mut off = 0x2Cusize;
                while off + 8 <= 0x64 {
                    let rec_len = r16(&raw_dir, off + 4) as usize;
                    if rec_len < 8 || off + rec_len > 0x64 {
                        break;
                    }
                    let e_ino = r32(&raw_dir, off);
                    if e_ino != 0 {
                        if let Some(new_e) = self.imap.translate(e_ino as u64) {
                            w32(&mut raw_dir, off, new_e as u32);
                            changed = true;
                            mtime_bump = true;
                        }
                    }
                    off += rec_len;
                }
                if mtime_bump {
                    w32(&mut raw_dir, 0x0C, now);
                    w32(&mut raw_dir, 0x10, now);
                }
                if changed || mtime_bump {
                    self.old.write_raw_inode(
                        self.sys,
                        self.fd,
                        self.dev_offset,
                        dir_ino,
                        &mut raw_dir,
                        self.undo.as_deref_mut(),
                    )?;
                }
                continue;
            }

            let mut buf = vec![0u8; bsize];
            self.old
                .read_blk(self.sys, self.fd, self.dev_offset, phys_blk, &mut buf)?;
            let mut off = 0usize;
            let limit = if has_mcsum
                && bsize >= 12
                && r32(&buf, bsize - 12) == 0
                && r16(&buf, bsize - 8) == 12
                && r16(&buf, bsize - 6) == 0xDE00
            {
                bsize - 12
            } else {
                bsize
            };
            let is_dx_block = Ext2Fs::dx_countlimit_offset(&buf).is_some() && limit == bsize;
            let walk_limit = if is_dx_block && r16(&buf, 16) as usize == bsize - 12 {
                24
            } else if is_dx_block {
                0
            } else {
                limit
            };
            while off + 8 <= walk_limit {
                let rec_len = r16(&buf, off + 4) as usize;
                if rec_len < 8 || off + rec_len > walk_limit {
                    break;
                }
                let e_ino = r32(&buf, off);
                if e_ino != 0 {
                    if let Some(new_e) = self.imap.translate(e_ino as u64) {
                        w32(&mut buf, off, new_e as u32);
                        changed = true;
                        mtime_bump = true;
                    }
                }
                off += rec_len;
            }

            if mtime_bump {
                w32(&mut raw_dir, 0x0C, now);
                w32(&mut raw_dir, 0x10, now);
                self.old.write_raw_inode(
                    self.sys,
                    self.fd,
                    self.dev_offset,
                    dir_ino,
                    &mut raw_dir,
                    self.undo.as_deref_mut(),
                )?;
            }
            if changed {
                self.old.update_dir_blk_csum(&mut buf, dir_ino, dir_gen);
                self.old.write_blk(
                    self.sys,
                    self.fd,
                    self.dev_offset,
                    phys_blk,
                    &buf,
                    self.undo.as_deref_mut(),
                )?;
            }
        }
        Ok(())
    }

    fn move_itables(&mut self) -> Result<(), i32> {
        let max_groups = self.new.groups.len().min(self.old.groups.len());
        let to_move = (0..max_groups)
            .filter(|&i| self.old.groups[i].inode_table != self.new.groups[i].inode_table)
            .count() as u64;
        if to_move == 0 {
            return Ok(());
        }
        let bsize = self.new.sb.block_size();
        let it_blocks = self.new.sb.itable_blocks_per_group();
        let size = bsize * it_blocks;
        let mut it_buf = vec![0u8; size];
        let new_bmap = if self.new.cr() > 1 {
            let mut m = SparseBitmap::new();
            self.new.mark_table_blocks(&mut m);
            Some(m)
        } else {
            None
        };

        self.emit_progress(RSZ_PASS_MOVE_ITABLE, 0, to_move);
        let cr = self.new.cr();
        let cmask = cr - 1;
        let mut moved = 0u64;

        for i in 0..max_groups {
            let old_blk = self.old.groups[i].inode_table;
            let new_blk = self.new.groups[i].inode_table;
            if old_blk == new_blk {
                continue;
            }
            let diff = if new_blk > old_blk {
                new_blk - old_blk
            } else {
                0
            };
            pread_exact(
                self.sys,
                self.fd,
                &mut it_buf,
                self.dev_offset + old_blk * bsize as u64,
            )?;
            let mut nzero_bytes = 0usize;
            for &byte in it_buf.iter().rev() {
                if byte != 0 {
                    break;
                }
                nzero_bytes += 1;
            }
            let nzero_blks = nzero_bytes / bsize;
            let num = if (nzero_blks as u64) > diff {
                it_blocks - nzero_blks
            } else {
                it_blocks
            };
            pwrite_exact_undo(
                self.sys,
                self.fd,
                self.dev_offset,
                new_blk * bsize as u64,
                &it_buf[..num * bsize],
                self.undo.as_deref_mut(),
            )?;
            if (nzero_blks as u64) > diff && diff > 0 {
                let tail_off = (it_blocks - diff as usize) * bsize;
                pwrite_exact_undo(
                    self.sys,
                    self.fd,
                    self.dev_offset,
                    (old_blk + it_blocks as u64) * bsize as u64,
                    &it_buf[tail_off..tail_off + (diff as usize) * bsize],
                    self.undo.as_deref_mut(),
                )?;
            }

            let mut j = 0u64;
            let mut blk = old_blk;
            while j < it_blocks as u64 {
                let in_new = new_bmap
                    .as_ref()
                    .is_some_and(|m| m.test(self.new.b2c(blk)));
                if !in_new {
                    self.new.block_alloc_stats(blk, -1);
                    let cf = cr - (blk & cmask);
                    blk += cf;
                    j += cf;
                } else {
                    blk += 1;
                    j += 1;
                }
            }
            self.old.groups[i].inode_table = new_blk;
            moved += 1;
            self.emit_progress(RSZ_PASS_MOVE_ITABLE, moved, to_move);
        }
        let mut bm = core::mem::take(&mut self.new.block_map);
        self.new.mark_table_blocks(&mut bm);
        self.new.block_map = bm;
        Ok(())
    }

    fn clear_sparse_super2_last_group(&mut self) {
        if !self.new.sb.has_compat(COMPAT_SPARSE_SUPER2) {
            return;
        }
        let last_bg = self.new.groups.len() - 1;
        let old_last_bg = self.old.groups.len() - 1;
        if last_bg <= old_last_bg || old_last_bg == 0 {
            return;
        }
        if self.new.sb.backup_bgs() == self.old.sb.backup_bgs() {
            return;
        }
        let (nb0, nb1) = self.new.sb.backup_bgs();
        let (ob0, ob1) = self.old.sb.backup_bgs();
        if ob0 != old_last_bg as u32 && ob1 != old_last_bg as u32 {
            return;
        }
        if nb0 == old_last_bg as u32 || nb1 == old_last_bg as u32 {
            return;
        }
        let (sb_opt, old_desc, _, num) = self.old.sb.super_and_bgd_loc(old_last_bg);
        if let Some(sb_blk) = sb_opt {
            self.new.block_map.unmark(self.new.b2c(sb_blk));
        }
        if let Some((ob, _)) = old_desc {
            let s_c = self.new.b2c(ob);
            let e_c = self.new.b2c(ob + num as u64 - 1);
            self.new.block_map.unmark_range(s_c, e_c - s_c + 1);
        }
    }

    fn calculate_summary_stats(&mut self) {
        let ng = self.new.groups.len();
        let fdb_c = self.new.fdb_c();
        let cpg = self.new.sb.clusters_per_group() as u64;
        let cr_bits = self.new.cr_bits();
        let mut total_clusters_free = 0u64;

        for g in 0..ng {
            let max_c = (self.new.group_blocks_count(g) >> cr_bits) as u64;
            let base_c = fdb_c + (g as u64) * cpg;
            let used_c = self.new.block_map.count_in_range(base_c, max_c);
            let gfree = max_c.saturating_sub(used_c);
            total_clusters_free += gfree;
            self.new.groups[g].free_blocks_count = gfree as u32;
            self.new.groups[g].update_checksum(&self.new.sb, g as u32);
        }
        let tfb = self.new.c2b(total_clusters_free);
        self.new.sb.set_free_blocks_count(tfb);

        let ipg = self.new.sb.inodes_per_group() as u64;
        let has_csum = self.new.has_gdt_csum();
        let mut total_inodes_free = 0u64;
        for g in 0..ng {
            let gfree = if has_csum && (self.new.groups[g].flags & BG_INODE_UNINIT) != 0 {
                ipg
            } else {
                let base_ino = 1 + (g as u64) * ipg;
                let used = self.new.inode_map.count_in_range(base_ino, ipg);
                ipg.saturating_sub(used)
            };
            self.new.groups[g].free_inodes_count = gfree as u32;
            self.new.groups[g].update_checksum(&self.new.sb, g as u32);
            total_inodes_free += gfree;
        }
        self.new.sb.set_free_inodes_count(total_inodes_free as u32);
    }

    fn fix_resize_inode(&mut self) -> Result<(), i32> {
        if !self.new.sb.has_compat(COMPAT_RESIZE_INODE) {
            return Ok(());
        }
        let bsize = self.new.sb.block_size();
        let spb = (bsize / 512) as u64;
        let mut raw = self
            .new
            .read_raw_inode(self.sys, self.fd, self.dev_offset, EXT2_RESIZE_INO)?;
        w32(&mut raw, 0x1C, spb as u32);
        w16(&mut raw, 0x74, 0);
        let dindir_blk = r32(&raw, 0x28 + 13 * 4) as u64;
        if dindir_blk == 0 {
            return Err(22);
        }
        self.new.write_raw_inode(
            self.sys,
            self.fd,
            self.dev_offset,
            EXT2_RESIZE_INO,
            &mut raw,
            self.undo.as_deref_mut(),
        )?;

        let mut dindir_buf = vec![0u8; bsize];
        self.new.write_blk(
            self.sys,
            self.fd,
            self.dev_offset,
            dindir_blk,
            &dindir_buf,
            self.undo.as_deref_mut(),
        )?;

        let mut sb_blk = self.new.sb.first_data_block() as u64;
        if bsize == 1024 && sb_blk == 0 {
            sb_blk = 1;
        }
        let apb = (bsize / 4) as u64;
        let desc_blocks = self.new.sb.gdt_blocks() as u64;
        let rsv_gdt = self.new.sb.reserved_gdt_blocks() as u64;
        let bpg = self.new.sb.blocks_per_group() as u64;
        let ng = self.new.groups.len();
        let backups = list_backup_groups(&self.new.sb, ng);

        let mut gdt_blk = sb_blk + 1 + desc_blocks;
        let mut gdt_off = desc_blocks % apb;
        let mut total_blocks = 1u64;
        let mut gdt_buf = vec![0u8; bsize];
        for _ in 0..rsv_gdt {
            gdt_buf.fill(0);
            w32(&mut dindir_buf, (gdt_off as usize) * 4, gdt_blk as u32);
            total_blocks += 1;
            for (last, &grp) in backups.iter().enumerate() {
                if last >= apb as usize {
                    break;
                }
                let expect = gdt_blk + (grp as u64) * bpg;
                w32(&mut gdt_buf, last * 4, expect as u32);
                total_blocks += 1;
            }
            self.new.write_blk(
                self.sys,
                self.fd,
                self.dev_offset,
                gdt_blk,
                &gdt_buf,
                self.undo.as_deref_mut(),
            )?;
            gdt_off = (gdt_off + 1) % apb;
            gdt_blk += 1;
        }
        self.new.write_blk(
            self.sys,
            self.fd,
            self.dev_offset,
            dindir_blk,
            &dindir_buf,
            self.undo.as_deref_mut(),
        )?;

        let nb512 = total_blocks * spb * self.new.cr();
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        w32(&mut raw, 0x1C, nb512 as u32);
        w16(&mut raw, 0x74, (nb512 >> 32) as u16);
        w32(&mut raw, 0x08, now);
        w32(&mut raw, 0x10, now);
        self.new.write_raw_inode(
            self.sys,
            self.fd,
            self.dev_offset,
            EXT2_RESIZE_INO,
            &mut raw,
            self.undo.as_deref_mut(),
        )
    }

    fn fix_orphan_file_inode(&mut self) -> Result<(), i32> {
        if !self.new.sb.has_compat(COMPAT_ORPHAN_FILE)
            || !self.new.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM)
        {
            return Ok(());
        }
        let o_ino = self.new.sb.orphan_file_inum();
        if o_ino == 0 {
            return Ok(());
        }
        let raw = self
            .new
            .read_raw_inode(self.sys, self.fd, self.dev_offset, o_ino)?;
        let o_iv = Inode::decode(&raw);
        let bsize = self.new.sb.block_size();
        let tail = bsize.saturating_sub(8);
        let nblks = (o_iv.size as usize).div_ceil(bsize);

        let mut fs = Ext2Fs {
            sys: self.sys,
            fd: self.fd,
            rw: false,
            dev_offset: self.dev_offset,
            sb: self.new.sb.clone(),
            groups: self.new.groups.clone(),
            dirty_sb: false,
            dirty_gdt: false,
            skip_gdt_csum_update: true,
            is_image_file: false,
            image_block_bmaps: None,
            image_inode_bmaps: None,
            undo: None,
            bytes_written: 0,
            master_sb_only: false,
            mmp_cmp: None,
        };
        let mut pblks = Vec::with_capacity(nblks);
        for lblk in 0..nblks {
            if let Ok(pb) = fs.inode_bmap(&o_iv, lblk as u64) {
                if pb != 0 {
                    pblks.push(pb);
                }
            }
        }
        let _ = fs;

        let mut obuf = vec![0u8; bsize];
        for blk in pblks {
            self.new
                .read_blk(self.sys, self.fd, self.dev_offset, blk, &mut obuf)?;
            if bsize >= 8 {
                let crc = self
                    .new
                    .orphan_blk_csum(o_ino, o_iv.generation, blk, &obuf);
                if r32(&obuf, tail + 4) != crc {
                    w32(&mut obuf, tail + 4, crc);
                    self.new.write_blk(
                        self.sys,
                        self.fd,
                        self.dev_offset,
                        blk,
                        &obuf,
                        self.undo.as_deref_mut(),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn fix_sb_journal_backup(&mut self) -> Result<(), i32> {
        if !self.new.sb.has_compat(COMPAT_HAS_JOURNAL) {
            return Ok(());
        }
        let j_ino = self.new.sb.journal_inum();
        if r32(&self.new.sb.raw, 0xE4) != 0 && j_ino == 0 {
            return Ok(());
        }
        let raw = self
            .new
            .read_raw_inode(self.sys, self.fd, self.dev_offset, j_ino)?;
        let j_iv = Inode::decode(&raw);
        let mut jblks = [0u32; 17];
        for i in 0..15 {
            jblks[i] = j_iv.block[i];
        }
        jblks[15] = (j_iv.size >> 32) as u32;
        jblks[16] = j_iv.size as u32;
        self.new.sb.set_jnl_blocks(&jblks);
        self.new.sb.set_jnl_backup_type(1);
        Ok(())
    }

    fn set_gdt_csum(&mut self) {
        if !self.new.has_gdt_csum() {
            return;
        }
        let ng = self.new.groups.len();
        let cpg = self.new.sb.clusters_per_group();
        let ipg = self.new.sb.inodes_per_group();
        for i in 0..ng {
            if self.new.groups[i].free_blocks_count == cpg && i != ng - 1 {
                self.new.groups[i].flags |= BG_BLOCK_UNINIT;
            }
            if self.new.groups[i].free_inodes_count == ipg {
                self.new.groups[i].flags |= BG_INODE_UNINIT;
                self.new.groups[i].itable_unused = ipg;
            } else {
                self.new.groups[i].flags &= !BG_INODE_UNINIT;
                let base_ino = 1 + (i as u64) * (ipg as u64);
                let last_off_plus1 = self
                    .new
                    .inode_map
                    .last_set_in_range(base_ino, ipg as u64)
                    .map(|u| (u - base_ino + 1) as u32)
                    .unwrap_or(0);
                self.new.groups[i].itable_unused = ipg - last_off_plus1;
            }
            self.new.groups[i].update_checksum(&self.new.sb, i as u32);
        }
    }

    fn write_bitmaps_and_flush(mut self) -> Result<u64, i32> {
        let bsize = self.new.sb.block_size();
        let cpg = self.new.sb.clusters_per_group() as usize;
        let ipg = self.new.sb.inodes_per_group() as usize;
        let cpg_bytes = cpg / 8;
        let ipg_bytes = ipg.div_ceil(8);
        let has_csum = self.new.has_gdt_csum();
        let has_mcsum = self.new.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let seed = self.new.sb.csum_seed();
        let ng = self.new.groups.len();
        let fdb_c = self.new.fdb_c();
        let mut block_buf = vec![0xFFu8; bsize];
        let mut inode_buf = vec![0xFFu8; bsize];

        for i in 0..ng {
            if !(has_csum && (self.new.groups[i].flags & BG_BLOCK_UNINIT) != 0) {
                block_buf.fill(0xFF);
                for byte in &mut block_buf[..cpg_bytes.min(bsize)] {
                    *byte = 0;
                }
                let base_c = fdb_c + (i as u64) * (cpg as u64);
                self.new.block_map.extract_slice(base_c, cpg, &mut block_buf);
                if i == ng - 1 {
                    let nbits = (self.new.group_blocks_count(i) >> self.new.cr_bits()) as usize;
                    if nbits > 0 {
                        set_bits_to_end(&mut block_buf, nbits);
                    }
                }
                if has_mcsum {
                    self.new.groups[i].block_bitmap_csum =
                        crc32c_le(seed, &block_buf[..cpg_bytes.min(bsize)]);
                }
                self.new.groups[i].update_checksum(&self.new.sb, i as u32);
                let bbm = self.new.groups[i].block_bitmap;
                if bbm != 0 && bbm < self.new.sb.blocks_count() {
                    self.new.write_blk(
                        self.sys,
                        self.fd,
                        self.dev_offset,
                        bbm,
                        &block_buf,
                        self.undo.as_deref_mut(),
                    )?;
                }
            }
            if !(has_csum && (self.new.groups[i].flags & BG_INODE_UNINIT) != 0) {
                inode_buf.fill(0xFF);
                for byte in &mut inode_buf[..ipg_bytes.min(bsize)] {
                    *byte = 0;
                }
                let base_ino = 1 + (i as u64) * (ipg as u64);
                self.new.inode_map.extract_slice(base_ino, ipg, &mut inode_buf);
                if has_mcsum {
                    self.new.groups[i].inode_bitmap_csum =
                        crc32c_le(seed, &inode_buf[..ipg_bytes.min(bsize)]);
                }
                self.new.groups[i].update_checksum(&self.new.sb, i as u32);
                let ibm = self.new.groups[i].inode_bitmap;
                if ibm != 0 && ibm < self.new.sb.blocks_count() {
                    self.new.write_blk(
                        self.sys,
                        self.fd,
                        self.dev_offset,
                        ibm,
                        &inode_buf,
                        self.undo.as_deref_mut(),
                    )?;
                }
            }
        }

        let st = self.new.sb.state() & !EXT2_ERROR_FS;
        self.new.sb.set_state(st);
        let final_blocks = self.new.sb.blocks_count();

        let mut fs = Ext2Fs {
            sys: self.sys,
            fd: self.fd,
            rw: true,
            dev_offset: self.dev_offset,
            sb: self.new.sb,
            groups: self.new.groups,
            dirty_sb: true,
            dirty_gdt: true,
            skip_gdt_csum_update: false,
            is_image_file: false,
            image_block_bmaps: None,
            image_inode_bmaps: None,
            undo: self.undo,
            bytes_written: 0,
            master_sb_only: false,
            mmp_cmp: None,
        };
        fs.flush()?;
        Ok(final_blocks)
    }
}

pub fn resize_fs(
    sys: &mut dyn Sys,
    fd: i32,
    new_blocks_opt: Option<u64>,
    minimum: bool,
) -> Result<u64, (i32, Vec<u8>)> {
    resize_fs_ext(sys, fd, new_blocks_opt, minimum, None, None)
}

pub fn resize_fs_ext(
    sys: &mut dyn Sys,
    fd: i32,
    new_blocks_opt: Option<u64>,
    minimum: bool,
    toggle_64bit: Option<bool>,
    undo: Option<&mut UndoRecorder>,
) -> Result<u64, (i32, Vec<u8>)> {
    let mut flags = 0u32;
    if let Some(true) = toggle_64bit {
        flags |= RSZ_FLAG_ENABLE_64BIT;
    } else if let Some(false) = toggle_64bit {
        flags |= RSZ_FLAG_DISABLE_64BIT;
    }
    let opts = ResizeOpts {
        flags,
        stride: None,
        undo,
        progress: None,
    };
    resize_fs_with_opts(sys, fd, new_blocks_opt, minimum, opts)
}

pub fn resize_fs_with_opts(
    sys: &mut dyn Sys,
    fd: i32,
    new_blocks_opt: Option<u64>,
    minimum: bool,
    mut opts: ResizeOpts<'_, '_>,
) -> Result<u64, (i32, Vec<u8>)> {
    let mut fs = Ext2Fs::open(sys, fd, true, None, None, 0)
        .map_err(|e| (e, b"Couldn't find valid filesystem superblock".to_vec()))?;
    if let Some(stride) = opts.stride {
        fs.sb.set_raid_stride(stride as u16);
    }
    let old_blocks = fs.sb.blocks_count();
    let target = if (opts.flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) != 0 {
        old_blocks
    } else if minimum {
        calculate_minimum_resize_size(&fs)
    } else {
        new_blocks_opt.unwrap_or(old_blocks)
    };
    if (opts.flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) == 0
        && adjust_new_size(&fs.sb, target) == old_blocks
    {
        return Ok(old_blocks);
    }

    let old_view = FsView::from_fs(&fs);
    let new_view = old_view.clone();
    drop(fs);

    let mut rfs = Resizer {
        sys,
        fd,
        dev_offset: 0,
        undo: opts.undo.take(),
        old: old_view,
        new: new_view,
        reserve_blocks: SparseBitmap::new(),
        move_blocks: SparseBitmap::new(),
        bmap: ExtentMap::new(),
        imap: ExtentMap::new(),
        dblist: Vec::new(),
        flags: opts.flags,
        needed_blocks: 0,
        alloc_state: 1,
        new_blk: 0,
        progress: opts.progress.take(),
    };

    rfs.load_initial_bitmaps()
        .map_err(|e| (e, b"Failed to read block/inode bitmaps".to_vec()))?;

    let err_st = rfs.old.sb.state() | EXT2_ERROR_FS;
    rfs.old.sb.set_state(err_st);
    let old_sb_copy = rfs.old.sb.clone();
    rfs.flush_master_sb(&old_sb_copy)
        .map_err(|e| (e, b"Failed to mark superblock".to_vec()))?;

    rfs.old.fix_uninit_block_bitmaps();
    rfs.new = rfs.old.clone();

    rfs.resize_group_descriptors(target)
        .map_err(|e| (e, b"Failed to resize group descriptors".to_vec()))?;
    rfs.move_bg_metadata()
        .map_err(|e| (e, b"Failed to move block group metadata".to_vec()))?;
    rfs.zero_high_bits_in_inodes()
        .map_err(|e| (e, b"Failed to update inode high bits".to_vec()))?;
    rfs.adjust_superblock(target)
        .map_err(|e| (e, b"Failed to adjust superblock".to_vec()))?;

    rfs.new.fix_uninit_block_bitmaps();
    if !rfs.new.groups.is_empty() {
        let last = rfs.new.groups.len() - 1;
        rfs.new.groups[last].flags &= !BG_BLOCK_UNINIT;
        rfs.new.groups[last].update_checksum(&rfs.new.sb, last as u32);
    }

    rfs.blocks_to_move()
        .map_err(|e| (e, b"Failed to plan block relocation".to_vec()))?;
    rfs.block_mover()
        .map_err(|e| (e, b"Failed to relocate blocks".to_vec()))?;
    rfs.inode_scan_and_fix()
        .map_err(|e| (e, b"Failed to scan and relocate inodes".to_vec()))?;
    rfs.inode_ref_fix()
        .map_err(|e| (e, b"Failed to update directory inode references".to_vec()))?;
    rfs.move_itables()
        .map_err(|e| (e, b"Failed to relocate inode tables".to_vec()))?;
    rfs.clear_sparse_super2_last_group();
    rfs.calculate_summary_stats();
    rfs.fix_resize_inode()
        .map_err(|e| (e, b"Failed to rebuild resize inode".to_vec()))?;
    rfs.fix_orphan_file_inode()
        .map_err(|e| (e, b"Failed to update orphan file checksums".to_vec()))?;
    rfs.fix_sb_journal_backup()
        .map_err(|e| (e, b"Failed to update journal superblock backup".to_vec()))?;
    rfs.set_gdt_csum();

    rfs.write_bitmaps_and_flush()
        .map_err(|e| (e, b"Failed to flush resized filesystem".to_vec()))
}

// ---- Info / Dump / Freefrag / MMP ----

pub fn format_features(sb: &SuperBlock) -> Vec<u8> {
    let mut list: Vec<&[u8]> = Vec::new();
    let c = sb.feature_compat();
    let i = sb.feature_incompat();
    let r = sb.feature_ro_compat();
    if (c & COMPAT_HAS_JOURNAL) != 0 { list.push(b"has_journal"); }
    if (c & COMPAT_EXT_ATTR) != 0 { list.push(b"ext_attr"); }
    if (c & COMPAT_RESIZE_INODE) != 0 { list.push(b"resize_inode"); }
    if (c & COMPAT_DIR_INDEX) != 0 { list.push(b"dir_index"); }
    if (i & INCOMPAT_FILETYPE) != 0 { list.push(b"filetype"); }
    if (i & INCOMPAT_META_BG) != 0 { list.push(b"meta_bg"); }
    if (i & INCOMPAT_EXTENTS) != 0 { list.push(b"extent"); }
    if (i & INCOMPAT_64BIT) != 0 { list.push(b"64bit"); }
    if (i & INCOMPAT_MMP) != 0 { list.push(b"mmp"); }
    if (i & INCOMPAT_FLEX_BG) != 0 { list.push(b"flex_bg"); }
    if (i & INCOMPAT_CSUM_SEED) != 0 { list.push(b"csum_seed"); }
    if (r & RO_COMPAT_SPARSE_SUPER) != 0 { list.push(b"sparse_super"); }
    if (r & RO_COMPAT_LARGE_FILE) != 0 { list.push(b"large_file"); }
    if (r & RO_COMPAT_HUGE_FILE) != 0 { list.push(b"huge_file"); }
    if (r & RO_COMPAT_GDT_CSUM) != 0 { list.push(b"uninit_bg"); }
    if (r & RO_COMPAT_DIR_NLINK) != 0 { list.push(b"dir_nlink"); }
    if (r & RO_COMPAT_EXTRA_ISIZE) != 0 { list.push(b"extra_isize"); }
    if (r & RO_COMPAT_METADATA_CSUM) != 0 { list.push(b"metadata_csum"); }
    if list.is_empty() {
        return b"(none)".to_vec();
    }
    let mut out = Vec::new();
    for (idx, item) in list.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(item);
    }
    out
}

pub fn dump_superblock_info(sb: &SuperBlock) -> Vec<u8> {
    let mut out = Vec::new();
    let vname = sb.volume_name();
    let lmp = sb.last_mounted();
    let uuid = format_uuid(&sb.uuid());
    let feats = format_features(sb);
    let state_s = if (sb.state() & EXT2_ERROR_FS) != 0 {
        "clean with errors"
    } else if (sb.state() & EXT2_VALID_FS) != 0 {
        "clean"
    } else {
        "not clean"
    };
    let err_s = match sb.errors() {
        EXT2_ERRORS_RO => "Remount read-only",
        EXT2_ERRORS_PANIC => "Panic",
        _ => "Continue",
    };
    out.extend_from_slice(b"Filesystem volume name:   ");
    if vname.is_empty() {
        out.extend_from_slice(b"<none>");
    } else {
        out.extend_from_slice(&vname);
    }
    out.extend_from_slice(b"\nLast mounted on:          ");
    if lmp.is_empty() {
        out.extend_from_slice(b"<not available>");
    } else {
        out.extend_from_slice(&lmp);
    }
    out.extend_from_slice(
        format!(
            "\nFilesystem UUID:          {}\n\
             Filesystem magic number:  0x{:04X}\n\
             Filesystem revision #:    {} (dynamic)\n\
             Filesystem features:      {}\n\
             Filesystem state:         {state_s}\n\
             Errors behavior:          {err_s}\n\
             Filesystem OS type:       Linux\n\
             Inode count:              {}\n\
             Block count:              {}\n\
             Reserved block count:     {}\n\
             Free blocks:              {}\n\
             Free inodes:              {}\n\
             First block:              {}\n\
             Block size:               {}\n\
             Fragment size:            {}\n\
             Group count:              {}\n\
             Blocks per group:         {}\n\
             Inodes per group:         {}\n\
             Inode blocks per group:   {}\n\
             Mount count:              {}\n\
             Maximum mount count:      {}\n\
             Last checked:             {}\n\
             Check interval:           {} ({} days)\n\
             First inode:              {}\n\
             Inode size:               {}\n\
             Journal inode:            {}\n",
            String_lossy(&uuid),
            sb.magic(),
            sb.rev_level(),
            String_lossy(&feats),
            sb.inodes_count(),
            sb.blocks_count(),
            sb.r_blocks_count(),
            sb.free_blocks_count(),
            sb.free_inodes_count(),
            sb.first_data_block(),
            sb.block_size(),
            sb.block_size(),
            sb.group_count(),
            sb.blocks_per_group(),
            sb.inodes_per_group(),
            sb.itable_blocks_per_group(),
            sb.mnt_count(),
            sb.max_mnt_count(),
            sb.lastcheck(),
            sb.checkinterval(),
            sb.checkinterval() / 86400,
            sb.first_ino(),
            sb.inode_size(),
            sb.journal_inum(),
        )
        .as_bytes(),
    );
    if sb.has_incompat(INCOMPAT_MMP) {
        out.extend_from_slice(format!("MMP block number:         {}\n", sb.mmp_block()).as_bytes());
    }
    out
}

pub fn dump_info(
    fs: &mut Ext2Fs<'_>,
    header_only: bool,
    table_csv: bool,
    hex_fmt: bool,
    bad_blocks_only: bool,
) -> Result<Vec<u8>, i32> {
    if bad_blocks_only {
        let mut out = Vec::new();
        if let Ok(bad_ino) = fs.read_inode(EXT2_BAD_INO) {
            if let Ok((exts, _)) = fs.collect_inode_blocks(&bad_ino) {
                for ex in exts {
                    for k in 0..ex.actual_len() as u64 {
                        out.extend_from_slice(format!("{}\n", ex.ee_start + k).as_bytes());
                    }
                }
            }
        }
        return Ok(out);
    }

    if table_csv {
        let mut out = Vec::new();
        let fdb = fs.sb.first_data_block() as u64;
        let bpg = fs.sb.blocks_per_group() as u64;
        let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
        for g in 0..fs.groups.len() {
            let first_blk = fdb + g as u64 * bpg;
            let sb_loc = if has_super_backup(g, sparse) {
                first_blk as i64
            } else {
                -1
            };
            let gd = &fs.groups[g];
            out.extend_from_slice(
                format!(
                    "{g}:{first_blk}:{sb_loc}:{}:{}:{}:{}:{}\n",
                    gd.block_bitmap,
                    gd.inode_bitmap,
                    gd.inode_table,
                    gd.free_blocks_count,
                    gd.free_inodes_count
                )
                .as_bytes(),
            );
        }
        return Ok(out);
    }

    let mut out = dump_superblock_info(&fs.sb);
    if header_only {
        return Ok(out);
    }
    out.push(b'\n');
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    let ipg = fs.sb.inodes_per_group();
    let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
    let gdt_blocks = fs.sb.gdt_blocks() as u64;
    let it_blocks = fs.sb.itable_blocks_per_group() as u64;

    for g in 0..fs.groups.len() {
        let g_start = fdb + g as u64 * bpg;
        let g_blocks = fs.group_blocks_count(g) as u64;
        let g_end = g_start + g_blocks - 1;
        let gd = fs.groups[g].clone();
        let fmt_blk = |b: u64| -> alloc::string::String {
            if hex_fmt {
                format!("0x{b:04x}")
            } else {
                format!("{b}")
            }
        };
        out.extend_from_slice(
            format!("Group {g}: (Blocks {}-{})\n", fmt_blk(g_start), fmt_blk(g_end)).as_bytes(),
        );
        if has_super_backup(g, sparse) {
            let kind = if g == 0 { "Primary" } else { "Backup" };
            let gdt_end = g_start + gdt_blocks;
            out.extend_from_slice(
                format!(
                    "  {kind} superblock at {}, Group descriptors at {}-{}\n",
                    fmt_blk(g_start),
                    fmt_blk(g_start + 1),
                    fmt_blk(gdt_end)
                )
                .as_bytes(),
            );
        }
        out.extend_from_slice(
            format!(
                "  Block bitmap at {}, Inode bitmap at {}\n\
                 "
                ,
                fmt_blk(gd.block_bitmap),
                fmt_blk(gd.inode_bitmap),
            )
            .as_bytes(),
        );
        out.extend_from_slice(
            format!(
                "  Inode table at {}-{} (+{})\n",
                fmt_blk(gd.inode_table),
                fmt_blk(gd.inode_table + it_blocks.saturating_sub(1)),
                gd.inode_table.saturating_sub(g_start)
            )
            .as_bytes(),
        );
        out.extend_from_slice(
            format!(
                "  {} free blocks, {} free inodes, {} directories\n",
                gd.free_blocks_count, gd.free_inodes_count, gd.used_dirs_count
            )
            .as_bytes(),
        );
        // Free block ranges
        if let Ok(bm) = fs.read_block_bitmap(g) {
            out.extend_from_slice(b"  Free blocks: ");
            let mut ranges = Vec::new();
            let mut i = 0usize;
            while i < g_blocks as usize {
                if !test_bit(&bm, i) {
                    let s = i;
                    while i + 1 < g_blocks as usize && !test_bit(&bm, i + 1) {
                        i += 1;
                    }
                    if s == i {
                        ranges.push(fmt_blk(g_start + s as u64));
                    } else {
                        ranges.push(format!("{}-{}", fmt_blk(g_start + s as u64), fmt_blk(g_start + i as u64)));
                    }
                }
                i += 1;
            }
            out.extend_from_slice(ranges.join(", ").as_bytes());
            out.push(b'\n');
        }
        let ino_base = g as u32 * ipg + 1;
        if let Ok(ibm) = fs.read_inode_bitmap(g) {
            out.extend_from_slice(b"  Free inodes: ");
            let mut ranges = Vec::new();
            let mut i = 0usize;
            while i < ipg as usize {
                if !test_bit(&ibm, i) {
                    let s = i;
                    while i + 1 < ipg as usize && !test_bit(&ibm, i + 1) {
                        i += 1;
                    }
                    if s == i {
                        ranges.push(format!("{}", ino_base + s as u32));
                    } else {
                        ranges.push(format!("{}-{}", ino_base + s as u32, ino_base + i as u32));
                    }
                }
                i += 1;
            }
            out.extend_from_slice(ranges.join(", ").as_bytes());
            out.push(b'\n');
        }
    }
    Ok(out)
}

pub fn freefrag_report(fs: &mut Ext2Fs<'_>, chunk_kb: Option<u64>) -> Result<Vec<u8>, i32> {
    let bsize = fs.block_size() as u64;
    let mut extents = Vec::<u64>::new();
    for g in 0..fs.groups.len() {
        let gb = fs.group_blocks_count(g);
        let bm = fs.read_block_bitmap(g)?;
        let mut i = 0usize;
        while i < gb {
            if !test_bit(&bm, i) {
                let s = i;
                while i < gb && !test_bit(&bm, i) {
                    i += 1;
                }
                extents.push((i - s) as u64);
            } else {
                i += 1;
            }
        }
    }
    let total_free: u64 = extents.iter().sum();
    let min_ext = extents.iter().copied().min().unwrap_or(0);
    let max_ext = extents.iter().copied().max().unwrap_or(0);
    let avg_ext = if extents.is_empty() { 0 } else { total_free / extents.len() as u64 };
    let mut out = format!(
        "Total blocks: {}\n\
         Free blocks: {} ({:.1}%)\n\n\
         Min. free extent: {} KB\n\
         Max. free extent: {} KB\n\
         Avg. free extent: {} KB\n\n\
         HISTOGRAM OF FREE EXTENT SIZES:\n",
        fs.sb.blocks_count(),
        total_free,
        if fs.sb.blocks_count() == 0 {
            0.0
        } else {
            (total_free as f64) * 100.0 / (fs.sb.blocks_count() as f64)
        },
        min_ext * bsize / 1024,
        max_ext * bsize / 1024,
        avg_ext * bsize / 1024,
    )
    .into_bytes();

    if let Some(ckb) = chunk_kb {
        let cblocks = (ckb * 1024 / bsize).max(1);
        let chunks: u64 = extents.iter().map(|&e| e / cblocks).sum();
        out.extend_from_slice(format!("Free chunks of {ckb}K: {chunks}\n").as_bytes());
    }
    out.extend_from_slice(b"Extent Size Range :  Free extents   Free Blocks  Percent\n");
    let mut lo = bsize / 1024;
    for _ in 0..16 {
        let hi = lo * 2;
        let mut cnt = 0u64;
        let mut blks = 0u64;
        for &e in &extents {
            let kb = e * bsize / 1024;
            if kb >= lo && kb < hi {
                cnt += 1;
                blks += e;
            }
        }
        if cnt > 0 {
            let pct = if total_free == 0 {
                0.0
            } else {
                (blks as f64) * 100.0 / (total_free as f64)
            };
            out.extend_from_slice(
                format!("{lo:4}K... {hi:4}K- : {cnt:12}  {blks:12}  {pct:6.2}%\n").as_bytes(),
            );
        }
        lo = hi;
    }
    Ok(out)
}

pub fn mmp_status_report(fs: &mut Ext2Fs<'_>, dump_only: bool) -> (i32, Vec<u8>) {
    if !fs.sb.has_incompat(INCOMPAT_MMP) || fs.sb.mmp_block() == 0 {
        return (0, b"MMP is not enabled on this filesystem\n".to_vec());
    }
    let bsize = fs.block_size();
    let mut buf = vec![0u8; bsize];
    if fs.read_block(fs.sb.mmp_block(), &mut buf).is_err() {
        return (8, b"Error reading MMP block\n".to_vec());
    }
    let magic = r32(&buf, 0);
    if magic != EXT4_MMP_MAGIC {
        return (1, b"Invalid MMP magic number\n".to_vec());
    }
    let seq = r32(&buf, 4);
    let time = r64(&buf, 8);
    let node_end = buf[16..80].iter().position(|&b| b == 0).unwrap_or(64);
    let bdev_end = buf[80..112].iter().position(|&b| b == 0).unwrap_or(32);
    let interval = r16(&buf, 112);
    let mut out = Vec::new();
    if dump_only {
        out.extend_from_slice(
            format!(
                "mmp_magic: 0x{magic:08x}\nmmp_seq: 0x{seq:08x}\nmmp_time: {time}\n\
                 mmp_nodename: {}\nmmp_bdevname: {}\nmmp_check_interval: {interval}\n",
                String_lossy(&buf[16..16 + node_end]),
                String_lossy(&buf[80..80 + bdev_end]),
            )
            .as_bytes(),
        );
        return (0, out);
    }
    if seq == EXT4_MMP_SEQ_CLEAN {
        out.extend_from_slice(b"MMP status: clean\n");
        (0, out)
    } else if seq == EXT4_MMP_SEQ_FSCK {
        out.extend_from_slice(b"MMP status: fsck in progress\n");
        (2, out)
    } else {
        out.extend_from_slice(b"MMP status: filesystem is active\n");
        (1, out)
    }
}

#[allow(non_snake_case)]
pub fn String_lossy(b: &[u8]) -> alloc::string::String {
    alloc::string::String::from_utf8_lossy(b).into_owned()
}
