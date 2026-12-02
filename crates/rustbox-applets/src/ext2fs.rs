// SPDX-License-Identifier: GPL-3.0-or-later

//! Safe `#![no_std]` ext2/ext3/ext4 on-disk filesystem image engine.
//!
//! Operates exclusively over raw byte slices (`&[u8]`) and `&mut dyn Sys` file descriptors
//! (`pread_fd` / `pwrite_fd` / `fstat_fd` / `ftruncate_fd` / `blkdev_get_size_bytes`).

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use rustbox_core::e2fs_magic::{ext2_block_size, ext2_group_count};
use rustbox_sys::{FileKind, Sys};

pub const EXT2_SUPER_MAGIC: u16 = 0xEF53;
pub const EXT3_EXT_MAGIC: u16 = 0xF30A;
pub const JBD2_MAGIC_NUMBER: u32 = 0xC03B_3998;
pub const JBD2_SUPERBLOCK_V2: u32 = 4;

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
pub const EXT2_JOURNAL_INO: u32 = 8;
pub const EXT2_GOOD_OLD_FIRST_INO: u32 = 11;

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

pub const RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub const RO_COMPAT_LARGE_FILE: u32 = 0x0002;
pub const RO_COMPAT_HUGE_FILE: u32 = 0x0008;
pub const RO_COMPAT_GDT_CSUM: u32 = 0x0010;
pub const RO_COMPAT_DIR_NLINK: u32 = 0x0020;
pub const RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
pub const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;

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

pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
pub const EXT4_INDEX_FL: u32 = 0x0000_1000;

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
    pub fn journal_inum(&self) -> u32 {
        r32(&self.raw, 0xE0)
    }
    pub fn set_journal_inum(&mut self, v: u32) {
        w32(&mut self.raw, 0xE0, v);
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
    pub fn mkfs_time(&self) -> u32 {
        r32(&self.raw, 0x108)
    }
    pub fn set_mkfs_time(&mut self, v: u32) {
        w32(&mut self.raw, 0x108, v);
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
    pub fn mmp_update_interval(&self) -> u16 {
        r16(&self.raw, 0x166)
    }
    pub fn mmp_block(&self) -> u64 {
        r64(&self.raw, 0x168)
    }
    pub fn set_mmp_block(&mut self, v: u64) {
        w64(&mut self.raw, 0x168, v);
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
    pub fn csum_seed(&self) -> u32 {
        if self.has_incompat(INCOMPAT_CSUM_SEED) {
            r32(&self.raw, 0x270)
        } else {
            crc32c_le(!0u32, &self.uuid())
        }
    }
    pub fn update_checksum(&mut self) {
        if self.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            let csum = crc32c_le(!0u32, &self.raw[..0x3FC]);
            w32(&mut self.raw, 0x3FC, csum);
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
        let sz = sb.desc_size().min(64);
        let mut tmp = [0u8; 64];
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
    pub crtime: u32,
    pub projid: u32,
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
        let file_acl = (r32(buf, 0x68) as u64) | ((r16(buf, 0x76) as u64) << 32);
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
            extra_isize: if buf.len() >= 0x82 { r16(buf, 0x80) } else { 0 },
            checksum: r16(buf, 0x7C) as u32,
            crtime: if buf.len() >= 0x94 { r32(buf, 0x90) } else { 0 },
            projid: if buf.len() >= 0xA0 { r32(buf, 0x9C) } else { 0 },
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
        w32(buf, 0x6C, (self.size >> 32) as u32);
        w16(buf, 0x74, (self.blocks_512 >> 32) as u16);
        w16(buf, 0x76, (self.file_acl >> 32) as u16);
        w16(buf, 0x78, (self.uid >> 16) as u16);
        w16(buf, 0x7A, (self.gid >> 16) as u16);
        if buf.len() >= 0x82 {
            let extra = if self.extra_isize > 0 {
                self.extra_isize
            } else {
                sb.want_extra_isize().max(32)
            };
            w16(buf, 0x80, extra);
        }
        if buf.len() >= 0x94 {
            w32(buf, 0x90, self.crtime);
        }
        if buf.len() >= 0xA0 {
            w32(buf, 0x9C, self.projid);
        }
        if sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            w16(buf, 0x7C, 0);
            if buf.len() >= 0x84 {
                w16(buf, 0x82, 0);
            }
            let mut crc = crc32c_le(sb.csum_seed(), &inum.to_le_bytes());
            crc = crc32c_le(crc, &self.generation.to_le_bytes());
            crc = crc32c_le(crc, buf);
            w16(buf, 0x7C, crc as u16);
            if buf.len() >= 0x84 {
                w16(buf, 0x82, (crc >> 16) as u16);
            }
        }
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

pub struct Ext2Fs<'a> {
    pub sys: &'a mut dyn Sys,
    pub fd: i32,
    pub rw: bool,
    pub dev_offset: u64,
    pub sb: SuperBlock,
    pub groups: Vec<GroupDesc>,
    pub dirty_sb: bool,
    pub dirty_gdt: bool,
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
        let sb_byte_off = match superblock_hint {
            Some(blk) => {
                let bsz = block_size_hint.unwrap_or(1024) as u64;
                dev_offset + blk * bsz
            }
            None => dev_offset + 1024,
        };
        pread_exact(sys, fd, &mut sb.raw, sb_byte_off)?;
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
        if sb.blocks_per_group() == 0 || sb.inodes_per_group() == 0 || sb.blocks_count() == 0 {
            return Err(22);
        }

        let gcount = sb.group_count();
        let desc_sz = sb.desc_size();
        let is_64 = sb.has_incompat(INCOMPAT_64BIT);
        let gdt_start_blk = match superblock_hint {
            Some(blk) => blk + 1,
            None => sb.first_data_block() as u64 + 1,
        };
        let gdt_bytes_len = gcount * desc_sz;
        let mut gdt_buf = vec![0u8; gdt_bytes_len];
        if !gdt_buf.is_empty() {
            pread_exact(sys, fd, &mut gdt_buf, dev_offset + gdt_start_blk * bsize as u64)?;
        }
        let mut groups = Vec::with_capacity(gcount);
        for g in 0..gcount {
            let off = g * desc_sz;
            groups.push(GroupDesc::decode(&gdt_buf[off..off + desc_sz], is_64));
        }

        Ok(Self {
            sys,
            fd,
            rw,
            dev_offset,
            sb,
            groups,
            dirty_sb: false,
            dirty_gdt: false,
        })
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

    pub fn write_block(&mut self, blk: u64, data: &[u8]) -> Result<(), i32> {
        if !self.rw {
            return Err(30);
        }
        let bsize = self.block_size();
        if data.len() < bsize {
            return Err(22);
        }
        pwrite_exact(
            self.sys,
            self.fd,
            &data[..bsize],
            self.dev_offset + blk * bsize as u64,
        )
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

    pub fn read_inode(&mut self, ino: u32) -> Result<Inode, i32> {
        let (g, off) = self.group_of_inode(ino).ok_or(2)?;
        let isize = self.sb.inode_size();
        let bsize = self.block_size();
        let itable_blk = self.groups[g].inode_table;
        let byte_off = self.dev_offset + itable_blk * bsize as u64 + (off * isize) as u64;
        let mut buf = vec![0u8; isize];
        pread_exact(self.sys, self.fd, &mut buf, byte_off)?;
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
        let byte_off = self.dev_offset + itable_blk * bsize as u64 + (off * isize) as u64;
        let mut buf = vec![0u8; isize];
        inode.encode(&mut buf, &self.sb, ino);
        pwrite_exact(self.sys, self.fd, &buf, byte_off)
    }

    fn update_bitmap_csum(&mut self, group: usize, is_inode: bool, bm: &[u8]) {
        if !self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            return;
        }
        let len = if is_inode {
            (self.sb.inodes_per_group() as usize).div_ceil(8)
        } else {
            (self.sb.blocks_per_group() as usize).div_ceil(8)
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
        let sparse = self.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
        if has_super_backup(group, sparse) {
            let meta = 1 + self.sb.gdt_blocks() + self.sb.reserved_gdt_blocks() as usize;
            for i in 0..meta.min(g_blocks) {
                set_bit(&mut bm, i);
            }
        }
        let meta_blks = [
            self.groups[group].block_bitmap,
            self.groups[group].inode_bitmap,
        ];
        for blk in meta_blks {
            if blk >= g_start && blk < g_start + g_blocks as u64 {
                set_bit(&mut bm, (blk - g_start) as usize);
            }
        }
        let it_start = self.groups[group].inode_table;
        let it_len = self.sb.itable_blocks_per_group() as u64;
        for i in 0..it_len {
            let blk = it_start + i;
            if blk >= g_start && blk < g_start + g_blocks as u64 {
                set_bit(&mut bm, (blk - g_start) as usize);
            }
        }
        for i in g_blocks..(bsize * 8) {
            set_bit(&mut bm, i);
        }
        self.groups[group].flags &= !BG_BLOCK_UNINIT;
        self.update_bitmap_csum(group, false, &bm);
        self.dirty_gdt = true;
        Ok(bm)
    }

    fn read_block_bitmap(&mut self, group: usize) -> Result<Vec<u8>, i32> {
        if (self.groups[group].flags & BG_BLOCK_UNINIT) != 0 {
            return self.init_uninit_block_bitmap(group);
        }
        let bsize = self.block_size();
        let mut bm = vec![0u8; bsize];
        let blk = self.groups[group].block_bitmap;
        self.read_block(blk, &mut bm)?;
        Ok(bm)
    }

    fn write_block_bitmap(&mut self, group: usize, bm: &[u8]) -> Result<(), i32> {
        let blk = self.groups[group].block_bitmap;
        self.write_block(blk, bm)?;
        self.update_bitmap_csum(group, false, bm);
        Ok(())
    }

    fn read_inode_bitmap(&mut self, group: usize) -> Result<Vec<u8>, i32> {
        let bsize = self.block_size();
        if (self.groups[group].flags & BG_INODE_UNINIT) != 0 {
            let mut bm = vec![0u8; bsize];
            let ipg = self.sb.inodes_per_group() as usize;
            for i in ipg..(bsize * 8) {
                set_bit(&mut bm, i);
            }
            return Ok(bm);
        }
        let mut bm = vec![0u8; bsize];
        let blk = self.groups[group].inode_bitmap;
        self.read_block(blk, &mut bm)?;
        Ok(bm)
    }

    fn write_inode_bitmap(&mut self, group: usize, bm: &[u8]) -> Result<(), i32> {
        self.groups[group].flags &= !BG_INODE_UNINIT;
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
        for offset in 0..ng {
            let g = (goal_group + offset) % ng;
            if self.groups[g].free_blocks_count == 0 {
                continue;
            }
            let mut bm = self.read_block_bitmap(g)?;
            let g_blocks = self.group_blocks_count(g);
            let g_start = self.group_first_block(g);
            for i in 0..g_blocks {
                if !test_bit(&bm, i) {
                    set_bit(&mut bm, i);
                    self.write_block_bitmap(g, &bm)?;
                    self.groups[g].free_blocks_count -= 1;
                    let total_free = self.sb.free_blocks_count().saturating_sub(1);
                    self.sb.set_free_blocks_count(total_free);
                    self.dirty_gdt = true;
                    self.dirty_sb = true;
                    let blk = g_start + i as u64;
                    self.zero_block(blk)?;
                    return Ok(blk);
                }
            }
        }
        Err(28) // ENOSPC
    }

    pub fn free_block(&mut self, blk: u64) -> Result<(), i32> {
        let Some(g) = self.group_of_block(blk) else {
            return Err(22);
        };
        let g_start = self.group_first_block(g);
        let idx = (blk - g_start) as usize;
        let mut bm = self.read_block_bitmap(g)?;
        if test_bit(&bm, idx) {
            clear_bit(&mut bm, idx);
            self.write_block_bitmap(g, &bm)?;
            self.groups[g].free_blocks_count += 1;
            let total_free = self.sb.free_blocks_count() + 1;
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
        let g_start = self.group_first_block(g);
        let idx = (blk - g_start) as usize;
        let mut bm = self.read_block_bitmap(g)?;
        let was = test_bit(&bm, idx);
        if allocate && !was {
            set_bit(&mut bm, idx);
            self.write_block_bitmap(g, &bm)?;
            self.groups[g].free_blocks_count = self.groups[g].free_blocks_count.saturating_sub(1);
            let tf = self.sb.free_blocks_count().saturating_sub(1);
            self.sb.set_free_blocks_count(tf);
            self.dirty_gdt = true;
            self.dirty_sb = true;
        } else if !allocate && was {
            clear_bit(&mut bm, idx);
            self.write_block_bitmap(g, &bm)?;
            self.groups[g].free_blocks_count += 1;
            let tf = self.sb.free_blocks_count() + 1;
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
        let g_start = self.group_first_block(g);
        let idx = (blk - g_start) as usize;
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
                self.groups[g].flags |= BG_INODE_ZEROED;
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
                    self.groups[g].itable_unused = 0;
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

    pub fn mark_inode(&mut self, ino: u32, allocate: bool) -> Result<(), i32> {
        let Some((g, off)) = self.group_of_inode(ino) else {
            return Err(2);
        };
        let mut bm = self.read_inode_bitmap(g)?;
        let was = test_bit(&bm, off);
        if allocate && !was {
            set_bit(&mut bm, off);
            self.write_inode_bitmap(g, &bm)?;
            self.groups[g].free_inodes_count = self.groups[g].free_inodes_count.saturating_sub(1);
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

    pub fn test_inode_used(&mut self, ino: u32) -> Result<bool, i32> {
        let Some((g, off)) = self.group_of_inode(ino) else {
            return Err(2);
        };
        let bm = self.read_inode_bitmap(g)?;
        Ok(test_bit(&bm, off))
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
        let is_64 = self.sb.has_incompat(INCOMPAT_64BIT);
        let gdt_blocks = self.sb.gdt_blocks();
        let sparse = self.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);

        let mut gdt_buf = vec![0u8; gdt_blocks * bsize];
        for (g, gd) in self.groups.iter_mut().enumerate() {
            gd.update_checksum(&self.sb, g as u32);
            let off = g * desc_sz;
            gd.encode(&mut gdt_buf[off..off + desc_sz], is_64);
        }

        // Write primary GDT
        let primary_gdt_blk = self.sb.first_data_block() as u64 + 1;
        for b in 0..gdt_blocks {
            self.write_block(primary_gdt_blk + b as u64, &gdt_buf[b * bsize..(b + 1) * bsize])?;
        }

        // Write primary superblock
        self.sb.set_block_group_nr(0);
        self.sb.update_checksum();
        pwrite_exact(self.sys, self.fd, &self.sb.raw, self.dev_offset + 1024)?;

        // Update backup superblocks and GDTs
        let ng = self.groups.len();
        for g in 1..ng {
            if has_super_backup(g, sparse) {
                let g_start = self.group_first_block(g);
                if g_start + 1 + gdt_blocks as u64 <= self.sb.blocks_count() {
                    let mut sb_copy = self.sb.clone();
                    sb_copy.set_block_group_nr(g as u16);
                    sb_copy.update_checksum();
                    let mut sb_blk = vec![0u8; bsize];
                    sb_blk[..1024].copy_from_slice(&sb_copy.raw);
                    self.write_block(g_start, &sb_blk)?;
                    for b in 0..gdt_blocks {
                        self.write_block(
                            g_start + 1 + b as u64,
                            &gdt_buf[b * bsize..(b + 1) * bsize],
                        )?;
                    }
                }
            }
        }
        self.dirty_sb = false;
        self.dirty_gdt = false;
        Ok(())
    }

    // ---- Block mapping (Direct/Indirect & Extents) ----

    pub fn inode_bmap(&mut self, inode: &Inode, lblk: u64) -> Result<u64, i32> {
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

    fn update_extent_block_csum(&self, blk: &mut [u8], ino: u32, ino_gen: u32) {
        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && blk.len() >= 16 {
            let tail_off = blk.len() - 4;
            let mut crc = crc32c_le(self.sb.csum_seed(), &ino.to_le_bytes());
            crc = crc32c_le(crc, &ino_gen.to_le_bytes());
            crc = crc32c_le(crc, &blk[..tail_off]);
            w32(blk, tail_off, crc);
        }
    }

    pub fn inode_alloc_block_at(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        lblk: u64,
        goal_group: usize,
    ) -> Result<u64, i32> {
        let pblk = self.alloc_block(goal_group)?;
        if let Err(e) = self.inode_map_block(ino, inode, lblk, pblk) {
            let _ = self.free_block(pblk);
            return Err(e);
        }
        Ok(pblk)
    }

    pub fn inode_map_block(
        &mut self,
        ino: u32,
        inode: &mut Inode,
        lblk: u64,
        pblk: u64,
    ) -> Result<(), i32> {
        let spb = (self.block_size() / 512) as u64;
        if inode.uses_extents() {
            let added = self.extent_insert(ino, inode, lblk as u32, pblk)?;
            inode.blocks_512 += (1 + added) * spb;
            return Ok(());
        }
        let bsize = self.block_size();
        let ptrs = (bsize / 4) as u64;
        let goal_g = self.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
        if lblk < 12 {
            if inode.block[lblk as usize] == 0 {
                inode.blocks_512 += spb;
            }
            inode.block[lblk as usize] = pblk as u32;
            return Ok(());
        }
        let mut rel = lblk - 12;
        if rel < ptrs {
            if inode.block[12] == 0 {
                let ind = self.alloc_block(goal_g)?;
                inode.block[12] = ind as u32;
                inode.blocks_512 += spb;
            }
            let ind = inode.block[12] as u64;
            let mut buf = vec![0u8; bsize];
            self.read_block(ind, &mut buf)?;
            if r32(&buf, rel as usize * 4) == 0 {
                inode.blocks_512 += spb;
            }
            w32(&mut buf, rel as usize * 4, pblk as u32);
            self.write_block(ind, &buf)?;
            return Ok(());
        }
        rel -= ptrs;
        if rel < ptrs * ptrs {
            if inode.block[13] == 0 {
                let dind = self.alloc_block(goal_g)?;
                inode.block[13] = dind as u32;
                inode.blocks_512 += spb;
            }
            let dind = inode.block[13] as u64;
            let mut dbuf = vec![0u8; bsize];
            self.read_block(dind, &mut dbuf)?;
            let idx1 = (rel / ptrs) as usize;
            let mut ind = r32(&dbuf, idx1 * 4) as u64;
            if ind == 0 {
                ind = self.alloc_block(goal_g)?;
                w32(&mut dbuf, idx1 * 4, ind as u32);
                self.write_block(dind, &dbuf)?;
                inode.blocks_512 += spb;
            }
            let mut ibuf = vec![0u8; bsize];
            self.read_block(ind, &mut ibuf)?;
            let idx2 = (rel % ptrs) as usize;
            if r32(&ibuf, idx2 * 4) == 0 {
                inode.blocks_512 += spb;
            }
            w32(&mut ibuf, idx2 * 4, pblk as u32);
            self.write_block(ind, &ibuf)?;
            return Ok(());
        }
        rel -= ptrs * ptrs;
        if rel < ptrs * ptrs * ptrs {
            if inode.block[14] == 0 {
                let tind = self.alloc_block(goal_g)?;
                inode.block[14] = tind as u32;
                inode.blocks_512 += spb;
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
                inode.blocks_512 += spb;
            }
            let rem = rel % (ptrs * ptrs);
            let idx1 = (rem / ptrs) as usize;
            let mut dbuf = vec![0u8; bsize];
            self.read_block(dind, &mut dbuf)?;
            let mut ind = r32(&dbuf, idx1 * 4) as u64;
            if ind == 0 {
                ind = self.alloc_block(goal_g)?;
                w32(&mut dbuf, idx1 * 4, ind as u32);
                self.write_block(dind, &dbuf)?;
                inode.blocks_512 += spb;
            }
            let idx2 = (rem % ptrs) as usize;
            let mut ibuf = vec![0u8; bsize];
            self.read_block(ind, &mut ibuf)?;
            if r32(&ibuf, idx2 * 4) == 0 {
                inode.blocks_512 += spb;
            }
            w32(&mut ibuf, idx2 * 4, pblk as u32);
            self.write_block(ind, &ibuf)?;
            return Ok(());
        }
        Err(27)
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
        if inode.file_acl != 0 {
            meta_blocks.push(inode.file_acl);
        }
        if inode.is_fast_symlink()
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

    pub fn free_inode_blocks(&mut self, inode: &mut Inode) -> Result<(), i32> {
        if inode.is_fast_symlink()
            || matches!(inode.mode & S_IFMT, S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
        {
            if inode.file_acl != 0 {
                let _ = self.free_block(inode.file_acl);
                inode.file_acl = 0;
            }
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
        inode.block = [0u32; 15];
        inode.blocks_512 = 0;
        inode.file_acl = 0;
        Ok(())
    }

    pub fn read_file_data(&mut self, ino: u32) -> Result<Vec<u8>, i32> {
        let inode = self.read_inode(ino)?;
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
        self.free_inode_blocks(&mut inode)?;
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
        let now = self.sys.clock_realtime_sec().unwrap_or(0) as u32;
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(ino, &inode)?;
        Ok(())
    }

    // ---- Directories & Paths ----

    fn update_dir_block_csum(&self, blk: &mut [u8], dir_ino: u32, dir_gen: u32) {
        if !self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) || blk.len() < 12 {
            return;
        }
        let tail = blk.len() - 12;
        if r32(blk, tail) == 0 && r16(blk, tail + 4) == 12 && r16(blk, tail + 6) == 0xDE00 {
            let mut crc = crc32c_le(self.sb.csum_seed(), &dir_ino.to_le_bytes());
            crc = crc32c_le(crc, &dir_gen.to_le_bytes());
            crc = crc32c_le(crc, &blk[..tail]);
            w32(blk, tail + 8, crc);
        }
    }

    pub fn dir_list(&mut self, dir_ino: u32) -> Result<Vec<DirEntry>, i32> {
        let inode = self.read_inode(dir_ino)?;
        if !inode.is_dir() {
            return Err(20); // ENOTDIR
        }
        let bsize = self.block_size();
        let nblks = (inode.size as usize).div_ceil(bsize);
        let mut out = Vec::new();
        let mut blk_buf = vec![0u8; bsize];
        let has_ft = self.sb.has_incompat(INCOMPAT_FILETYPE);
        for lblk in 0..nblks {
            let pblk = self.inode_bmap(&inode, lblk as u64)?;
            if pblk == 0 {
                continue;
            }
            self.read_block(pblk, &mut blk_buf)?;
            let mut off = 0usize;
            while off + 8 <= bsize {
                let rec_ino = r32(&blk_buf, off);
                let rec_len = r16(&blk_buf, off + 4) as usize;
                let name_len = blk_buf[off + 6] as usize;
                let file_type = if has_ft { blk_buf[off + 7] } else { 0 };
                if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > bsize {
                    break;
                }
                if rec_ino == 0 && rec_len == 12 && r16(&blk_buf, off + 6) == 0xDE00 {
                    break;
                }
                if rec_ino != 0 && name_len > 0 && off + 8 + name_len <= off + rec_len {
                    out.push(DirEntry {
                        inode: rec_ino,
                        file_type,
                        name: blk_buf[off + 8..off + 8 + name_len].to_vec(),
                    });
                }
                off += rec_len;
            }
        }
        Ok(out)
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
        let nblks = (dir_inode.size as usize).div_ceil(bsize);
        let mut blk_buf = vec![0u8; bsize];

        for lblk in 0..nblks {
            let pblk = self.inode_bmap(&dir_inode, lblk as u64)?;
            if pblk == 0 {
                continue;
            }
            self.read_block(pblk, &mut blk_buf)?;
            let mut off = 0usize;
            while off + 8 <= bsize {
                let rec_ino = r32(&blk_buf, off);
                let rec_len = r16(&blk_buf, off + 4) as usize;
                let name_len = blk_buf[off + 6] as usize;
                if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > bsize {
                    break;
                }
                if rec_ino == 0 && rec_len == 12 && r16(&blk_buf, off + 6) == 0xDE00 {
                    break;
                }
                if rec_ino == 0 && rec_len >= needed {
                    w32(&mut blk_buf, off, child_ino);
                    w16(&mut blk_buf, off + 4, rec_len as u16);
                    blk_buf[off + 6] = name.len() as u8;
                    blk_buf[off + 7] = ft;
                    blk_buf[off + 8..off + 8 + name.len()].copy_from_slice(name);
                    self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
                    self.write_block(pblk, &blk_buf)?;
                    return Ok(());
                }
                let actual = if rec_ino == 0 {
                    0
                } else {
                    (8 + name_len + 3) & !3
                };
                if rec_ino != 0 && rec_len >= actual + needed {
                    let rem = rec_len - actual;
                    w16(&mut blk_buf, off + 4, actual as u16);
                    let noff = off + actual;
                    w32(&mut blk_buf, noff, child_ino);
                    w16(&mut blk_buf, noff + 4, rem as u16);
                    blk_buf[noff + 6] = name.len() as u8;
                    blk_buf[noff + 7] = ft;
                    blk_buf[noff + 8..noff + 8 + name.len()].copy_from_slice(name);
                    self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
                    self.write_block(pblk, &blk_buf)?;
                    return Ok(());
                }
                off += rec_len;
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

    pub fn dir_remove_entry(&mut self, dir_ino: u32, name: &[u8]) -> Result<u32, i32> {
        if !self.rw {
            return Err(30);
        }
        let dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(20);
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
            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;
            while off + 8 <= bsize {
                let rec_ino = r32(&blk_buf, off);
                let rec_len = r16(&blk_buf, off + 4) as usize;
                let name_len = blk_buf[off + 6] as usize;
                if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > bsize {
                    break;
                }
                if rec_ino == 0 && rec_len == 12 && r16(&blk_buf, off + 6) == 0xDE00 {
                    break;
                }
                if rec_ino != 0
                    && off + 8 + name_len <= off + rec_len
                    && &blk_buf[off + 8..off + 8 + name_len] == name
                {
                    if let Some(poff) = prev_off {
                        let plen = r16(&blk_buf, poff + 4) as usize;
                        w16(&mut blk_buf, poff + 4, (plen + rec_len) as u16);
                    } else {
                        w32(&mut blk_buf, off, 0);
                    }
                    self.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
                    self.write_block(pblk, &blk_buf)?;
                    return Ok(rec_ino);
                }
                prev_off = Some(off);
                off += rec_len;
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
            generation: 1,
            ..Default::default()
        };
        if self.sb.has_incompat(INCOMPAT_EXTENTS) {
            inode.init_extent_root();
        }
        self.write_inode(ino, &inode)?;
        if !data.is_empty() {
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
        let mut inode = Inode {
            mode: S_IFDIR | (mode & 0o7777),
            uid,
            gid,
            size: bsize as u64,
            links_count: 2,
            atime: now,
            ctime: now,
            mtime: now,
            crtime: now,
            generation: 1,
            ..Default::default()
        };
        if self.sb.has_incompat(INCOMPAT_EXTENTS) {
            inode.init_extent_root();
        }
        let pblk = self.inode_alloc_block_at(ino, &mut inode, 0, goal_g)?;
        let dir_blk = self.init_dir_block_data(ino, parent_ino, inode.generation);
        self.write_block(pblk, &dir_blk)?;
        self.write_inode(ino, &inode)?;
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

    pub fn symlink_entry(
        &mut self,
        dir_ino: u32,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<u32, i32> {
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
            generation: 1,
            ..Default::default()
        };
        if target.len() <= 60 {
            inode.set_inline_bytes(target);
            self.write_inode(ino, &inode)?;
        } else {
            if self.sb.has_incompat(INCOMPAT_EXTENTS) {
                inode.init_extent_root();
            }
            self.write_inode(ino, &inode)?;
            self.write_file_data(ino, target)?;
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
            let (clear, name) = if let Some(rest) = tok.strip_prefix(b"^") {
                (true, rest)
            } else {
                (false, tok)
            };
            let set_or_clr = |word: &mut u32, bit: u32| {
                if clear {
                    *word &= !bit;
                } else {
                    *word |= bit;
                }
            };
            match name {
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
                b"csum_seed" => set_or_clr(incompat, INCOMPAT_CSUM_SEED),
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
                _ => return Err(name.to_vec()),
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
        for i in g_blocks..(bsize * 8) {
            set_bit(&mut bbm, i);
        }
        pwrite_exact(sys, fd, &bbm, groups[g].block_bitmap * bsize as u64)
            .map_err(|e| (e, b"Write block bitmap failed".to_vec()))?;

        let mut ibm = vec![0u8; bsize];
        for i in (ipg as usize)..(bsize * 8) {
            set_bit(&mut ibm, i);
        }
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

pub fn create_internal_journal(fs: &mut Ext2Fs<'_>, jblks: u32) -> Result<(), i32> {
    if jblks < 16 || fs.sb.free_blocks_count() <= jblks as u64 {
        return Err(28);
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
    let mut first_pblk = 0u64;
    for lblk in 0..jblks {
        let pblk = fs.inode_alloc_block_at(EXT2_JOURNAL_INO, &mut j_inode, lblk as u64, 0)?;
        if lblk == 0 {
            first_pblk = pblk;
        }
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
    let jincompat = if fs.sb.has_incompat(INCOMPAT_64BIT) { 2 } else { 0 };
    w32be(&mut jsb, 0x28, jincompat);
    w32be(&mut jsb, 0x2C, 0);
    let mut juuid = [0u8; 16];
    let _ = fs.sys.getrandom(&mut juuid);
    jsb[0x30..0x40].copy_from_slice(&juuid);
    w32be(&mut jsb, 0x40, 1); // s_nr_users
    let fsuuid = fs.sb.uuid();
    jsb[0x100..0x110].copy_from_slice(&fsuuid);
    fs.write_block(first_pblk, &jsb)?;
    fs.write_inode(EXT2_JOURNAL_INO, &j_inode)?;
    fs.mark_inode(EXT2_JOURNAL_INO, true)?;
    fs.sb.set_feature_compat(fs.sb.feature_compat() | COMPAT_HAS_JOURNAL);
    fs.sb.set_journal_inum(EXT2_JOURNAL_INO);
    fs.sb.raw[0xD0..0xE0].copy_from_slice(&juuid);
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
    pub superblock: Option<u64>,
    pub blocksize: Option<usize>,
}

#[derive(Clone, Default)]
pub struct FsckReport {
    pub exit_code: i32,
    pub log: Vec<u8>,
}

pub fn fsck_fs(sys: &mut dyn Sys, fd: i32, opts: &FsckOpts) -> Result<FsckReport, i32> {
    let rw = !opts.no;
    let mut fs = Ext2Fs::open(sys, fd, rw, opts.blocksize, opts.superblock, 0)?;
    let mut log = Vec::new();
    let fix = !opts.no && (opts.yes || opts.preen || !opts.no);
    let mut fixed = false;
    let mut uncorrected = false;

    macro_rules! note {
        ($msg:expr, $do_fix:expr $(,)?) => {{
            log.extend_from_slice($msg);
            log.push(b'\n');
            if $do_fix && fix {
                fixed = true;
            } else {
                uncorrected = true;
            }
        }};
    }

    let bsize = fs.block_size();
    let ng = fs.groups.len();
    let inodes_count = fs.sb.inodes_count() as usize;
    let blocks_count = fs.sb.blocks_count();
    let first_ino = fs.sb.first_ino();
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    let ipg = fs.sb.inodes_per_group() as usize;
    let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
    let gdt_blocks = fs.sb.gdt_blocks();
    let it_blocks = fs.sb.itable_blocks_per_group();

    let mut seen_blocks: Vec<Vec<u8>> = (0..ng)
        .map(|g| {
            let mut bm = vec![0u8; bsize];
            let gb = fs.group_blocks_count(g);
            for i in gb..(bsize * 8) {
                set_bit(&mut bm, i);
            }
            bm
        })
        .collect();
    let mut seen_inodes: Vec<Vec<u8>> = (0..ng)
        .map(|_| {
            let mut bm = vec![0u8; bsize];
            for i in ipg..(bsize * 8) {
                set_bit(&mut bm, i);
            }
            bm
        })
        .collect();

    // Mark group metadata blocks in seen_blocks
    for g in 0..ng {
        let g_start = fs.group_first_block(g);
        let g_blocks = fs.group_blocks_count(g);
        if has_super_backup(g, sparse) {
            let meta = 1 + gdt_blocks + fs.sb.reserved_gdt_blocks() as usize;
            for i in 0..meta.min(g_blocks) {
                set_bit(&mut seen_blocks[g], i);
            }
        }
        for &mblk in &[fs.groups[g].block_bitmap, fs.groups[g].inode_bitmap] {
            if mblk >= g_start && mblk < g_start + g_blocks as u64 {
                set_bit(&mut seen_blocks[g], (mblk - g_start) as usize);
            }
        }
        let it_start = fs.groups[g].inode_table;
        for i in 0..it_blocks {
            let blk = it_start + i as u64;
            if blk >= g_start && blk < g_start + g_blocks as u64 {
                set_bit(&mut seen_blocks[g], (blk - g_start) as usize);
            }
        }
    }

    // Mark reserved inodes 1..first_ino
    for ino in 1..first_ino {
        if let Some((g, off)) = fs.group_of_inode(ino) {
            if ino == EXT2_ROOT_INO || (ino == EXT2_JOURNAL_INO && fs.sb.has_compat(COMPAT_HAS_JOURNAL)) {
                set_bit(&mut seen_inodes[g], off);
            } else {
                // Non-root/journal reserved inodes are reserved in bitmap
                let disk_used = fs.test_inode_used(ino).unwrap_or(false);
                if disk_used {
                    set_bit(&mut seen_inodes[g], off);
                }
            }
        }
    }

    // Pass 1: Check inodes, blocks, and sizes
    if opts.verbose {
        log.extend_from_slice(b"Pass 1: Checking inodes, blocks, and sizes\n");
    }
    let mut active_inodes = vec![false; inodes_count + 1];
    let mut is_dir_inode = vec![false; inodes_count + 1];
    let mut actual_links = vec![0u16; inodes_count + 1];
    let mut dir_list_inos = Vec::new();
    let spb = (bsize / 512) as u64;

    for ino in 1..=inodes_count {
        let ino_u32 = ino as u32;
        let mut inode = fs.read_inode(ino_u32)?;
        if inode.mode == 0 || inode.dtime != 0 {
            continue;
        }
        let fmt = inode.mode & S_IFMT;
        let valid_fmt = matches!(
            fmt,
            S_IFREG | S_IFDIR | S_IFLNK | S_IFBLK | S_IFCHR | S_IFIFO | S_IFSOCK
        );
        if !valid_fmt {
            note!(
                format!("Inode {ino} has invalid mode 0{:o}. Clear", inode.mode).as_bytes(),
                true,
            );
            if fix {
                inode.mode = 0;
                inode.links_count = 0;
                inode.dtime = fs.sys.clock_realtime_sec().unwrap_or(1) as u32;
                fs.write_inode(ino_u32, &inode)?;
            }
            continue;
        }
        if let Some((g, off)) = fs.group_of_inode(ino_u32) {
            set_bit(&mut seen_inodes[g], off);
        }
        active_inodes[ino] = true;
        if inode.is_dir() {
            is_dir_inode[ino] = true;
            dir_list_inos.push(ino_u32);
        }

        if let Ok((exts, metas)) = fs.collect_inode_blocks(&inode) {
            let mut blk_cnt = 0u64;
            for ex in exts {
                let len = ex.actual_len() as u64;
                for k in 0..len {
                    let pblk = ex.ee_start + k;
                    if pblk < fdb || pblk >= blocks_count {
                        note!(
                            format!("Inode {ino} has illegal block {pblk}").as_bytes(),
                            false,
                        );
                        continue;
                    }
                    blk_cnt += 1;
                    let g = ((pblk - fdb) / bpg) as usize;
                    let idx = ((pblk - fdb) % bpg) as usize;
                    if test_bit(&seen_blocks[g], idx) {
                        note!(
                            format!("Duplicate or metadata block {pblk} in inode {ino}").as_bytes(),
                            false,
                        );
                    } else {
                        set_bit(&mut seen_blocks[g], idx);
                    }
                }
            }
            for m in metas {
                if m < fdb || m >= blocks_count {
                    note!(
                        format!("Inode {ino} has illegal metadata block {m}").as_bytes(),
                        false,
                    );
                    continue;
                }
                blk_cnt += 1;
                let g = ((m - fdb) / bpg) as usize;
                let idx = ((m - fdb) % bpg) as usize;
                set_bit(&mut seen_blocks[g], idx);
            }
            let expected_512 = blk_cnt * spb;
            if !inode.is_fast_symlink() && inode.blocks_512 != expected_512 {
                note!(
                    format!(
                        "Inode {ino}, i_blocks is {}, should be {expected_512}. Fix",
                        inode.blocks_512
                    )
                    .as_bytes(),
                    true,
                );
                if fix {
                    inode.blocks_512 = expected_512;
                    fs.write_inode(ino_u32, &inode)?;
                }
            }
        }
    }

    // Pass 2: Check directory structure
    if opts.verbose {
        log.extend_from_slice(b"Pass 2: Checking directory structure\n");
    }
    let mut parent_of = vec![0u32; inodes_count + 1];
    let has_ft = fs.sb.has_incompat(INCOMPAT_FILETYPE);
    for &dir_ino in &dir_list_inos {
        let dir_inode = fs.read_inode(dir_ino)?;
        let nblks = (dir_inode.size as usize).div_ceil(bsize);
        let mut blk_buf = vec![0u8; bsize];
        for lblk in 0..nblks {
            let pblk = fs.inode_bmap(&dir_inode, lblk as u64)?;
            if pblk == 0 {
                continue;
            }
            fs.read_block(pblk, &mut blk_buf)?;
            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;
            let mut dirty_blk = false;
            while off + 8 <= bsize {
                let rec_ino = r32(&blk_buf, off);
                let rec_len = r16(&blk_buf, off + 4) as usize;
                let name_len = blk_buf[off + 6] as usize;
                let ftype = blk_buf[off + 7];
                if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > bsize {
                    note!(
                        format!("Directory inode {dir_ino} has corrupt entry at offset {off}. Salvage")
                            .as_bytes(),
                        true,
                    );
                    if fix {
                        let rem = (bsize - off) as u16;
                        w32(&mut blk_buf, off, 0);
                        w16(&mut blk_buf, off + 4, rem);
                        dirty_blk = true;
                    }
                    break;
                }
                if rec_ino == 0 && rec_len == 12 && r16(&blk_buf, off + 6) == 0xDE00 {
                    break;
                }
                if rec_ino != 0 {
                    let valid_target = (rec_ino as usize) <= inodes_count
                        && active_inodes[rec_ino as usize]
                        && off + 8 + name_len <= off + rec_len;
                    if !valid_target {
                        note!(
                            format!("Entry in dir {dir_ino} has invalid/deleted inode {rec_ino}. Clear")
                                .as_bytes(),
                            true,
                        );
                        if fix {
                            if let Some(poff) = prev_off {
                                let plen = r16(&blk_buf, poff + 4) as usize;
                                w16(&mut blk_buf, poff + 4, (plen + rec_len) as u16);
                            } else {
                                w32(&mut blk_buf, off, 0);
                            }
                            dirty_blk = true;
                            off += rec_len;
                            continue;
                        }
                    } else {
                        let name = &blk_buf[off + 8..off + 8 + name_len];
                        if name == b"." {
                            if rec_ino != dir_ino {
                                note!(
                                    format!("'.' in dir {dir_ino} points to {rec_ino}. Fix")
                                        .as_bytes(),
                                    true,
                                );
                                if fix {
                                    w32(&mut blk_buf, off, dir_ino);
                                    dirty_blk = true;
                                }
                            }
                            actual_links[dir_ino as usize] =
                                actual_links[dir_ino as usize].saturating_add(1);
                        } else if name == b".." {
                            parent_of[dir_ino as usize] = rec_ino;
                            actual_links[rec_ino as usize] =
                                actual_links[rec_ino as usize].saturating_add(1);
                        } else {
                            if has_ft {
                                let target_inode = fs.read_inode(rec_ino)?;
                                let expected_ft = target_inode.dir_file_type();
                                if ftype != expected_ft {
                                    note!(
                                        format!("Entry in dir {dir_ino} has wrong filetype {ftype}. Fix")
                                            .as_bytes(),
                                        true,
                                    );
                                    if fix {
                                        blk_buf[off + 7] = expected_ft;
                                        dirty_blk = true;
                                    }
                                }
                            }
                            actual_links[rec_ino as usize] =
                                actual_links[rec_ino as usize].saturating_add(1);
                        }
                    }
                }
                prev_off = Some(off);
                off += rec_len;
            }
            if dirty_blk && fix {
                fs.update_dir_block_csum(&mut blk_buf, dir_ino, dir_inode.generation);
                fs.write_block(pblk, &blk_buf)?;
            }
        }
    }

    // Pass 3: Check directory connectivity
    if opts.verbose {
        log.extend_from_slice(b"Pass 3: Checking directory connectivity\n");
    }
    let mut reachable = vec![false; inodes_count + 1];
    let mut queue = Vec::new();
    if active_inodes[EXT2_ROOT_INO as usize] {
        reachable[EXT2_ROOT_INO as usize] = true;
        queue.push(EXT2_ROOT_INO);
    }
    let mut qhead = 0usize;
    while qhead < queue.len() {
        let d = queue[qhead];
        qhead += 1;
        if let Ok(ents) = fs.dir_list(d) {
            for e in ents {
                let idx = e.inode as usize;
                if idx <= inodes_count && active_inodes[idx] {
                    if is_dir_inode[idx] && !reachable[idx] {
                        reachable[idx] = true;
                        queue.push(e.inode);
                    } else {
                        reachable[idx] = true;
                    }
                }
            }
        }
    }

    // Attach unreachable active non-reserved inodes to /lost+found
    for ino in (first_ino as usize)..=inodes_count {
        if active_inodes[ino] && !reachable[ino] {
            note!(
                format!("Unconnected inode {ino}. Connect to /lost+found").as_bytes(),
                true,
            );
            if fix {
                let lpf_ino = match fs.dir_lookup(EXT2_ROOT_INO, b"lost+found")? {
                    Some(e) => e.inode,
                    None => fs.mkdir_entry(EXT2_ROOT_INO, b"lost+found", 0o700, 0, 0)?,
                };
                let target = fs.read_inode(ino as u32)?;
                let name = format!("#{ino}").into_bytes();
                let _ = fs.dir_add_entry(lpf_ino, &name, ino as u32, target.dir_file_type());
                actual_links[ino] = actual_links[ino].saturating_add(1);
                if target.is_dir() {
                    actual_links[lpf_ino as usize] =
                        actual_links[lpf_ino as usize].saturating_add(1);
                }
            }
        }
    }

    // Pass 4: Check reference counts
    if opts.verbose {
        log.extend_from_slice(b"Pass 4: Checking reference counts\n");
    }
    if active_inodes[EXT2_JOURNAL_INO as usize] && actual_links[EXT2_JOURNAL_INO as usize] == 0 {
        actual_links[EXT2_JOURNAL_INO as usize] = 1;
    }
    for ino in 1..=inodes_count {
        if !active_inodes[ino] {
            continue;
        }
        if (ino as u32) < first_ino && ino != EXT2_ROOT_INO as usize && ino != EXT2_JOURNAL_INO as usize {
            continue;
        }
        let mut inode = fs.read_inode(ino as u32)?;
        if inode.links_count != actual_links[ino] {
            note!(
                format!(
                    "Inode {ino} ref count is {}, should be {}. Fix",
                    inode.links_count, actual_links[ino]
                )
                .as_bytes(),
                true,
            );
            if fix {
                inode.links_count = actual_links[ino];
                fs.write_inode(ino as u32, &inode)?;
            }
        }
    }

    // Pass 5: Check group summary information
    if opts.verbose {
        log.extend_from_slice(b"Pass 5: Checking group summary information\n");
    }
    let mut total_free_blocks = 0u64;
    let mut total_free_inodes = 0u32;
    for g in 0..ng {
        let g_blocks = fs.group_blocks_count(g);
        let free_b = (0..g_blocks)
            .filter(|&i| !test_bit(&seen_blocks[g], i))
            .count() as u32;
        let free_i = (0..ipg)
            .filter(|&i| !test_bit(&seen_inodes[g], i))
            .count() as u32;
        let used_dirs = (0..ipg)
            .filter(|&i| {
                let ino = g * ipg + i + 1;
                ino <= inodes_count && is_dir_inode[ino]
            })
            .count() as u32;
        total_free_blocks += free_b as u64;
        total_free_inodes += free_i;

        let disk_bbm = fs.read_block_bitmap(g)?;
        let bbm_diff = (0..g_blocks).any(|i| test_bit(&disk_bbm, i) != test_bit(&seen_blocks[g], i));
        if bbm_diff {
            note!(
                format!("Block bitmap differences in group {g}. Fix").as_bytes(),
                true,
            );
            if fix {
                fs.write_block_bitmap(g, &seen_blocks[g])?;
            }
        }

        let disk_ibm = fs.read_inode_bitmap(g)?;
        let ibm_diff = (0..ipg).any(|i| test_bit(&disk_ibm, i) != test_bit(&seen_inodes[g], i));
        if ibm_diff {
            note!(
                format!("Inode bitmap differences in group {g}. Fix").as_bytes(),
                true,
            );
            if fix {
                fs.write_inode_bitmap(g, &seen_inodes[g])?;
            }
        }

        if fs.groups[g].free_blocks_count != free_b {
            note!(
                format!(
                    "Free blocks count wrong for group #{g} ({}, counted={free_b}). Fix",
                    fs.groups[g].free_blocks_count
                )
                .as_bytes(),
                true,
            );
            if fix {
                fs.groups[g].free_blocks_count = free_b;
                fs.dirty_gdt = true;
            }
        }
        if fs.groups[g].free_inodes_count != free_i {
            note!(
                format!(
                    "Free inodes count wrong for group #{g} ({}, counted={free_i}). Fix",
                    fs.groups[g].free_inodes_count
                )
                .as_bytes(),
                true,
            );
            if fix {
                fs.groups[g].free_inodes_count = free_i;
                fs.dirty_gdt = true;
            }
        }
        if fs.groups[g].used_dirs_count != used_dirs {
            note!(
                format!(
                    "Directories count wrong for group #{g} ({}, counted={used_dirs}). Fix",
                    fs.groups[g].used_dirs_count
                )
                .as_bytes(),
                true,
            );
            if fix {
                fs.groups[g].used_dirs_count = used_dirs;
                fs.dirty_gdt = true;
            }
        }
    }

    if fs.sb.free_blocks_count() != total_free_blocks {
        note!(
            format!(
                "Free blocks count wrong ({}, counted={total_free_blocks}). Fix",
                fs.sb.free_blocks_count()
            )
            .as_bytes(),
            true,
        );
        if fix {
            fs.sb.set_free_blocks_count(total_free_blocks);
            fs.dirty_sb = true;
        }
    }
    if fs.sb.free_inodes_count() != total_free_inodes {
        note!(
            format!(
                "Free inodes count wrong ({}, counted={total_free_inodes}). Fix",
                fs.sb.free_inodes_count()
            )
            .as_bytes(),
            true,
        );
        if fix {
            fs.sb.set_free_inodes_count(total_free_inodes);
            fs.dirty_sb = true;
        }
    }
    if (fs.sb.state() & EXT2_VALID_FS) == 0 || (fs.sb.state() & EXT2_ERROR_FS) != 0 {
        note!(b"Filesystem state not clean. Fix", true);
        if fix {
            fs.sb.set_state(EXT2_VALID_FS);
            fs.dirty_sb = true;
        }
    }

    if fix && (fixed || fs.dirty_sb || fs.dirty_gdt) {
        let now = fs.sys.clock_realtime_sec().unwrap_or(0) as u32;
        fs.sb.set_lastcheck(now);
        fs.sb.set_state(EXT2_VALID_FS);
        fs.dirty_sb = true;
        fs.flush()?;
    }

    let used_inos = (inodes_count as u32).saturating_sub(total_free_inodes);
    let used_blks = blocks_count.saturating_sub(total_free_blocks);
    log.extend_from_slice(
        format!(
            "{}: {used_inos}/{inodes_count} files, {used_blks}/{blocks_count} blocks\n",
            if uncorrected {
                "ERRORS FOUND"
            } else if fixed {
                "FILE SYSTEM WAS MODIFIED"
            } else {
                "clean"
            }
        )
        .as_bytes(),
    );

    let exit_code = if uncorrected {
        4
    } else if fixed {
        1
    } else {
        0
    };
    Ok(FsckReport { exit_code, log })
}

// ---- Resizing (grow & shrink & minimum size) ----

pub fn estimate_min_blocks(fs: &mut Ext2Fs<'_>) -> Result<u64, i32> {
    let used_blocks = fs.sb.blocks_count().saturating_sub(fs.sb.free_blocks_count());
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    // Find highest active inode group
    let inodes_count = fs.sb.inodes_count();
    let mut highest_ino_g = 0usize;
    for ino in 1..=inodes_count {
        if fs.test_inode_used(ino).unwrap_or(false) {
            if let Some((g, _)) = fs.group_of_inode(ino) {
                highest_ino_g = highest_ino_g.max(g);
            }
        }
    }
    let min_for_data = fdb + used_blocks + 16;
    let min_for_ino_group = if highest_ino_g == 0 {
        fdb + fs.groups[0].inode_table + fs.sb.itable_blocks_per_group() as u64 + 8
    } else {
        fdb + (highest_ino_g as u64) * bpg + fs.sb.itable_blocks_per_group() as u64 + 16
    };
    Ok(min_for_data.max(min_for_ino_group).min(fs.sb.blocks_count()))
}

pub fn resize_fs(
    sys: &mut dyn Sys,
    fd: i32,
    new_blocks_opt: Option<u64>,
    minimum: bool,
) -> Result<u64, (i32, Vec<u8>)> {
    let mut fs = Ext2Fs::open(sys, fd, true, None, None, 0)
        .map_err(|e| (e, b"Couldn't find valid filesystem superblock".to_vec()))?;
    let old_blocks = fs.sb.blocks_count();
    let new_blocks = if minimum {
        estimate_min_blocks(&mut fs).map_err(|e| (e, b"Failed to estimate minimum size".to_vec()))?
    } else {
        new_blocks_opt.unwrap_or(old_blocks)
    };
    if new_blocks == old_blocks {
        return Ok(old_blocks);
    }

    let bsize = fs.block_size();
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    let ipg = fs.sb.inodes_per_group();
    let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
    let gdt_blocks = fs.sb.gdt_blocks();
    let it_blocks = fs.sb.itable_blocks_per_group();

    if new_blocks > old_blocks {
        let new_bytes = new_blocks * bsize as u64;
        let cur_bytes = device_size_bytes(fs.sys, fs.fd).unwrap_or(0);
        if cur_bytes < new_bytes {
            fs.sys
                .ftruncate_fd(fs.fd, new_bytes as i64)
                .map_err(|e| (e, b"Failed to extend filesystem image".to_vec()))?;
        }
        let new_gcount = ext2_group_count(new_blocks as usize, fdb as usize, bpg as usize);
        let max_descs_in_gdt = (gdt_blocks * bsize) / fs.sb.desc_size();
        if new_gcount > max_descs_in_gdt {
            return Err((
                28,
                b"Growing beyond current GDT block span requires reserved GDT blocks".to_vec(),
            ));
        }

        let old_gcount = fs.groups.len();
        // Expand last existing group if it was partial
        if old_gcount > 0 {
            let last = old_gcount - 1;
            let old_gb = fs.group_blocks_count(last);
            fs.sb.set_blocks_count(new_blocks);
            let new_gb = fs.group_blocks_count(last);
            if new_gb > old_gb {
                let mut bm = fs
                    .read_block_bitmap(last)
                    .map_err(|e| (e, b"Read bitmap failed".to_vec()))?;
                for i in old_gb..new_gb {
                    clear_bit(&mut bm, i);
                }
                fs.write_block_bitmap(last, &bm)
                    .map_err(|e| (e, b"Write bitmap failed".to_vec()))?;
                let added = (new_gb - old_gb) as u32;
                fs.groups[last].free_blocks_count += added;
                let tf = fs.sb.free_blocks_count() + added as u64;
                fs.sb.set_free_blocks_count(tf);
            }
        } else {
            fs.sb.set_blocks_count(new_blocks);
        }

        let zeros = vec![0u8; bsize];
        for g in old_gcount..new_gcount {
            let g_start = fdb + g as u64 * bpg;
            let g_blocks = (new_blocks - g_start).min(bpg) as usize;
            let has_sb = has_super_backup(g, sparse);
            let sb_gdt = if has_sb { 1 + gdt_blocks } else { 0 };
            let bbm_blk = g_start + sb_gdt as u64;
            let ibm_blk = bbm_blk + 1;
            let it_blk = ibm_blk + 1;
            let used = sb_gdt + 2 + it_blocks;
            if used >= g_blocks {
                return Err((28, b"New trailing block group too small".to_vec()));
            }
            let mut bbm = vec![0u8; bsize];
            for i in 0..used {
                set_bit(&mut bbm, i);
            }
            for i in g_blocks..(bsize * 8) {
                set_bit(&mut bbm, i);
            }
            fs.write_block(bbm_blk, &bbm)
                .map_err(|e| (e, b"Write new group bitmap failed".to_vec()))?;
            let mut ibm = vec![0u8; bsize];
            for i in (ipg as usize)..(bsize * 8) {
                set_bit(&mut ibm, i);
            }
            fs.write_block(ibm_blk, &ibm)
                .map_err(|e| (e, b"Write new group inode bitmap failed".to_vec()))?;
            for t in 0..it_blocks {
                fs.write_block(it_blk + t as u64, &zeros)
                    .map_err(|e| (e, b"Zero new group inode table failed".to_vec()))?;
            }
            let free_b = (g_blocks - used) as u32;
            fs.groups.push(GroupDesc {
                block_bitmap: bbm_blk,
                inode_bitmap: ibm_blk,
                inode_table: it_blk,
                free_blocks_count: free_b,
                free_inodes_count: ipg,
                used_dirs_count: 0,
                flags: BG_INODE_ZEROED,
                ..Default::default()
            });
            let tfb = fs.sb.free_blocks_count() + free_b as u64;
            let tfi = fs.sb.free_inodes_count() + ipg;
            fs.sb.set_free_blocks_count(tfb);
            fs.sb.set_free_inodes_count(tfi);
        }
        fs.sb.set_inodes_count(ipg * new_gcount as u32);
        fs.dirty_sb = true;
        fs.dirty_gdt = true;
        fs.flush().map_err(|e| (e, b"Flush failed".to_vec()))?;
        return Ok(new_blocks);
    }

    // Shrink
    let min_b = estimate_min_blocks(&mut fs).map_err(|e| (e, b"Min size failed".to_vec()))?;
    if new_blocks < min_b {
        return Err((
            28,
            format!("New size smaller than minimum ({min_b} blocks)").into_bytes(),
        ));
    }
    let new_gcount = ext2_group_count(new_blocks as usize, fdb as usize, bpg as usize);
    let inodes_count = fs.sb.inodes_count();

    // Relocate any blocks >= new_blocks used by active inodes
    for ino in 1..=inodes_count {
        if !fs.test_inode_used(ino).unwrap_or(false) {
            continue;
        }
        let mut inode = fs
            .read_inode(ino)
            .map_err(|e| (e, b"Read inode failed".to_vec()))?;
        if inode.mode == 0 || inode.is_fast_symlink() {
            continue;
        }
        let (exts, metas) = fs
            .collect_inode_blocks(&inode)
            .map_err(|e| (e, b"Collect blocks failed".to_vec()))?;
        let needs_move = exts.iter().any(|e| e.ee_start + e.actual_len() as u64 > new_blocks)
            || metas.iter().any(|&m| m >= new_blocks);
        if !needs_move {
            continue;
        }
        // Read data, free old blocks, re-write using blocks < new_blocks
        let data = fs
            .read_file_data(ino)
            .map_err(|e| (e, b"Read data for relocation failed".to_vec()))?;
        fs.free_inode_blocks(&mut inode)
            .map_err(|e| (e, b"Free old blocks failed".to_vec()))?;
        if fs.sb.has_incompat(INCOMPAT_EXTENTS) {
            inode.init_extent_root();
        }
        let nblks = (inode.size as usize).div_ceil(bsize);
        let mut blk_buf = vec![0u8; bsize];
        for lblk in 0..nblks {
            let start = lblk * bsize;
            let end = (start + bsize).min(data.len());
            let chunk = &data[start..end];
            if chunk.iter().all(|&b| b == 0) {
                continue;
            }
            let pblk = alloc_block_below(&mut fs, new_blocks)
                .map_err(|e| (e, b"Out of space relocating blocks".to_vec()))?;
            fs.inode_map_block(ino, &mut inode, lblk as u64, pblk)
                .map_err(|e| (e, b"Map relocated block failed".to_vec()))?;
            blk_buf.fill(0);
            blk_buf[..chunk.len()].copy_from_slice(chunk);
            fs.write_block(pblk, &blk_buf)
                .map_err(|e| (e, b"Write relocated block failed".to_vec()))?;
        }
        fs.write_inode(ino, &inode)
            .map_err(|e| (e, b"Write relocated inode failed".to_vec()))?;
    }

    // Update group list & last group bitmap padding
    while fs.groups.len() > new_gcount {
        let g = fs.groups.pop().unwrap();
        let tfb = fs.sb.free_blocks_count().saturating_sub(g.free_blocks_count as u64);
        let tfi = fs.sb.free_inodes_count().saturating_sub(g.free_inodes_count);
        fs.sb.set_free_blocks_count(tfb);
        fs.sb.set_free_inodes_count(tfi);
    }
    fs.sb.set_blocks_count(new_blocks);
    fs.sb.set_inodes_count(ipg * new_gcount as u32);
    if !fs.groups.is_empty() {
        let last = fs.groups.len() - 1;
        let gb = fs.group_blocks_count(last);
        let mut bm = fs
            .read_block_bitmap(last)
            .map_err(|e| (e, b"Read last bitmap failed".to_vec()))?;
        for i in gb..(bsize * 8) {
            set_bit(&mut bm, i);
        }
        fs.write_block_bitmap(last, &bm)
            .map_err(|e| (e, b"Write last bitmap failed".to_vec()))?;
        let counted_free = (0..gb).filter(|&i| !test_bit(&bm, i)).count() as u32;
        let diff = fs.groups[last].free_blocks_count as i64 - counted_free as i64;
        fs.groups[last].free_blocks_count = counted_free;
        let tfb = (fs.sb.free_blocks_count() as i64 - diff).max(0) as u64;
        fs.sb.set_free_blocks_count(tfb);
    }
    fs.dirty_sb = true;
    fs.dirty_gdt = true;
    fs.flush().map_err(|e| (e, b"Flush failed".to_vec()))?;
    let _ = fs.sys.ftruncate_fd(fs.fd, (new_blocks * bsize as u64) as i64);
    Ok(new_blocks)
}

fn alloc_block_below(fs: &mut Ext2Fs<'_>, limit: u64) -> Result<u64, i32> {
    let ng = fs.groups.len();
    for g in 0..ng {
        if fs.groups[g].free_blocks_count == 0 {
            continue;
        }
        let g_start = fs.group_first_block(g);
        if g_start >= limit {
            break;
        }
        let g_blocks = fs.group_blocks_count(g).min((limit - g_start) as usize);
        let mut bm = fs.read_block_bitmap(g)?;
        for i in 0..g_blocks {
            if !test_bit(&bm, i) {
                set_bit(&mut bm, i);
                fs.write_block_bitmap(g, &bm)?;
                fs.groups[g].free_blocks_count -= 1;
                let tf = fs.sb.free_blocks_count().saturating_sub(1);
                fs.sb.set_free_blocks_count(tf);
                fs.dirty_gdt = true;
                fs.dirty_sb = true;
                return Ok(g_start + i as u64);
            }
        }
    }
    Err(28)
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
