// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::blkid_probe::{
    format_gpt_guid_upper, gpt_part_type_guid_by_seq, gpt_part_type_name, parse_gpt_guid,
    probe_partition_table, probe_superblocks, resolve_gpt_part_type_guid,
};
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::digest::crc32b_ieee;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, parse_ul_size_or_err, scols_column_width, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};
use crate::sfdisk::{dos_type_name, fdisk_partname};

const SPECS: [OptSpec<'static>; 21] = [
    OptSpec { long: "sector-size", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "protect-boot", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
    OptSpec { long: "compatibility", short: Some(b'c'), arg_kind: OptArgKind::Optional, val: b'c' as i32 },
    OptSpec { long: "color", short: Some(b'L'), arg_kind: OptArgKind::Optional, val: b'L' as i32 },
    OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "list-details", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "noauto-pt", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "type", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "units", short: Some(b'u'), arg_kind: OptArgKind::Optional, val: b'u' as i32 },
    OptSpec { long: "getsz", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "bytes", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "lock", short: None, arg_kind: OptArgKind::Optional, val: 257 },
    OptSpec { long: "wipe", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "wipe-partitions", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
    OptSpec { long: "cylinders", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "heads", short: Some(b'H'), arg_kind: OptArgKind::Required, val: b'H' as i32 },
    OptSpec { long: "sectors", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

const BSD_DISKMAGIC: u32 = 0x8256_4557;
const BSD_BBSIZE: usize = 8192;
const BSD_SBSIZE: usize = 8192;
const BSD_D_DOSPART: u32 = 0x20;
const BSD_MAXPARTITIONS: usize = 16;

const SUN_LABEL_MAGIC: u16 = 0xDABE;
const SUN_VTOC_SANITY: u32 = 0x600D_DEEE;
const SUN_VTOC_VERSION: u32 = 1;
const SUN_MAXPARTITIONS: usize = 8;
const SUN_FLAG_UNMNT: u16 = 0x01;
const SUN_FLAG_RONLY: u16 = 0x10;
const SUN_TAG_WHOLEDISK: u16 = 0x05;
const SUN_TAG_LINUX_SWAP: u16 = 0x82;
const SUN_TAG_LINUX_NATIVE: u16 = 0x83;

const GPT_DEFAULT_TYPE: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
const GPT_HEADER_SIG: &[u8; 8] = b"EFI PART";

const BSD_FSTYPES: &[(u8, &str)] = &[
    (0x00, "unused"),
    (0x01, "swap"),
    (0x02, "Version 6"),
    (0x03, "Version 7"),
    (0x04, "System V"),
    (0x05, "4.1BSD"),
    (0x06, "Eighth Edition"),
    (0x07, "4.2BSD"),
    (0x08, "MS-DOS"),
    (0x09, "4.4LFS"),
    (0x0a, "unknown"),
    (0x0b, "HPFS"),
    (0x0c, "ISO-9660"),
    (0x0d, "boot"),
    (0x0e, "ADOS"),
    (0x0f, "HFS"),
    (0x10, "AdvFS"),
];

const SUN_PARTTYPES: &[(u16, &str)] = &[
    (0x00, "Unassigned"),
    (0x01, "Boot"),
    (0x02, "SunOS root"),
    (0x03, "SunOS swap"),
    (0x04, "SunOS usr"),
    (0x05, "Whole disk"),
    (0x06, "SunOS stand"),
    (0x07, "SunOS var"),
    (0x08, "SunOS home"),
    (0x09, "SunOS alt sectors"),
    (0x0a, "SunOS cachefs"),
    (0x0b, "SunOS reserved"),
    (0x82, "Linux swap"),
    (0x83, "Linux native"),
    (0x8e, "Linux LVM"),
    (0xfd, "Linux raid autodetect"),
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] <disk>         change partition table\n {p} [options] -l [<disk>...] list partition table(s)\n\nDisplay or manipulate a disk partition table.\n\nOptions:\n -b, --sector-size <size>      physical and logical sector size\n -B, --protect-boot            don't erase bootbits when creating a new label\n -c, --compatibility[=<mode>]  mode is 'dos' or 'nondos' (default)\n -L, --color[=<when>]          colorize output (auto, always or never)\n                                 colors are enabled by default\n -l, --list                    display partitions and exit\n -x, --list-details            like --list but with more details\n -n, --noauto-pt               don't create default partition table on empty devices\n -o, --output <list>           output columns\n -t, --type <type>             recognize specified partition table type only\n -u, --units[=<unit>]          display units: 'cylinders' or 'sectors' (default)\n -s, --getsz                   display device size in 512-byte sectors [DEPRECATED]\n     --bytes                   print SIZE in bytes rather than in human readable format\n     --lock[=<mode>]           use exclusive device lock (yes, no or nonblock)\n -w, --wipe <mode>             wipe signatures (auto, always or never)\n -W, --wipe-partitions <mode>  wipe signatures from new partitions (auto, always or never)\n\n -C, --cylinders <number>      specify the number of cylinders\n -H, --heads <number>          specify the number of heads\n -S, --sectors <number>        specify the number of sectors per track\n\n -h, --help                    display this help\n -V, --version                 display version\n\nAvailable output columns:\n gpt: Device Start End Sectors Size Type Type-UUID Attrs Name UUID\n dos: Device Start End Sectors Cylinders Size Type Id Attrs Boot End-C/H/S\n      Start-C/H/S\n bsd: Slice Start End Sectors Cylinders Size Type Bsize Cpg Fsize\n sgi: Device Start End Sectors Cylinders Size Type Id Attrs\n sun: Device Start End Sectors Cylinders Size Type Id Flags\n\nFor more details see fdisk(8).\n"
    )
    .into_bytes()
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn write_u16_le(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn write_u32_le(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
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

fn write_u64_le(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn read_u16_be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn write_u16_be(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

fn read_u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn write_u32_be(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

fn pread_exact(sys: &mut dyn Sys, fd: i32, off: u64, dst: &mut [u8]) -> usize {
    let mut got = 0usize;
    while got < dst.len() {
        match sys.pread_fd(fd, &mut dst[got..], (off + got as u64) as i64) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    got
}

fn pwrite_all(sys: &mut dyn Sys, fd: i32, off: u64, data: &[u8]) -> Result<(), i32> {
    let mut sent = 0usize;
    while sent < data.len() {
        let n = sys.pwrite_fd(fd, &data[sent..], (off + sent as u64) as i64)?;
        if n == 0 {
            return Err(5);
        }
        sent += n;
    }
    Ok(())
}

fn is_extended_type(t: u8) -> bool {
    matches!(t, 0x05 | 0x0f | 0x85)
}

fn is_bsd_dos_type(t: u8) -> bool {
    matches!(t, 0xa5 | 0xb5 | 0xa6 | 0xb6 | 0xa9 | 0xb9)
}

fn mbr_sync_chs(entry: &mut [u8], part_offset: u64, sectors: u64, heads: u64) {
    let rel_start = u64::from(read_u32_le(entry, 8));
    let nr = u64::from(read_u32_le(entry, 12));
    if nr == 0 || sectors == 0 || heads == 0 {
        return;
    }
    let spc = heads * sectors;
    let mut start = part_offset.saturating_add(rel_start);
    let mut stop = start.saturating_add(nr - 1);
    if start / spc > 1023 {
        start = spc * 1024 - 1;
    }
    if stop / spc > 1023 {
        stop = spc * 1024 - 1;
    }
    let sc = start / spc;
    let sh = (start / sectors) % heads;
    let ss = (start % sectors) + 1;
    let ec = stop / spc;
    let eh = (stop / sectors) % heads;
    let es = (stop % sectors) + 1;

    entry[1] = sh as u8;
    entry[2] = ((ss as u8) & 0x3f) | (((sc >> 2) as u8) & 0xc0);
    entry[3] = (sc & 0xff) as u8;
    entry[5] = eh as u8;
    entry[6] = ((es as u8) & 0x3f) | (((ec >> 2) as u8) & 0xc0);
    entry[7] = (ec & 0xff) as u8;
}

fn make_mbr_entry(boot: u8, sys_ind: u8, rel_start: u32, nr: u32, chs_off: u64, sectors: u64, heads: u64) -> [u8; 16] {
    let mut e = [0u8; 16];
    e[0] = boot;
    e[4] = sys_ind;
    write_u32_le(&mut e, 8, rel_start);
    write_u32_le(&mut e, 12, nr);
    mbr_sync_chs(&mut e, chs_off, sectors, heads);
    e
}

fn format_chs(h_byte: u8, s_byte: u8, c_byte: u8) -> String {
    let c = ((u32::from(s_byte) & 0xc0) << 2) | u32::from(c_byte);
    let h = u32::from(h_byte);
    let s = u32::from(s_byte & 0x3f);
    format!("{c}/{h}/{s}")
}

fn dos_entry_is_used(e: &[u8]) -> bool {
    e[4] != 0 || read_u32_le(e, 12) != 0
}

#[derive(Clone)]
struct DosLogical {
    offset: u64,
    buf: Vec<u8>,
    changed: bool,
}

#[derive(Clone)]
struct DosLabel {
    mbr: Vec<u8>,
    primary_changed: [bool; 4],
    non_pt_changed: bool,
    ext_index: Option<usize>,
    ext_offset: u64,
    logicals: Vec<DosLogical>,
}

impl DosLabel {
    fn primary_slice(&self, idx: usize) -> &[u8] {
        let off = 446 + idx * 16;
        &self.mbr[off..off + 16]
    }

    fn primary_slice_mut(&mut self, idx: usize) -> &mut [u8] {
        let off = 446 + idx * 16;
        &mut self.mbr[off..off + 16]
    }
}

#[derive(Clone)]
struct BsdLabel {
    dos_part_idx: usize,
    dos_part_start: u64,
    dos_part_size: u64,
    buf: [u8; BSD_BBSIZE],
    changed: bool,
}

impl BsdLabel {
    fn label_offset() -> usize {
        512
    }

    fn label_bytes(&self) -> &[u8] {
        &self.buf[Self::label_offset()..]
    }

    fn label_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.buf[Self::label_offset()..]
    }

    fn npartitions(&self) -> usize {
        usize::from(read_u16_le(self.label_bytes(), 138)).min(BSD_MAXPARTITIONS)
    }

    fn set_npartitions(&mut self, n: usize) {
        write_u16_le(self.label_bytes_mut(), 138, n as u16);
    }

    fn slice_data(&self, i: usize) -> (u32, u32, u32, u8, u8, u16) {
        let lb = self.label_bytes();
        let off = 148 + i * 16;
        (
            read_u32_le(lb, off),
            read_u32_le(lb, off + 4),
            read_u32_le(lb, off + 8),
            lb[off + 12],
            lb[off + 13],
            read_u16_le(lb, off + 14),
        )
    }

    fn set_slice(&mut self, i: usize, size: u32, offset: u32, fstype: u8) {
        let lb = self.label_bytes_mut();
        let off = 148 + i * 16;
        write_u32_le(lb, off, size);
        write_u32_le(lb, off + 4, offset);
        write_u32_le(lb, off + 8, 0);
        lb[off + 12] = fstype;
        lb[off + 13] = 0;
        write_u16_le(lb, off + 14, 0);
    }

    fn update_checksum(&mut self) {
        let np = self.npartitions();
        let lb = self.label_bytes_mut();
        write_u16_le(lb, 136, 0);
        let end = 148 + np * 16;
        let mut sum = 0u16;
        let mut i = 0usize;
        while i + 2 <= end {
            sum ^= read_u16_le(lb, i);
            i += 2;
        }
        write_u16_le(lb, 136, sum);
    }

    fn is_valid(&self) -> bool {
        let lb = self.label_bytes();
        read_u32_le(lb, 0) == BSD_DISKMAGIC && read_u32_le(lb, 132) == BSD_DISKMAGIC
    }
}

#[derive(Clone)]
struct GptLabel {
    pmbr: Vec<u8>,
    pri_hdr: Vec<u8>,
    bak_hdr: Vec<u8>,
    ents: Vec<u8>,
    num_entries: usize,
    entry_size: usize,
    first_usable: u64,
    last_usable: u64,
    changed: bool,
}

impl GptLabel {
    fn entry_slice(&self, i: usize) -> &[u8] {
        let off = i * self.entry_size;
        &self.ents[off..off + self.entry_size]
    }

    fn entry_slice_mut(&mut self, i: usize) -> &mut [u8] {
        let off = i * self.entry_size;
        &mut self.ents[off..off + self.entry_size]
    }

    fn entry_used(&self, i: usize) -> bool {
        let e = self.entry_slice(i);
        e[..16].iter().any(|&b| b != 0)
    }

    fn entry_lbas(&self, i: usize) -> (u64, u64) {
        let e = self.entry_slice(i);
        (read_u64_le(e, 32), read_u64_le(e, 40))
    }

    fn disk_guid(&self) -> [u8; 16] {
        let mut g = [0u8; 16];
        g.copy_from_slice(&self.pri_hdr[56..72]);
        g
    }

    fn sync_headers(&mut self, total_sectors: u64, sector_size: u64) {
        let arysz = self.num_entries * self.entry_size;
        let entry_secs = (arysz as u64).div_ceil(sector_size);
        let bak_hdr_lba = total_sectors.saturating_sub(1);
        let bak_ent_lba = bak_hdr_lba.saturating_sub(entry_secs);

        let ent_crc = crc32b_ieee(&self.ents[..arysz]);
        write_u64_le(&mut self.pri_hdr, 24, 1);
        write_u64_le(&mut self.pri_hdr, 32, bak_hdr_lba);
        write_u64_le(&mut self.pri_hdr, 40, self.first_usable);
        write_u64_le(&mut self.pri_hdr, 48, self.last_usable);
        write_u64_le(&mut self.pri_hdr, 72, 2);
        write_u32_le(&mut self.pri_hdr, 80, self.num_entries as u32);
        write_u32_le(&mut self.pri_hdr, 84, self.entry_size as u32);
        write_u32_le(&mut self.pri_hdr, 88, ent_crc);
        write_u32_le(&mut self.pri_hdr, 16, 0);
        let hsz = (read_u32_le(&self.pri_hdr, 12) as usize).clamp(92, self.pri_hdr.len());
        let pcrc = crc32b_ieee(&self.pri_hdr[..hsz]);
        write_u32_le(&mut self.pri_hdr, 16, pcrc);

        if self.bak_hdr.len() != self.pri_hdr.len() {
            self.bak_hdr = self.pri_hdr.clone();
        } else {
            self.bak_hdr[..hsz].copy_from_slice(&self.pri_hdr[..hsz]);
        }
        write_u64_le(&mut self.bak_hdr, 24, bak_hdr_lba);
        write_u64_le(&mut self.bak_hdr, 32, 1);
        write_u64_le(&mut self.bak_hdr, 72, bak_ent_lba);
        write_u32_le(&mut self.bak_hdr, 16, 0);
        let bcrc = crc32b_ieee(&self.bak_hdr[..hsz]);
        write_u32_le(&mut self.bak_hdr, 16, bcrc);
    }
}

#[derive(Clone)]
struct SunLabel {
    buf: Vec<u8>,
    changed: bool,
}

impl SunLabel {
    fn checksum(buf: &[u8]) -> u16 {
        let mut sum = 0u16;
        let mut i = 0usize;
        while i < 510 {
            sum ^= read_u16_be(buf, i);
            i += 2;
        }
        sum
    }

    fn verify_checksum(buf: &[u8]) -> bool {
        let mut sum = 0u16;
        let mut i = 0usize;
        while i < 512 {
            sum ^= read_u16_be(buf, i);
            i += 2;
        }
        sum == 0
    }

    fn update_checksum(&mut self) {
        write_u16_be(&mut self.buf, 510, 0);
        let c = Self::checksum(&self.buf);
        write_u16_be(&mut self.buf, 510, c);
    }

    fn part_info(&self, i: usize) -> (u16, u16, u32, u32) {
        let ioff = 142 + i * 4;
        let poff = 444 + i * 8;
        (
            read_u16_be(&self.buf, ioff),
            read_u16_be(&self.buf, ioff + 2),
            read_u32_be(&self.buf, poff),
            read_u32_be(&self.buf, poff + 4),
        )
    }
}

enum LabelState {
    None,
    Dos(DosLabel),
    Gpt(GptLabel),
    Sun(SunLabel),
}

struct ColumnSpec {
    name: &'static str,
    right: bool,
    whint: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WipeMode {
    Auto,
    Always,
    Never,
}

struct DiskCtx {
    prog: Vec<u8>,
    dev: Vec<u8>,
    fd: Option<i32>,
    readonly: bool,
    total_bytes: u64,
    sector_size: u64,
    heads: u64,
    sectors: u64,
    cylinders: u64,
    user_heads: Option<u64>,
    user_sectors: Option<u64>,
    user_cylinders: Option<u64>,
    dos_compatible: bool,
    use_cylinders: bool,
    size_bytes: bool,
    details: bool,
    protect_boot: bool,
    noauto_pt: bool,
    filter_type: Option<Vec<u8>>,
    wipe_mode: WipeMode,
    wipe_parts_mode: WipeMode,
    wipe_disk_pending: bool,
    pending_part_wipes: Vec<(u64, u64)>,
    expert: bool,
    listonly: bool,
    info_count: u32,
    label: LabelState,
    nested_bsd: Option<BsdLabel>,
    in_bsd: bool,
    stdin_buf: Vec<u8>,
    stdin_pos: usize,
    stdin_eof: bool,
}

impl DiskCtx {
    fn spc(&self) -> u64 {
        self.heads.saturating_mul(self.sectors).max(1)
    }

    fn total_sectors(&self) -> u64 {
        self.total_bytes / self.sector_size
    }

    fn units_per_sector(&self) -> u64 {
        if self.use_cylinders { self.spc() } else { 1 }
    }

    fn cround(&self, sec: u64) -> u64 {
        if self.use_cylinders {
            sec / self.spc() + 1
        } else {
            sec
        }
    }

    fn scround(&self, sec: u64) -> u64 {
        if self.use_cylinders {
            sec / self.spc()
        } else {
            sec
        }
    }

    fn dos_first_lba(&self) -> u64 {
        if self.dos_compatible {
            self.sectors.max(1)
        } else {
            let grain = (1_048_576 / self.sector_size).max(1);
            if self.total_sectors() <= grain {
                1
            } else {
                grain
            }
        }
    }

    fn grain_sectors(&self) -> u64 {
        if self.dos_compatible {
            1
        } else {
            (1_048_576 / self.sector_size).max(1)
        }
    }

    fn write_stdout_str(&self, sys: &mut dyn Sys, s: &str) {
        let _ = write_stdout_checked(sys, &self.prog, s.as_bytes(), 1);
    }

    fn emit_info(&mut self, sys: &mut dyn Sys, msg: &str) {
        if !self.listonly {
            self.info_count += 1;
            if self.info_count == 1 {
                self.write_stdout_str(sys, "\n");
            }
        }
        self.write_stdout_str(sys, msg);
        self.write_stdout_str(sys, "\n");
    }

    fn emit_warnx(&self, sys: &mut dyn Sys, msg: &str) {
        let _ = emit_stderr(sys, format!("{msg}\n").as_bytes());
    }

    fn read_reply(&mut self, sys: &mut dyn Sys, prompt: &str) -> Option<String> {
        self.write_stdout_str(sys, prompt);
        let mut line = Vec::new();
        loop {
            if self.stdin_pos < self.stdin_buf.len() {
                let b = self.stdin_buf[self.stdin_pos];
                self.stdin_pos += 1;
                if b == b'\n' {
                    break;
                }
                if b != b'\r' {
                    line.push(b);
                }
            } else if self.stdin_eof {
                if line.is_empty() {
                    return None;
                }
                break;
            } else {
                let mut tmp = [0u8; 256];
                match sys.read_stdin(&mut tmp) {
                    Ok(0) | Err(_) => {
                        self.stdin_eof = true;
                        if line.is_empty() {
                            return None;
                        }
                        break;
                    }
                    Ok(n) => {
                        self.stdin_buf.clear();
                        self.stdin_buf.extend_from_slice(&tmp[..n]);
                        self.stdin_pos = 0;
                    }
                }
            }
        }
        Some(String::from_utf8_lossy(&line).into_owned())
    }

    fn ask_yesno(&mut self, sys: &mut dyn Sys, query: &str) -> Option<bool> {
        self.info_count = 0;
        self.write_stdout_str(sys, "\n");
        let prompt = format!("{query} [Y]es/[N]o: ");
        loop {
            let reply = self.read_reply(sys, &prompt)?;
            let t = reply.trim();
            if t.starts_with(['y', 'Y']) {
                return Some(true);
            }
            if t.starts_with(['n', 'N']) {
                return Some(false);
            }
        }
    }

    fn ask_string(&mut self, sys: &mut dyn Sys, query: &str) -> Option<String> {
        self.info_count = 0;
        self.write_stdout_str(sys, "\n");
        let prompt = format!("{query}: ");
        self.read_reply(sys, &prompt)
    }

    fn ask_number(&mut self, sys: &mut dyn Sys, query: &str, low: u64, dflt: u64, high: u64, range_str: Option<&str>) -> Option<u64> {
        self.info_count = 0;
        let prompt = if let Some(r) = range_str {
            if dflt >= low && dflt <= high {
                format!("{query} ({r}, default {dflt}): ")
            } else {
                format!("{query} ({r}): ")
            }
        } else if dflt >= low && dflt <= high {
            format!("{query} ({low}-{high}, default {dflt}): ")
        } else {
            format!("{query} ({low}-{high}): ")
        };
        loop {
            let reply = self.read_reply(sys, &prompt)?;
            let t = reply.trim();
            if t.is_empty() && dflt >= low && dflt <= high {
                return Some(dflt);
            }
            if let Ok(num) = t.parse::<u64>() {
                if num >= low && num <= high {
                    return Some(num);
                }
                self.emit_warnx(sys, "Value out of range.");
            }
        }
    }

    fn ask_offset(
        &mut self,
        sys: &mut dyn Sys,
        query: &str,
        low: u64,
        dflt: u64,
        high: u64,
        base: u64,
        unit_bytes: u64,
        wrap_neg: bool,
    ) -> Option<(u64, bool)> {
        self.info_count = 0;
        let prompt = if dflt >= low && dflt <= high {
            format!("{query} ({low}-{high}, default {dflt}): ")
        } else {
            format!("{query} ({low}-{high}): ")
        };
        loop {
            let reply = self.read_reply(sys, &prompt)?;
            let t = reply.trim();
            if t.is_empty() && dflt >= low && dflt <= high {
                return Some((dflt, false));
            }
            if let Some((num, rel)) = parse_ask_offset(t, base, high, unit_bytes, wrap_neg) {
                if num >= low && num <= high {
                    return Some((num, rel));
                }
                self.emit_warnx(sys, "Value out of range.");
            }
        }
    }
}

fn parse_ask_offset(s: &str, base: u64, high: u64, unit_bytes: u64, wrap_neg: bool) -> Option<(u64, bool)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let (sig, rest) = if bytes[0] == b'+' || bytes[0] == b'-' {
        (Some(bytes[0]), &bytes[1..])
    } else {
        (None, bytes)
    };
    if rest.is_empty() {
        return None;
    }
    let last = rest[rest.len() - 1];
    let (num_bytes, pwr) = if matches!(last, b'K' | b'k' | b'M' | b'm' | b'G' | b'g' | b'T' | b't' | b'P' | b'p') {
        (&rest[..rest.len() - 1], true)
    } else {
        (rest, false)
    };
    let num_str = core::str::from_utf8(num_bytes).ok()?.trim();
    let plain = num_str.parse::<u64>().ok()?;
    let mut val = if pwr {
        let full = parse_ul_size_or_err(b"fdisk", rest, b"bad").ok()?;
        if sig.is_some() {
            (full + unit_bytes / 2) / unit_bytes.max(1)
        } else {
            full
        }
    } else {
        plain
    };
    if let Some(sign) = sig {
        if sign == b'+' {
            val = base.checked_add(val)?;
        } else if wrap_neg {
            val = high.checked_sub(val)?;
        } else {
            val = base.checked_sub(val)?;
        }
    }
    Some((val, sig.is_some() && pwr))
}

fn render_table(cols: &[ColumnSpec], rows: &[Vec<String>]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let ncols = cols.len();
    let mut wmax_per_col = vec![0usize; ncols];
    for r in rows {
        for (ci, cell) in r.iter().enumerate() {
            if ci < ncols {
                wmax_per_col[ci] = wmax_per_col[ci].max(cell.len());
            }
        }
    }
    let widths: Vec<usize> = cols
        .iter()
        .enumerate()
        .map(|(ci, c)| scols_column_width(wmax_per_col[ci], c.name.len(), c.whint, false))
        .collect();

    let mut out = String::new();
    out.push('\n');
    for (ci, col) in cols.iter().enumerate() {
        if ci > 0 {
            out.push(' ');
        }
        let w = widths[ci];
        if ci + 1 == ncols && !col.right {
            out.push_str(col.name);
        } else if col.right {
            out.push_str(&format!("{:>width$}", col.name, width = w));
        } else {
            out.push_str(&format!("{:<width$}", col.name, width = w));
        }
    }
    out.push('\n');

    for r in rows {
        for (ci, col) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let cell = r.get(ci).map(String::as_str).unwrap_or("");
            let w = widths[ci];
            if ci + 1 == ncols {
                if !cell.is_empty() {
                    if col.right {
                        out.push_str(&format!("{cell:>w$}"));
                    } else {
                        out.push_str(cell);
                    }
                }
            } else if col.right {
                out.push_str(&format!("{cell:>w$}"));
            } else {
                out.push_str(&format!("{cell:<w$}"));
            }
        }
        out.push('\n');
    }
    out
}

fn sun_type_name(id: u16) -> &'static str {
    for &(code, name) in SUN_PARTTYPES {
        if code == id {
            return name;
        }
    }
    "unknown"
}

fn bsd_type_name(id: u8) -> &'static str {
    for &(code, name) in BSD_FSTYPES {
        if code == id {
            return name;
        }
    }
    "unknown"
}

fn read_dos_label(sys: &mut dyn Sys, fd: i32, mbr: &[u8], sector_size: u64, total_bytes: u64) -> DosLabel {
    let mut ext_index = None;
    let mut ext_offset = 0u64;
    for i in 0..4usize {
        let e = &mbr[446 + i * 16..462 + i * 16];
        if is_extended_type(e[4]) && read_u32_le(e, 12) != 0 {
            ext_index = Some(i);
            ext_offset = u64::from(read_u32_le(e, 8));
            break;
        }
    }

    let mut logicals = Vec::new();
    if ext_offset != 0 {
        let mut cur_ebr = ext_offset;
        let mut visited: Vec<u64> = Vec::new();
        for _ in 0..64 {
            if visited.contains(&cur_ebr) {
                break;
            }
            visited.push(cur_ebr);
            let byte_off = cur_ebr.saturating_mul(sector_size);
            if byte_off + 512 > total_bytes {
                break;
            }
            let mut ebr = vec![0u8; sector_size as usize];
            if pread_exact(sys, fd, byte_off, &mut ebr) < 512 || ebr[510] != 0x55 || ebr[511] != 0xaa {
                break;
            }
            let next_type = ebr[466];
            let next_rel = read_u32_le(&ebr, 470);
            if dos_entry_is_used(&ebr[446..462]) {
                logicals.push(DosLogical {
                    offset: cur_ebr,
                    buf: ebr,
                    changed: false,
                });
            } else {
                break;
            }
            if next_type == 0 || next_rel == 0 {
                break;
            }
            let next_ebr = ext_offset.saturating_add(u64::from(next_rel));
            if next_ebr < ext_offset || visited.contains(&next_ebr) {
                break;
            }
            cur_ebr = next_ebr;
        }
    }

    DosLabel {
        mbr: mbr.to_vec(),
        primary_changed: [false; 4],
        non_pt_changed: false,
        ext_index,
        ext_offset,
        logicals,
    }
}

fn check_gpt_header(hdr: &[u8], ents: &[u8], expected_lba: u64, sector_size: u64) -> Option<(usize, usize, u64, u64)> {
    if hdr.len() < 92 || &hdr[0..8] != GPT_HEADER_SIG {
        return None;
    }
    let hsz = read_u32_le(hdr, 12) as usize;
    if hsz < 92 || hsz > hdr.len() {
        return None;
    }
    if read_u64_le(hdr, 24) != expected_lba {
        return None;
    }
    let stored_crc = read_u32_le(hdr, 16);
    let mut copy = hdr[..hsz].to_vec();
    write_u32_le(&mut copy, 16, 0);
    if crc32b_ieee(&copy) != stored_crc {
        return None;
    }
    let nents = read_u32_le(hdr, 80) as usize;
    let esz = read_u32_le(hdr, 84) as usize;
    if nents == 0 || (nents as u64) > rustbox_core::limits::MAX_PART_ENTRIES {
        return None;
    }
    let arysz = rustbox_core::limits::checked_alloc_bytes(nents, esz, 16 * 1024 * 1024).ok()?;
    if esz < 128 || arysz == 0 || ents.len() < arysz {
        return None;
    }
    if crc32b_ieee(&ents[..arysz]) != read_u32_le(hdr, 88) {
        return None;
    }
    let _ = sector_size;
    Some((nents, esz, read_u64_le(hdr, 40), read_u64_le(hdr, 48)))
}

fn read_gpt_label(sys: &mut dyn Sys, fd: i32, sec0: &[u8], sector_size: u64, total_bytes: u64) -> Option<GptLabel> {
    let total_sectors = total_bytes / sector_size;
    if total_sectors < 6 {
        return None;
    }
    let ssz = sector_size as usize;
    let mut pri_hdr = vec![0u8; ssz];
    let mut pri_ok = false;
    let mut pri_ents = Vec::new();
    let mut pri_meta = (128usize, 128usize, 34u64, total_sectors.saturating_sub(34));

    let budget = crate::security_gate::resource_budget_for_env(b"fdisk", sys);
    let max_ents = budget
        .max_entries
        .min(rustbox_core::limits::MAX_PART_ENTRIES) as usize;
    let max_ary_bytes = budget.max_item_bytes.min(16 * 1024 * 1024) as usize;

    if pread_exact(sys, fd, sector_size, &mut pri_hdr) == ssz && &pri_hdr[0..8] == GPT_HEADER_SIG {
        let nents = read_u32_le(&pri_hdr, 80) as usize;
        let esz = read_u32_le(&pri_hdr, 84) as usize;
        let elba = read_u64_le(&pri_hdr, 72);
        if nents > 0 && nents <= max_ents && (128..=1024).contains(&esz) {
            if let Ok(arysz) = rustbox_core::limits::checked_alloc_bytes(nents, esz, max_ary_bytes)
            {
                if arysz > 0
                    && elba
                        .saturating_mul(sector_size)
                        .saturating_add(arysz as u64)
                        <= total_bytes
                {
                    if let Ok(mut buf) =
                        rustbox_core::limits::try_alloc_zeroed(arysz, max_ary_bytes)
                    {
                        if pread_exact(sys, fd, elba * sector_size, &mut buf) == arysz {
                            if let Some(meta) =
                                check_gpt_header(&pri_hdr, &buf, 1, sector_size)
                            {
                                pri_ents = buf;
                                pri_ok = true;
                                pri_meta = meta;
                            }
                        }
                    }
                }
            }
        }
    }

    let bak_lba = total_sectors - 1;
    let mut bak_hdr = vec![0u8; ssz];
    let mut bak_ok = false;
    let mut bak_ents = Vec::new();
    let mut bak_meta = pri_meta;
    if pread_exact(sys, fd, bak_lba * sector_size, &mut bak_hdr) == ssz
        && &bak_hdr[0..8] == GPT_HEADER_SIG
    {
        let nents = read_u32_le(&bak_hdr, 80) as usize;
        let esz = read_u32_le(&bak_hdr, 84) as usize;
        let elba = read_u64_le(&bak_hdr, 72);
        if nents > 0 && nents <= max_ents && (128..=1024).contains(&esz) {
            if let Ok(arysz) = rustbox_core::limits::checked_alloc_bytes(nents, esz, max_ary_bytes)
            {
                if arysz > 0
                    && elba
                        .saturating_mul(sector_size)
                        .saturating_add(arysz as u64)
                        <= total_bytes
                {
                    if let Ok(mut buf) =
                        rustbox_core::limits::try_alloc_zeroed(arysz, max_ary_bytes)
                    {
                        if pread_exact(sys, fd, elba * sector_size, &mut buf) == arysz {
                            if let Some(meta) =
                                check_gpt_header(&bak_hdr, &buf, bak_lba, sector_size)
                            {
                                bak_ents = buf;
                                bak_ok = true;
                                bak_meta = meta;
                            }
                        }
                    }
                }
            }
        }
    }

    if !pri_ok && !bak_ok {
        return None;
    }

    let (use_hdr, ents, meta, needs_sync) = if pri_ok {
        (pri_hdr, pri_ents, pri_meta, !bak_ok)
    } else {
        let mut h = bak_hdr.clone();
        write_u64_le(&mut h, 24, 1);
        write_u64_le(&mut h, 32, bak_lba);
        write_u64_le(&mut h, 72, 2);
        (h, bak_ents, bak_meta, true)
    };

    let mut gpt = GptLabel {
        pmbr: sec0[..512].to_vec(),
        pri_hdr: use_hdr,
        bak_hdr,
        ents,
        num_entries: meta.0,
        entry_size: meta.1,
        first_usable: meta.2,
        last_usable: meta.3,
        changed: needs_sync,
    };
    if needs_sync {
        gpt.sync_headers(total_sectors, sector_size);
    }
    Some(gpt)
}

fn probe_disk_label(ctx: &mut DiskCtx, sys: &mut dyn Sys) {
    let Some(fd) = ctx.fd else {
        ctx.label = LabelState::None;
        return;
    };
    let ssz = ctx.sector_size as usize;
    let mut sec0 = vec![0u8; ssz.max(512)];
    if pread_exact(sys, fd, 0, &mut sec0) < 512 {
        ctx.label = LabelState::None;
        return;
    }
    let allow = |name: &[u8]| match ctx.filter_type.as_deref() {
        Some(f) => f == name,
        None => true,
    };

    if allow(b"gpt") {
        let mut has_pmbr = false;
        if sec0[510] == 0x55 && sec0[511] == 0xaa {
            for i in 0..4usize {
                if sec0[446 + i * 16 + 4] == 0xee {
                    has_pmbr = true;
                }
            }
        }
        if has_pmbr || ctx.filter_type.as_deref() == Some(b"gpt") {
            if let Some(gpt) = read_gpt_label(sys, fd, &sec0, ctx.sector_size, ctx.total_bytes) {
                ctx.label = LabelState::Gpt(gpt);
                return;
            }
        }
    }

    if allow(b"dos") && sec0[510] == 0x55 && sec0[511] == 0xaa {
        let mut pmbr_only = false;
        let mut has_gpt = false;
        if ctx.filter_type.is_none() {
            for i in 0..4usize {
                if sec0[446 + i * 16 + 4] == 0xee {
                    pmbr_only = true;
                }
            }
            if pmbr_only && read_gpt_label(sys, fd, &sec0, ctx.sector_size, ctx.total_bytes).is_some() {
                has_gpt = true;
            }
        }
        if !has_gpt {
            let dos = read_dos_label(sys, fd, &sec0[..512], ctx.sector_size, ctx.total_bytes);
            ctx.label = LabelState::Dos(dos);
            return;
        }
    }

    if allow(b"sun") && read_u16_be(&sec0, 508) == SUN_LABEL_MAGIC && SunLabel::verify_checksum(&sec0[..512]) {
        let h = u64::from(read_u16_be(&sec0, 436)).max(1);
        let s = u64::from(read_u16_be(&sec0, 438)).max(1);
        let c = u64::from(read_u16_be(&sec0, 432)).max(1);
        ctx.heads = ctx.user_heads.unwrap_or(h);
        ctx.sectors = ctx.user_sectors.unwrap_or(s);
        ctx.cylinders = ctx.user_cylinders.unwrap_or(c);
        ctx.label = LabelState::Sun(SunLabel {
            buf: sec0[..512].to_vec(),
            changed: false,
        });
        return;
    }

    ctx.label = LabelState::None;
}

impl DiskCtx {
    fn format_disk_header(&self) -> String {
        let dev_str = if self.in_bsd {
            if let Some(ref bsd) = self.nested_bsd {
                fdisk_partname(&String::from_utf8_lossy(&self.dev), (bsd.dos_part_idx + 1) as u32)
            } else {
                String::from_utf8_lossy(&self.dev).into_owned()
            }
        } else {
            String::from_utf8_lossy(&self.dev).into_owned()
        };

        let human = String::from_utf8_lossy(&ul_size_to_human(self.total_bytes, true, true, true)).into_owned();
        let mut out = format!(
            "Disk {dev_str}: {human}, {} bytes, {} sectors\n",
            self.total_bytes,
            self.total_sectors()
        );

        let show_geom = if self.in_bsd {
            true
        } else {
            match &self.label {
                LabelState::None => false,
                LabelState::Sun(_) => true,
                LabelState::Dos(_) => self.dos_compatible || self.use_cylinders,
                LabelState::Gpt(_) => self.use_cylinders,
            }
        };
        if show_geom {
            out.push_str(&format!(
                "Geometry: {} heads, {} sectors/track, {} cylinders\n",
                self.heads, self.sectors, self.cylinders
            ));
        }

        let unit_word = if self.use_cylinders { "cylinders" } else { "sectors" };
        let ups = self.units_per_sector();
        out.push_str(&format!(
            "Units: {unit_word} of {ups} * {} = {} bytes\n",
            self.sector_size,
            ups.saturating_mul(self.sector_size)
        ));
        out.push_str(&format!(
            "Sector size (logical/physical): {} bytes / {} bytes\n",
            self.sector_size, self.sector_size
        ));
        out.push_str(&format!(
            "I/O size (minimum/optimal): {} bytes / {} bytes\n",
            self.sector_size, self.sector_size
        ));

        if self.in_bsd {
            out.push_str("Disklabel type: bsd\n");
            return out;
        }

        match &self.label {
            LabelState::None => {}
            LabelState::Dos(dos) => {
                out.push_str("Disklabel type: dos\n");
                let id = read_u32_le(&dos.mbr, 0x1b8);
                out.push_str(&format!("Disk identifier: 0x{id:08x}\n"));
            }
            LabelState::Gpt(gpt) => {
                out.push_str("Disklabel type: gpt\n");
                let guid = gpt.disk_guid();
                out.push_str(&format!(
                    "Disk identifier: {}\n",
                    String::from_utf8_lossy(&format_gpt_guid_upper(&guid))
                ));
            }
            LabelState::Sun(sun) => {
                out.push_str("Disklabel type: sun\n");
                if self.details {
                    let lbl_end = sun.buf[..128].iter().position(|&b| b == 0).unwrap_or(128);
                    if lbl_end > 0 {
                        out.push_str(&format!(
                            "Label ID: {}\n",
                            String::from_utf8_lossy(&sun.buf[..lbl_end])
                        ));
                    }
                    let rpm = read_u16_be(&sun.buf, 420);
                    let pcyl = read_u16_be(&sun.buf, 422);
                    let apc = read_u16_be(&sun.buf, 424);
                    let intrlv = read_u16_be(&sun.buf, 430);
                    let acyl = read_u16_be(&sun.buf, 434);
                    out.push_str(&format!(
                        "Rpm: {rpm}\nAlternate cylinders: {acyl}\nPhysical cylinders: {pcyl}\nExtra sects/cyl: {apc}\nInterleave: {intrlv}\n"
                    ));
                }
            }
        }
        out
    }

    fn format_size_cell(&self, sectors: u64, has_eyecandy: bool) -> String {
        let bytes = sectors.saturating_mul(self.sector_size);
        if self.size_bytes || (self.details && !has_eyecandy) {
            format!("{bytes}")
        } else {
            String::from_utf8_lossy(&ul_size_to_human(bytes, false, false, false)).into_owned()
        }
    }

    fn format_list_output(&self) -> String {
        let mut out = self.format_disk_header();
        if self.in_bsd {
            if let Some(ref bsd) = self.nested_bsd {
                let mut cols = vec![
                    ColumnSpec { name: "Slice", right: false, whint: 1 },
                    ColumnSpec { name: "Start", right: true, whint: 5 },
                    ColumnSpec { name: "End", right: true, whint: 5 },
                    ColumnSpec {
                        name: if self.use_cylinders { "Cylinders" } else { "Sectors" },
                        right: true,
                        whint: 5,
                    },
                ];
                cols.push(ColumnSpec { name: "Size", right: true, whint: 5 });
                cols.push(ColumnSpec { name: "Type", right: false, whint: 8 });
                cols.push(ColumnSpec { name: "Fsize", right: true, whint: 5 });
                cols.push(ColumnSpec { name: "Bsize", right: true, whint: 5 });
                cols.push(ColumnSpec { name: "Cpg", right: true, whint: 5 });

                let mut rows = Vec::new();
                let mut prev_start = 0u64;
                let mut wrong_order = false;
                for i in 0..bsd.npartitions() {
                    let (sz, off, fsz, fst, frag, cpg) = bsd.slice_data(i);
                    if sz == 0 {
                        continue;
                    }
                    let start = u64::from(off);
                    let nr = u64::from(sz);
                    let end = start + nr - 1;
                    if !rows.is_empty() && start < prev_start {
                        wrong_order = true;
                    }
                    prev_start = start;
                    let bsz = fsz.saturating_mul(u32::from(frag));
                    rows.push(vec![
                        format!("{}", (b'a' + i as u8) as char),
                        format!("{}", self.cround(start)),
                        format!("{}", self.cround(end)),
                        if self.use_cylinders {
                            format!("{}", nr / self.spc() + 1)
                        } else {
                            format!("{nr}")
                        },
                        self.format_size_cell(nr, false),
                        bsd_type_name(fst).to_string(),
                        format!("{fsz}"),
                        format!("{bsz}"),
                        format!("{cpg}"),
                    ]);
                }
                out.push_str(&render_table(&cols, &rows));
                if wrong_order {
                    out.push_str("\nPartition table entries are not in disk order.\n");
                }
            }
            return out;
        }

        let dev_s = String::from_utf8_lossy(&self.dev).into_owned();
        match &self.label {
            LabelState::None => {}
            LabelState::Dos(dos) => {
                let mut cols = vec![
                    ColumnSpec { name: "Device", right: false, whint: 10 },
                    ColumnSpec { name: "Boot", right: false, whint: 1 },
                    ColumnSpec { name: "Start", right: true, whint: 5 },
                    ColumnSpec { name: "End", right: true, whint: 5 },
                    ColumnSpec {
                        name: if self.use_cylinders { "Cylinders" } else { "Sectors" },
                        right: true,
                        whint: 5,
                    },
                ];
                if !self.details {
                    cols.push(ColumnSpec { name: "Size", right: true, whint: 5 });
                }
                cols.push(ColumnSpec { name: "Id", right: true, whint: 2 });
                cols.push(ColumnSpec { name: "Type", right: false, whint: 0 });
                if self.details {
                    cols.push(ColumnSpec { name: "Start-C/H/S", right: true, whint: 1 });
                    cols.push(ColumnSpec { name: "End-C/H/S", right: true, whint: 1 });
                    cols.push(ColumnSpec { name: "Attrs", right: true, whint: 2 });
                }

                let mut rows = Vec::new();
                let mut wrong_order = false;
                let mut prev_pri_start = None;
                let mut push_dos_row = |nr: u32, start: u64, nr_sec: u64, e: &[u8]| {
                    let end = start + nr_sec - 1;
                    let boot = if e[0] == 0x80 { "*" } else { "" };
                    let mut row = vec![
                        fdisk_partname(&dev_s, nr),
                        boot.to_string(),
                        format!("{}", self.cround(start)),
                        format!("{}", self.cround(end)),
                        if self.use_cylinders {
                            format!("{}", nr_sec / self.spc() + 1)
                        } else {
                            format!("{nr_sec}")
                        },
                    ];
                    if !self.details {
                        row.push(self.format_size_cell(nr_sec, true));
                    }
                    row.push(format!("{:x}", e[4]));
                    row.push(dos_type_name(e[4]).to_string());
                    if self.details {
                        row.push(format_chs(e[1], e[2], e[3]));
                        row.push(format_chs(e[5], e[6], e[7]));
                        row.push(if e[0] != 0 { format!("{:02x}", e[0]) } else { String::new() });
                    }
                    rows.push(row);
                };

                for i in 0..4usize {
                    let e = dos.primary_slice(i);
                    if !dos_entry_is_used(e) {
                        continue;
                    }
                    let st = u64::from(read_u32_le(e, 8));
                    let nr = u64::from(read_u32_le(e, 12));
                    if let Some(prev) = prev_pri_start {
                        if st < prev {
                            wrong_order = true;
                        }
                    }
                    prev_pri_start = Some(st);
                    push_dos_row((i + 1) as u32, st, nr, e);
                }

                let mut prev_log_start = None;
                for (li, log) in dos.logicals.iter().enumerate() {
                    let e = &log.buf[446..462];
                    let st = log.offset + u64::from(read_u32_le(e, 8));
                    let nr = u64::from(read_u32_le(e, 12));
                    if let Some(prev) = prev_log_start {
                        if st < prev {
                            wrong_order = true;
                        }
                    }
                    prev_log_start = Some(st);
                    push_dos_row((5 + li) as u32, st, nr, e);
                }

                out.push_str(&render_table(&cols, &rows));
                if wrong_order {
                    out.push_str("\nPartition table entries are not in disk order.\n");
                }
            }
            LabelState::Gpt(gpt) => {
                let mut cols = vec![
                    ColumnSpec { name: "Device", right: false, whint: 10 },
                    ColumnSpec { name: "Start", right: true, whint: 5 },
                    ColumnSpec { name: "End", right: true, whint: 5 },
                    ColumnSpec { name: "Sectors", right: true, whint: 5 },
                ];
                if !self.details {
                    cols.push(ColumnSpec { name: "Size", right: true, whint: 5 });
                }
                cols.push(ColumnSpec { name: "Type", right: false, whint: 0 });
                if self.details {
                    cols.push(ColumnSpec { name: "Type-UUID", right: false, whint: 36 });
                    cols.push(ColumnSpec { name: "UUID", right: false, whint: 36 });
                    cols.push(ColumnSpec { name: "Name", right: false, whint: 0 });
                }

                let mut rows = Vec::new();
                let mut wrong_order = false;
                let mut prev_start = None;
                for i in 0..gpt.num_entries {
                    if !gpt.entry_used(i) {
                        continue;
                    }
                    let e = gpt.entry_slice(i);
                    let (st, end) = gpt.entry_lbas(i);
                    if let Some(prev) = prev_start {
                        if st < prev {
                            wrong_order = true;
                        }
                    }
                    prev_start = Some(st);
                    let nr = end.saturating_sub(st) + 1;
                    let mut tg = [0u8; 16];
                    tg.copy_from_slice(&e[..16]);
                    let tstr = String::from_utf8_lossy(&format_gpt_guid_upper(&tg)).into_owned();
                    let tname = String::from_utf8_lossy(gpt_part_type_name(tstr.as_bytes())).into_owned();
                    let mut row = vec![
                        fdisk_partname(&dev_s, (i + 1) as u32),
                        format!("{st}"),
                        format!("{end}"),
                        format!("{nr}"),
                    ];
                    if !self.details {
                        row.push(self.format_size_cell(nr, true));
                    }
                    row.push(tname);
                    if self.details {
                        let mut pg = [0u8; 16];
                        pg.copy_from_slice(&e[16..32]);
                        let ustr = String::from_utf8_lossy(&format_gpt_guid_upper(&pg)).into_owned();
                        let units: Vec<u16> = e[56..128]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .take_while(|&u| u != 0)
                            .collect();
                        row.push(tstr);
                        row.push(ustr);
                        row.push(String::from_utf16_lossy(&units));
                    }
                    rows.push(row);
                }
                out.push_str(&render_table(&cols, &rows));
                if wrong_order {
                    out.push_str("\nPartition table entries are not in disk order.\n");
                }
            }
            LabelState::Sun(sun) => {
                let mut cols = vec![
                    ColumnSpec { name: "Device", right: false, whint: 10 },
                    ColumnSpec { name: "Start", right: true, whint: 5 },
                    ColumnSpec { name: "End", right: true, whint: 5 },
                    if self.use_cylinders {
                        ColumnSpec { name: "Cylinders", right: true, whint: 5 }
                    } else {
                        ColumnSpec { name: "Sectors", right: true, whint: 5 }
                    },
                    ColumnSpec { name: "Size", right: true, whint: 5 },
                    ColumnSpec { name: "Id", right: true, whint: 2 },
                    ColumnSpec { name: "Type", right: false, whint: 0 },
                    ColumnSpec { name: "Flags", right: true, whint: 0 },
                ];
                if !self.details {
                    cols.pop();
                }

                let mut rows = Vec::new();
                let mut wrong_order = false;
                let mut prev_start = None;
                for i in 0..SUN_MAXPARTITIONS {
                    let (id, flags, start_cyl, num_sec) = sun.part_info(i);
                    if num_sec == 0 {
                        continue;
                    }
                    let st = u64::from(start_cyl).saturating_mul(self.spc());
                    let nr = u64::from(num_sec);
                    let end = st + nr - 1;
                    if let Some(prev) = prev_start {
                        if st < prev {
                            wrong_order = true;
                        }
                    }
                    prev_start = Some(st);
                    let mut fls = String::new();
                    if (flags & SUN_FLAG_UNMNT) != 0 {
                        fls.push('u');
                    }
                    if (flags & SUN_FLAG_RONLY) != 0 {
                        fls.push('r');
                    }
                    let mut row = vec![
                        fdisk_partname(&dev_s, (i + 1) as u32),
                        format!("{}", self.cround(st)),
                        format!("{}", self.cround(end)),
                        if self.use_cylinders {
                            format!("{}", nr / self.spc() + 1)
                        } else {
                            format!("{nr}")
                        },
                        self.format_size_cell(nr, false),
                        format!("{id:x}"),
                        sun_type_name(id).to_string(),
                    ];
                    if self.details {
                        row.push(fls);
                    }
                    rows.push(row);
                }
                out.push_str(&render_table(&cols, &rows));
                if wrong_order {
                    out.push_str("\nPartition table entries are not in disk order.\n");
                }
            }
        }
        out
    }

    fn ask_partnum(&mut self, sys: &mut dyn Sys, wantnew: bool) -> Option<usize> {
        let mut candidates: Vec<usize> = Vec::new();
        match &self.label {
            LabelState::Dos(dos) => {
                for i in 0..4usize {
                    let used = dos_entry_is_used(dos.primary_slice(i));
                    if (wantnew && !used) || (!wantnew && used) {
                        candidates.push(i + 1);
                    }
                }
                if !wantnew {
                    for li in 0..dos.logicals.len() {
                        candidates.push(5 + li);
                    }
                }
            }
            LabelState::Gpt(gpt) => {
                for i in 0..gpt.num_entries {
                    let used = gpt.entry_used(i);
                    if (wantnew && !used) || (!wantnew && used) {
                        candidates.push(i + 1);
                    }
                }
            }
            LabelState::Sun(sun) => {
                for i in 0..SUN_MAXPARTITIONS {
                    let (_, _, _, num_sec) = sun.part_info(i);
                    let used = num_sec != 0;
                    if (wantnew && !used) || (!wantnew && used) {
                        candidates.push(i + 1);
                    }
                }
            }
            LabelState::None => return None,
        }
        if candidates.is_empty() {
            if wantnew {
                self.emit_warnx(sys, "No free partition numbers.");
            } else {
                self.emit_warnx(sys, "No partition is defined yet!");
            }
            return None;
        }
        if candidates.len() == 1 {
            let only = candidates[0];
            self.emit_info(sys, &format!("Selected partition {only}"));
            return Some(only);
        }
        let low = *candidates.first()?;
        let high = *candidates.last()?;
        let dflt = if wantnew { low } else { high };
        let contiguous = candidates.windows(2).all(|w| w[1] == w[0] + 1);
        let range_str = if contiguous {
            None
        } else {
            Some(
                candidates
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            )
        };
        loop {
            let n = self.ask_number(sys, "Partition number", low as u64, dflt as u64, high as u64, range_str.as_deref())? as usize;
            if candidates.contains(&n) {
                return Some(n);
            }
        }
    }

    fn create_dos_label(&mut self, sys: &mut dyn Sys) {
        let mut mbr = vec![0u8; 512];
        if self.protect_boot {
            if let LabelState::Dos(ref old) = self.label {
                mbr[..440].copy_from_slice(&old.mbr[..440]);
            } else if let Some(fd) = self.fd {
                let mut tmp = [0u8; 440];
                let _ = pread_exact(sys, fd, 0, &mut tmp);
                mbr[..440].copy_from_slice(&tmp);
            }
        }
        let mut id_bytes = [0u8; 4];
        if crate::common::fill_random_checked(sys, &mut id_bytes).is_err() {
            self.emit_warnx(sys, "failed to obtain random bytes for DOS disk identifier.");
            return;
        }
        mbr[0x1b8..0x1bc].copy_from_slice(&id_bytes);
        mbr[510] = 0x55;
        mbr[511] = 0xaa;
        let id = read_u32_le(&mbr, 0x1b8);
        self.label = LabelState::Dos(DosLabel {
            mbr,
            primary_changed: [false; 4],
            non_pt_changed: true,
            ext_index: None,
            ext_offset: 0,
            logicals: Vec::new(),
        });
        self.nested_bsd = None;
        self.in_bsd = false;
        self.wipe_disk_pending = true;
        self.pending_part_wipes.clear();
        self.emit_info(
            sys,
            &format!("Created a new DOS (MBR) disklabel with disk identifier 0x{id:08x}."),
        );
    }

    fn create_gpt_label(&mut self, sys: &mut dyn Sys) {
        let tot = self.total_sectors();
        if tot < 68 {
            self.emit_warnx(sys, "Device is too small for GPT.");
            return;
        }
        let ssz = self.sector_size as usize;
        let mut pmbr = vec![0u8; 512];
        let mut e = make_mbr_entry(
            0,
            0xee,
            1,
            (tot - 1).min(u64::from(u32::MAX)) as u32,
            0,
            self.sectors,
            self.heads,
        );
        e[1] = 0x00;
        e[2] = 0x02;
        e[3] = 0x00;
        pmbr[446..462].copy_from_slice(&e);
        pmbr[510] = 0x55;
        pmbr[511] = 0xaa;

        let mut hdr = vec![0u8; ssz];
        hdr[0..8].copy_from_slice(GPT_HEADER_SIG);
        write_u32_le(&mut hdr, 8, 0x0001_0000);
        write_u32_le(&mut hdr, 12, 92);
        let mut guid = [0u8; 16];
        if crate::common::fill_random_checked(sys, &mut guid).is_err() {
            self.emit_warnx(sys, "failed to obtain random bytes for GPT disk GUID.");
            return;
        }
        guid[7] = (guid[7] & 0x0f) | 0x40;
        guid[8] = (guid[8] & 0x3f) | 0x80;
        hdr[56..72].copy_from_slice(&guid);

        let num_entries = 128usize;
        let entry_size = 128usize;
        let ents = vec![0u8; num_entries * entry_size];
        let entry_secs = (ents.len() as u64).div_ceil(self.sector_size);
        let first_usable = 2 + entry_secs;
        let last_usable = tot.saturating_sub(1 + entry_secs + 1);

        let mut gpt = GptLabel {
            pmbr,
            pri_hdr: hdr.clone(),
            bak_hdr: hdr,
            ents,
            num_entries,
            entry_size,
            first_usable,
            last_usable,
            changed: true,
        };
        gpt.sync_headers(tot, self.sector_size);
        let guid_str = String::from_utf8_lossy(&format_gpt_guid_upper(&guid)).into_owned();
        self.label = LabelState::Gpt(gpt);
        self.nested_bsd = None;
        self.in_bsd = false;
        self.wipe_disk_pending = true;
        self.pending_part_wipes.clear();
        self.emit_info(
            sys,
            &format!("Created a new GPT disklabel (GUID: {guid_str})."),
        );
    }

    fn create_sun_label(&mut self, sys: &mut dyn Sys) {
        let spc = self.spc();
        let cyls = if spc > 0 { self.total_sectors() / spc } else { 0 };
        self.cylinders = cyls.max(1);
        let mut buf = vec![0u8; 512];
        let lbl = format!(
            "Linux cyl {} alt 0 hd {} sec {}",
            self.cylinders, self.heads, self.sectors
        );
        let lbl_b = lbl.as_bytes();
        let copy_len = lbl_b.len().min(127);
        buf[..copy_len].copy_from_slice(&lbl_b[..copy_len]);
        write_u32_be(&mut buf, 128, SUN_VTOC_VERSION);
        write_u16_be(&mut buf, 140, SUN_MAXPARTITIONS as u16);
        write_u32_be(&mut buf, 188, SUN_VTOC_SANITY);
        write_u16_be(&mut buf, 420, 5400);
        write_u16_be(&mut buf, 422, self.cylinders as u16);
        write_u16_be(&mut buf, 424, 0);
        write_u16_be(&mut buf, 430, 1);
        write_u16_be(&mut buf, 432, self.cylinders as u16);
        write_u16_be(&mut buf, 434, 0);
        write_u16_be(&mut buf, 436, self.heads as u16);
        write_u16_be(&mut buf, 438, self.sectors as u16);
        write_u16_be(&mut buf, 508, SUN_LABEL_MAGIC);

        let sun = SunLabel { buf, changed: true };
        self.label = LabelState::Sun(sun);

        let total = self.cylinders * spc;
        let ndiv = if total >= 150 * 2048 {
            self.cylinders - (50 * 2048 / spc)
        } else {
            self.cylinders * 2 / 3
        };
        let split = ndiv * spc;
        self.sun_set_part(sys, 0, 0, split, SUN_TAG_LINUX_NATIVE);
        self.sun_set_part(sys, 1, split, total, SUN_TAG_LINUX_SWAP);
        if let LabelState::Sun(ref mut s) = self.label {
            let ioff = 142 + 4;
            let fl = read_u16_be(&s.buf, ioff + 2) | SUN_FLAG_UNMNT;
            write_u16_be(&mut s.buf, ioff + 2, fl);
        }
        self.sun_set_part(sys, 2, 0, total, SUN_TAG_WHOLEDISK);
        if let LabelState::Sun(ref mut s) = self.label {
            s.update_checksum();
        }
        self.nested_bsd = None;
        self.in_bsd = false;
        self.wipe_disk_pending = true;
        self.pending_part_wipes.clear();
        self.emit_info(sys, "Created a new Sun disklabel.");
    }

    fn sun_set_part(&mut self, sys: &mut dyn Sys, idx: usize, start: u64, stop: u64, sysid: u16) {
        let spc = self.spc();
        let ssz = self.sector_size;
        if let LabelState::Sun(ref mut sun) = self.label {
            let ioff = 142 + idx * 4;
            let poff = 444 + idx * 8;
            write_u16_be(&mut sun.buf, ioff, sysid);
            write_u16_be(&mut sun.buf, ioff + 2, 0);
            write_u32_be(&mut sun.buf, poff, (start / spc) as u32);
            write_u32_be(&mut sun.buf, poff + 4, stop.saturating_sub(start) as u32);
            sun.update_checksum();
            sun.changed = true;
        }
        let h = String::from_utf8_lossy(&ul_size_to_human(stop.saturating_sub(start) * ssz, true, true, false)).into_owned();
        if stop > start && sysid != SUN_TAG_WHOLEDISK {
            self.pending_part_wipes
                .push((start.saturating_mul(ssz), stop.saturating_sub(start).saturating_mul(ssz)));
        }
        self.emit_info(
            sys,
            &format!(
                "Created a new partition {} of type '{}' and of size {h}.",
                idx + 1,
                sun_type_name(sysid)
            ),
        );
    }

    fn wipe_signatures_in_range(
        &mut self,
        sys: &mut dyn Sys,
        fd: i32,
        base_off: u64,
        range_len: u64,
        include_pt: bool,
    ) -> Result<(), i32> {
        if range_len == 0 {
            return Ok(());
        }
        let mut to_wipe: Vec<(u64, usize, Vec<u8>)> = Vec::new();
        {
            let mut read_at = |off: u64, buf: &mut [u8]| -> usize {
                if off >= range_len {
                    return 0;
                }
                let max_n = (range_len - off).min(buf.len() as u64) as usize;
                pread_exact(sys, fd, base_off.saturating_add(off), &mut buf[..max_n])
            };
            for sb in probe_superblocks(range_len, &[], &mut read_at) {
                if !sb.magic_bytes.is_empty()
                    && sb.magic_offset.saturating_add(sb.magic_bytes.len() as u64) <= range_len
                {
                    to_wipe.push((
                        base_off.saturating_add(sb.magic_offset),
                        sb.magic_bytes.len(),
                        sb.fs_type.to_vec(),
                    ));
                }
            }
            if include_pt {
                let ssz = self.sector_size.max(512);
                let mut hidden: Vec<(u64, u64)> = Vec::new();
                for _ in 0..8 {
                    let Some(pt) = probe_partition_table(range_len, ssz, &hidden, None, |off, buf| {
                        read_at(off, buf)
                    }) else {
                        break;
                    };
                    if pt.magic_bytes.is_empty() {
                        break;
                    }
                    hidden.push((pt.magic_offset, pt.magic_bytes.len() as u64));
                    if pt.magic_offset.saturating_add(pt.magic_bytes.len() as u64) <= range_len {
                        to_wipe.push((
                            base_off.saturating_add(pt.magic_offset),
                            pt.magic_bytes.len(),
                            pt.scheme.to_vec(),
                        ));
                    }
                    if pt.scheme == b"gpt" && range_len >= ssz.saturating_mul(2) {
                        let bak_rel = (range_len / ssz - 1).saturating_mul(ssz);
                        let mut sig = [0u8; 8];
                        if read_at(bak_rel, &mut sig) == 8 && &sig == GPT_HEADER_SIG {
                            to_wipe.push((base_off.saturating_add(bak_rel), 8, b"gpt".to_vec()));
                        }
                    }
                }
            }
        }
        for (abs_off, len, kind) in to_wipe {
            let zeros = vec![0u8; len];
            pwrite_all(sys, fd, abs_off, &zeros)?;
            self.emit_info(
                sys,
                &format!(
                    "Removed {} signature at offset 0x{:x}.",
                    String::from_utf8_lossy(&kind),
                    abs_off
                ),
            );
        }
        Ok(())
    }

    fn write_label(&mut self, sys: &mut dyn Sys) -> Result<(), i32> {
        let Some(fd) = self.fd else {
            return Err(9);
        };
        if self.readonly {
            self.emit_warnx(sys, "Device is open in read-only mode.");
            return Err(30);
        }
        if self.in_bsd {
            if let Some(ref mut bsd) = self.nested_bsd {
                bsd.update_checksum();
                pwrite_all(sys, fd, bsd.dos_part_start * self.sector_size, &bsd.buf)?;
                bsd.changed = false;
            }
            if let Err(e) = sys.fsync_fd(fd, false) {
                if e != 22 && e != 38 {
                    self.emit_warnx(sys, "fsync failed.");
                    return Err(e);
                }
            }
            self.emit_info(sys, "The partition table has been altered.");
            return Ok(());
        }

        let wipe_disk_now = self.wipe_mode == WipeMode::Always
            || (self.wipe_disk_pending && self.wipe_mode == WipeMode::Auto);
        if wipe_disk_now {
            self.wipe_signatures_in_range(sys, fd, 0, self.total_bytes, true)?;
            self.wipe_disk_pending = false;
            if let LabelState::Dos(ref mut dos) = self.label {
                dos.non_pt_changed = true;
            }
        }

        let tot = self.total_sectors();
        let ssz = self.sector_size;
        match &mut self.label {
            LabelState::None => {}
            LabelState::Dos(dos) => {
                let mbr_changed = dos.non_pt_changed || dos.primary_changed.iter().any(|&c| c);
                if mbr_changed {
                    dos.mbr[510] = 0x55;
                    dos.mbr[511] = 0xaa;
                    pwrite_all(sys, fd, 0, &dos.mbr)?;
                    dos.non_pt_changed = false;
                    dos.primary_changed = [false; 4];
                }
                if dos.logicals.is_empty() {
                    if let Some(eidx) = dos.ext_index {
                        let e = dos.primary_slice(eidx);
                        let off = u64::from(read_u32_le(e, 8));
                        if off != 0 {
                            let mut empty = [0u8; 512];
                            empty[510] = 0x55;
                            empty[511] = 0xaa;
                            pwrite_all(sys, fd, off * ssz, &empty)?;
                        }
                    }
                } else {
                    for log in &mut dos.logicals {
                        if log.changed && log.offset != 0 {
                            log.buf[510] = 0x55;
                            log.buf[511] = 0xaa;
                            pwrite_all(sys, fd, log.offset * ssz, &log.buf)?;
                            log.changed = false;
                        }
                    }
                }
            }
            LabelState::Gpt(gpt) => {
                gpt.sync_headers(tot, ssz);
                pwrite_all(sys, fd, 0, &gpt.pmbr)?;
                let arysz = gpt.num_entries * gpt.entry_size;
                let entry_secs = (arysz as u64).div_ceil(ssz);
                let bak_hdr_lba = tot.saturating_sub(1);
                let bak_ent_lba = bak_hdr_lba.saturating_sub(entry_secs);
                pwrite_all(sys, fd, ssz, &gpt.pri_hdr)?;
                pwrite_all(sys, fd, 2 * ssz, &gpt.ents[..arysz])?;
                pwrite_all(sys, fd, bak_ent_lba * ssz, &gpt.ents[..arysz])?;
                pwrite_all(sys, fd, bak_hdr_lba * ssz, &gpt.bak_hdr)?;
                gpt.changed = false;
            }
            LabelState::Sun(sun) => {
                sun.update_checksum();
                pwrite_all(sys, fd, 0, &sun.buf)?;
                sun.changed = false;
            }
        }
        if self.wipe_parts_mode == WipeMode::Always {
            let pending = core::mem::take(&mut self.pending_part_wipes);
            for (p_off, p_len) in pending {
                self.wipe_signatures_in_range(sys, fd, p_off, p_len, true)?;
            }
        } else {
            self.pending_part_wipes.clear();
        }
        if let Err(e) = sys.fsync_fd(fd, false) {
            if e != 22 && e != 38 {
                self.emit_warnx(sys, "fsync failed.");
                return Err(e);
            }
        }
        self.emit_info(sys, "The partition table has been altered.");
        if let Ok(st) = sys.fstat_fd(fd) {
            if (st.mode & 0o170000) == 0o060000 {
                self.emit_info(sys, "Calling ioctl() to re-read partition table.");
                const BLKRRPART: u64 = 0x125f;
                if let Err(e) = sys.ioctl_val(fd, BLKRRPART, 0) {
                    if e != 38 {
                        self.emit_warnx(
                            sys,
                            "Re-reading the partition table failed.: Device or resource busy",
                        );
                        return Err(e);
                    }
                }
                self.emit_info(sys, "Syncing disks.");
                sys.sync_all();
            }
        }
        Ok(())
    }

    fn dos_ranges_used(&self, logical: bool) -> Vec<(u64, u64)> {
        let LabelState::Dos(ref dos) = self.label else {
            return Vec::new();
        };
        let flba = self.dos_first_lba();
        let mut ranges = Vec::new();
        if logical {
            for log in &dos.logicals {
                let e = &log.buf[446..462];
                if !dos_entry_is_used(e) {
                    continue;
                }
                let st = log.offset + u64::from(read_u32_le(e, 8));
                let nr = u64::from(read_u32_le(e, 12));
                let end = st + nr - 1;
                let r_start = if log.offset != 0 { st.saturating_sub(flba) } else { st };
                let r_end = end + flba;
                ranges.push((r_start, r_end));
            }
        } else {
            for i in 0..4usize {
                let e = dos.primary_slice(i);
                if !dos_entry_is_used(e) {
                    continue;
                }
                let st = u64::from(read_u32_le(e, 8));
                let nr = u64::from(read_u32_le(e, 12));
                ranges.push((st, st + nr - 1));
            }
        }
        ranges
    }

    fn dos_disk_limits(&self, logical: bool) -> Option<(u64, u64)> {
        let LabelState::Dos(ref dos) = self.label else {
            return None;
        };
        let flba = self.dos_first_lba();
        if logical {
            let eidx = dos.ext_index?;
            let e = dos.primary_slice(eidx);
            let ext_st = u64::from(read_u32_le(e, 8));
            let ext_nr = u64::from(read_u32_le(e, 12));
            Some((ext_st + flba, ext_st + ext_nr - 1))
        } else {
            let last = if self.use_cylinders || self.total_sectors() == 0 {
                self.spc().saturating_mul(self.cylinders).saturating_sub(1)
            } else {
                self.total_sectors().saturating_sub(1)
            };
            Some((flba, last.min(u64::from(u32::MAX) - 1)))
        }
    }

    fn dos_first_free(&self, logical: bool, mut s: u64, end: u64) -> Option<u64> {
        let used = self.dos_ranges_used(logical);
        loop {
            let mut moved = false;
            for &(rs, re) in &used {
                if s >= rs && s <= re {
                    s = re + 1;
                    if s > end {
                        return None;
                    }
                    moved = true;
                }
            }
            if !moved {
                return (s <= end).then_some(s);
            }
        }
    }

    fn dos_last_free_in_range(&self, logical: bool, begin: u64, end: u64) -> Option<u64> {
        let LabelState::Dos(ref dos) = self.label else {
            return None;
        };
        let flba = self.dos_first_lba();
        let mut last = end;
        loop {
            let mut moved = false;
            let ranges: Vec<(u64, u64)> = if logical {
                dos.logicals
                    .iter()
                    .filter(|log| dos_entry_is_used(&log.buf[446..462]))
                    .map(|log| {
                        let e = &log.buf[446..462];
                        let st = log.offset + u64::from(read_u32_le(e, 8));
                        let nr = u64::from(read_u32_le(e, 12));
                        (
                            if log.offset != 0 { st.saturating_sub(flba) } else { st },
                            st + nr - 1,
                        )
                    })
                    .collect()
            } else {
                (0..4usize)
                    .filter_map(|i| {
                        let e = dos.primary_slice(i);
                        if dos_entry_is_used(e) {
                            let st = u64::from(read_u32_le(e, 8));
                            let nr = u64::from(read_u32_le(e, 12));
                            Some((st, st + nr - 1))
                        } else {
                            None
                        }
                    })
                    .collect()
            };
            for (rs, re) in ranges {
                if last >= rs && last <= re {
                    if rs <= begin {
                        return None;
                    }
                    last = rs - 1;
                    moved = true;
                }
            }
            if !moved {
                return Some(last);
            }
        }
    }

    fn dos_last_free(&self, logical: bool, start: u64, limit: u64) -> Option<u64> {
        let used = self.dos_ranges_used(logical);
        let mut stop = limit;
        for &(rs, re) in &used {
            if start >= rs && start <= re {
                return None;
            }
            if rs > start && rs - 1 < stop {
                stop = rs - 1;
            }
        }
        (stop >= start).then_some(stop)
    }

    fn dos_align_stop(&self, stop: u64, start: u64, limit: u64) -> u64 {
        let g = self.grain_sectors();
        if g <= 1 || stop >= limit || stop.saturating_sub(start) < g {
            return stop.min(limit);
        }
        let a_start = start.div_ceil(g) * g;
        let a_stop = (limit / g) * g;
        if a_start + g > a_stop {
            return stop.min(limit);
        }
        let mut aligned = ((stop + g / 2) / g) * g;
        if aligned < a_start {
            aligned = a_start;
        }
        if aligned > a_stop {
            aligned = a_stop;
        }
        if aligned > start {
            (aligned - 1).min(limit)
        } else {
            aligned.min(limit)
        }
    }

    fn dos_add_partition(&mut self, sys: &mut dyn Sys) {
        let (free_p, used_p, has_ext, ext_off) = match &self.label {
            LabelState::Dos(dos) => {
                let mut u = 0usize;
                for i in 0..4usize {
                    if dos_entry_is_used(dos.primary_slice(i)) {
                        u += 1;
                    }
                }
                (4 - u, u, dos.ext_index.is_some(), dos.ext_offset)
            }
            _ => return,
        };

        let grain = self.grain_sectors();
        let free_sectors = if let Some((rlow, rhigh)) = self.dos_disk_limits(false) {
            let mut used = self.dos_ranges_used(false);
            used.sort_by_key(|r| r.0);
            let mut first = rlow;
            let mut has_gap = false;
            for (ps, pe) in used {
                if first + grain <= ps {
                    has_gap = true;
                    break;
                }
                if pe + 1 > first {
                    first = pe + 1;
                }
            }
            has_gap || (first + grain - 1 <= rhigh)
        } else {
            false
        };

        let mut is_logical = false;
        let mut is_ext = false;
        if free_p == 0 || !free_sectors {
            if !has_ext {
                if free_p > 0 {
                    self.emit_info(sys, "All space for primary partitions is in use.");
                } else {
                    self.emit_info(
                        sys,
                        "To create more partitions, first replace a primary with an extended partition.",
                    );
                }
                return;
            }
            let nidx = match &self.label {
                LabelState::Dos(dos) => 5 + dos.logicals.len(),
                _ => 5,
            };
            if free_p == 0 {
                self.emit_info(sys, "All primary partitions are in use.");
            } else {
                self.emit_info(sys, "All space for primary partitions is in use.");
            }
            self.emit_info(sys, &format!("Adding logical partition {nidx}"));
            is_logical = true;
        } else {
            self.info_count = 0;
            let dflt = if !has_ext && free_p == 1 { 'e' } else { 'p' };
            let ext_cnt = usize::from(has_ext);
            let pri_only = used_p - ext_cnt;
            let mut prompt = format!("Partition type\n   p   primary ({pri_only} primary, {ext_cnt} extended, {free_p} free)\n");
            if has_ext {
                prompt.push_str("   l   logical (numbered from 5)\n");
            } else {
                prompt.push_str("   e   extended (container for logical partitions)\n");
            }
            prompt.push_str(&format!("Select (default {dflt}): "));
            loop {
                let Some(reply) = self.read_reply(sys, &prompt) else {
                    return;
                };
                let t = reply.trim();
                let ch = if t.is_empty() {
                    self.emit_info(sys, &format!("Using default response {dflt}."));
                    dflt
                } else {
                    t.chars().next().unwrap_or(' ').to_ascii_lowercase()
                };
                if ch == 'p' {
                    break;
                } else if !has_ext && ch == 'e' {
                    is_ext = true;
                    break;
                } else if has_ext && ch == 'l' {
                    is_logical = true;
                    break;
                }
                self.emit_warnx(sys, "Value out of range.");
            }
        }

        let slot = if is_logical {
            match &self.label {
                LabelState::Dos(dos) => 4 + dos.logicals.len(),
                _ => return,
            }
        } else {
            let Some(pno) = self.ask_partnum(sys, true) else {
                return;
            };
            pno - 1
        };

        let Some((range_low, range_high)) = self.dos_disk_limits(is_logical) else {
            return;
        };
        let Some(high_free) = self.dos_last_free_in_range(is_logical, range_low, range_high) else {
            self.emit_warnx(sys, "No free sectors available.");
            return;
        };

        let mut start;
        let query_first = if self.use_cylinders { "First cylinder" } else { "First sector" };
        loop {
            let Some(free_s) = self.dos_first_free(is_logical, range_low, range_high) else {
                self.emit_warnx(sys, "No free sectors available.");
                return;
            };
            let Some(free_end) = self.dos_last_free(is_logical, free_s, high_free) else {
                self.emit_warnx(sys, "No free sectors available.");
                return;
            };
            let g = self.grain_sectors();
            let dflt_s = if g > 1 {
                let cand = free_s.div_ceil(g) * g;
                if cand <= free_end { cand } else { free_s }
            } else {
                free_s
            };
            let Some(ans) = self.ask_number(
                sys,
                query_first,
                self.cround(free_s),
                self.cround(dflt_s),
                self.cround(high_free),
                None,
            ) else {
                return;
            };
            let cand = if self.use_cylinders {
                (ans - 1).saturating_mul(self.spc()).max(free_s)
            } else {
                ans
            };
            if self.dos_first_free(is_logical, cand, high_free) == Some(cand) {
                start = cand;
                break;
            }
            self.emit_info(sys, &format!("Sector {cand} is already allocated."));
        }

        let mut ebr_offset = 0u64;
        if is_logical {
            let flba = self.dos_first_lba();
            let is_first_log = match &self.label {
                LabelState::Dos(dos) => dos.logicals.is_empty(),
                _ => false,
            };
            if is_first_log {
                ebr_offset = ext_off;
            } else {
                ebr_offset = start.saturating_sub(flba);
                if ebr_offset == ext_off {
                    ebr_offset += 1;
                    if flba == 1 {
                        start += 1;
                    }
                }
            }
        }

        let Some(limit) = self.dos_last_free(is_logical, start, range_high) else {
            self.emit_warnx(sys, "No free sectors available.");
            return;
        };

        let (mut stop, isrel) = if self.cround(start) == self.cround(limit) {
            (limit, false)
        } else {
            let query_last = if self.use_cylinders {
                "Last cylinder, +/-cylinders or +/-size{K,M,G,T,P}"
            } else {
                "Last sector, +/-sectors or +/-size{K,M,G,T,P}"
            };
            let unit_bytes = self.sector_size * self.units_per_sector();
            let Some((raw_end, rel)) = self.ask_offset(
                sys,
                query_last,
                self.cround(start),
                self.cround(limit),
                self.cround(limit),
                self.cround(start),
                unit_bytes,
                true,
            ) else {
                return;
            };
            let s = if self.use_cylinders {
                raw_end.saturating_mul(self.spc()).saturating_sub(1).min(limit)
            } else {
                raw_end
            };
            (s, rel)
        };

        if isrel {
            stop = self.dos_align_stop(stop, start, limit);
        }

        let sys_ind = if is_ext { 0x05 } else { 0x83 };
        let secs = self.sectors;
        let hds = self.heads;
        if let LabelState::Dos(ref mut dos) = self.label {
            if is_logical {
                let mut ebr = vec![0u8; self.sector_size as usize];
                let e1 = make_mbr_entry(0, sys_ind, (start - ebr_offset) as u32, (stop - start + 1) as u32, ebr_offset, secs, hds);
                ebr[446..462].copy_from_slice(&e1);
                ebr[510] = 0x55;
                ebr[511] = 0xaa;
                if let Some(prev) = dos.logicals.last_mut() {
                    let link = make_mbr_entry(
                        0,
                        0x05,
                        (ebr_offset - ext_off) as u32,
                        (stop - ebr_offset + 1) as u32,
                        ext_off,
                        secs,
                        hds,
                    );
                    prev.buf[462..478].copy_from_slice(&link);
                    prev.changed = true;
                }
                dos.logicals.push(DosLogical {
                    offset: ebr_offset,
                    buf: ebr,
                    changed: true,
                });
            } else {
                let e = make_mbr_entry(0, sys_ind, start as u32, (stop - start + 1) as u32, 0, secs, hds);
                dos.primary_slice_mut(slot).copy_from_slice(&e);
                dos.primary_changed[slot] = true;
                if is_ext {
                    dos.ext_index = Some(slot);
                    dos.ext_offset = start;
                }
            }
        }
        let h = String::from_utf8_lossy(&ul_size_to_human((stop - start + 1) * self.sector_size, true, true, false)).into_owned();
        if !is_ext {
            self.pending_part_wipes.push((
                start.saturating_mul(self.sector_size),
                (stop - start + 1).saturating_mul(self.sector_size),
            ));
        }
        self.emit_info(
            sys,
            &format!(
                "Created a new partition {} of type '{}' and of size {h}.",
                slot + 1,
                dos_type_name(sys_ind)
            ),
        );
    }

    fn dos_delete_partition(&mut self, sys: &mut dyn Sys) {
        let Some(pno) = self.ask_partnum(sys, false) else {
            return;
        };
        let secs = self.sectors;
        let hds = self.heads;
        if let LabelState::Dos(ref mut dos) = self.label {
            if pno <= 4 {
                let idx = pno - 1;
                dos.primary_slice_mut(idx).fill(0);
                dos.primary_changed[idx] = true;
                if dos.ext_index == Some(idx) {
                    dos.logicals.clear();
                    dos.ext_index = None;
                    dos.ext_offset = 0;
                }
            } else {
                let lidx = pno - 5;
                if lidx >= dos.logicals.len() {
                    return;
                }
                let q: [u8; 16] = dos.logicals[lidx].buf[462..478].try_into().unwrap_or([0; 16]);
                let del_offset = dos.logicals[lidx].offset;
                if q[4] == 0 && lidx > 0 {
                    dos.logicals.remove(lidx);
                    dos.logicals[lidx - 1].buf[462..478].fill(0);
                    dos.logicals[lidx - 1].changed = true;
                } else if dos.logicals.len() == 1 {
                    dos.logicals.clear();
                    if let Some(eidx) = dos.ext_index {
                        dos.primary_changed[eidx] = true;
                    }
                } else if lidx > 0 {
                    let mut p = q;
                    mbr_sync_chs(&mut p, del_offset, secs, hds);
                    dos.logicals[lidx - 1].buf[462..478].copy_from_slice(&p);
                    dos.logicals[lidx - 1].changed = true;
                    dos.logicals.remove(lidx);
                } else {
                    let abs_st = dos.logicals[1].offset + u64::from(read_u32_le(&dos.logicals[1].buf, 454));
                    write_u32_le(&mut dos.logicals[1].buf, 454, (abs_st - dos.ext_offset) as u32);
                    dos.logicals[1].offset = dos.ext_offset;
                    dos.logicals[1].changed = true;
                    dos.logicals.remove(0);
                }
            }
            self.emit_info(sys, &format!("Partition {pno} has been deleted."));
        }
    }

    fn dos_reorder(&mut self, sys: &mut dyn Sys) {
        let secs = self.sectors;
        let hds = self.heads;
        let flba = self.dos_first_lba();
        let LabelState::Dos(ref mut dos) = self.label else {
            return;
        };

        let mut changed = false;
        let mut loop_again = true;
        while loop_again {
            loop_again = false;
            for i in 0..4usize {
                for j in (i + 1)..4usize {
                    let ei = dos.primary_slice(i);
                    let ej = dos.primary_slice(j);
                    if dos_entry_is_used(ei) && dos_entry_is_used(ej) {
                        if read_u32_le(ej, 8) < read_u32_le(ei, 8) {
                            let a: [u8; 16] = ei.try_into().unwrap_or([0; 16]);
                            let b: [u8; 16] = ej.try_into().unwrap_or([0; 16]);
                            dos.primary_slice_mut(i).copy_from_slice(&b);
                            dos.primary_slice_mut(j).copy_from_slice(&a);
                            dos.primary_changed[i] = true;
                            dos.primary_changed[j] = true;
                            if dos.ext_index == Some(i) {
                                dos.ext_index = Some(j);
                            } else if dos.ext_index == Some(j) {
                                dos.ext_index = Some(i);
                            }
                            changed = true;
                            loop_again = true;
                        }
                    }
                }
            }
        }

        if dos.logicals.len() > 1 {
            let mut items: Vec<(u64, u32, u8, u8)> = dos
                .logicals
                .iter()
                .map(|log| {
                    let e = &log.buf[446..462];
                    let st = log.offset + u64::from(read_u32_le(e, 8));
                    let nr = read_u32_le(e, 12);
                    (st, nr, e[0], e[4])
                })
                .collect();
            let sorted_already = items.windows(2).all(|w| w[0].0 <= w[1].0);
            if !sorted_already {
                items.sort_by_key(|it| it.0);
                let ext_off = dos.ext_offset;
                let mut rebuilt = Vec::with_capacity(items.len());
                for (idx, &(abs_st, nr, boot, ty)) in items.iter().enumerate() {
                    let off = if idx == 0 {
                        ext_off
                    } else {
                        let mut o = abs_st.saturating_sub(flba);
                        if o == ext_off {
                            o += 1;
                        }
                        o
                    };
                    let mut buf = vec![0u8; self.sector_size as usize];
                    let e1 = make_mbr_entry(boot, ty, (abs_st - off) as u32, nr, off, secs, hds);
                    buf[446..462].copy_from_slice(&e1);
                    buf[510] = 0x55;
                    buf[511] = 0xaa;
                    rebuilt.push((off, abs_st + u64::from(nr) - 1, buf));
                }
                let mut out_logs = Vec::with_capacity(rebuilt.len());
                for idx in 0..rebuilt.len() {
                    let off = rebuilt[idx].0;
                    let mut buf = rebuilt[idx].2.clone();
                    if idx + 1 < rebuilt.len() {
                        let nxt_off = rebuilt[idx + 1].0;
                        let nxt_end = rebuilt[idx + 1].1;
                        let link = make_mbr_entry(
                            0,
                            0x05,
                            (nxt_off - ext_off) as u32,
                            (nxt_end - nxt_off + 1) as u32,
                            ext_off,
                            secs,
                            hds,
                        );
                        buf[462..478].copy_from_slice(&link);
                    }
                    out_logs.push(DosLogical {
                        offset: off,
                        buf,
                        changed: true,
                    });
                }
                dos.logicals = out_logs;
                changed = true;
            }
        }
        if changed {
            self.emit_info(sys, "Done.");
        } else {
            self.emit_info(sys, "Nothing to do. Ordering is correct already.");
        }
    }

    fn gpt_free_segments(&self) -> Vec<(u64, u64)> {
        let LabelState::Gpt(ref gpt) = self.label else {
            return Vec::new();
        };
        let mut used: Vec<(u64, u64)> = Vec::new();
        for i in 0..gpt.num_entries {
            if gpt.entry_used(i) {
                used.push(gpt.entry_lbas(i));
            }
        }
        used.sort_by_key(|u| u.0);
        let mut segs = Vec::new();
        let mut cur = gpt.first_usable;
        for (us, ue) in used {
            if us > cur {
                segs.push((cur, us - 1));
            }
            if ue + 1 > cur {
                cur = ue + 1;
            }
        }
        if cur <= gpt.last_usable {
            segs.push((cur, gpt.last_usable));
        }
        segs
    }

    fn gpt_add_partition(&mut self, sys: &mut dyn Sys) {
        let Some(pno) = self.ask_partnum(sys, true) else {
            return;
        };
        let slot = pno - 1;
        let segs = self.gpt_free_segments();
        if segs.is_empty() {
            self.emit_warnx(sys, "No free sectors available.");
            return;
        }
        let disk_f = segs.first().map(|s| s.0).unwrap_or(34);
        let disk_l = segs.last().map(|s| s.1).unwrap_or(34);
        let largest = *segs.iter().max_by_key(|s| s.1 - s.0 + 1).unwrap_or(&(disk_f, disk_l));
        let g = (1_048_576 / self.sector_size).max(1);
        let dflt_f = {
            let aligned = largest.0.div_ceil(g) * g;
            if aligned <= largest.1 { aligned } else { largest.0 }
        };

        let user_f;
        loop {
            let Some(ans) = self.ask_number(sys, "First sector", disk_f, dflt_f, disk_l, None) else {
                return;
            };
            if let Some(seg) = segs.iter().find(|s| ans >= s.0 && ans <= s.1) {
                let _ = seg;
                user_f = ans;
                break;
            }
            self.emit_warnx(sys, &format!("Sector {ans} already used."));
        }

        let max_l = segs
            .iter()
            .find(|s| user_f >= s.0 && user_f <= s.1)
            .map(|s| s.1)
            .unwrap_or(disk_l);
        let last_usable = match &self.label {
            LabelState::Gpt(gpt) => gpt.last_usable,
            _ => max_l,
        };
        let dflt_l = if max_l == last_usable && max_l >= user_f + g {
            let a = (max_l / g) * g;
            if a > user_f { a - 1 } else { max_l }
        } else {
            max_l
        };

        let Some((raw_l, isrel)) = self.ask_offset(
            sys,
            "Last sector, +/-sectors or +/-size{K,M,G,T,P}",
            user_f,
            dflt_l,
            max_l,
            user_f,
            self.sector_size,
            true,
        ) else {
            return;
        };

        let user_l = if isrel {
            let mut aligned = ((raw_l + g / 2) / g) * g;
            if aligned > dflt_l + 1 {
                aligned = ((dflt_l + 1) / g) * g;
            }
            if aligned > user_f {
                (aligned - 1).min(max_l)
            } else {
                raw_l.min(max_l)
            }
        } else {
            raw_l.min(max_l)
        };

        let mut pguid = [0u8; 16];
        if crate::common::fill_random_checked(sys, &mut pguid).is_err() {
            self.emit_warnx(sys, "failed to obtain random bytes for GPT partition GUID.");
            return;
        }
        pguid[7] = (pguid[7] & 0x0f) | 0x40;
        pguid[8] = (pguid[8] & 0x3f) | 0x80;
        let tguid = parse_gpt_guid(GPT_DEFAULT_TYPE.as_bytes()).unwrap_or([0; 16]);
        if let LabelState::Gpt(ref mut gpt) = self.label {
            let e = gpt.entry_slice_mut(slot);
            e.fill(0);
            e[..16].copy_from_slice(&tguid);
            e[16..32].copy_from_slice(&pguid);
            write_u64_le(e, 32, user_f);
            write_u64_le(e, 40, user_l);
            gpt.changed = true;
        }
        let h = String::from_utf8_lossy(&ul_size_to_human((user_l - user_f + 1) * self.sector_size, true, true, false)).into_owned();
        self.pending_part_wipes.push((
            user_f.saturating_mul(self.sector_size),
            (user_l - user_f + 1).saturating_mul(self.sector_size),
        ));
        self.emit_info(
            sys,
            &format!("Created a new partition {pno} of type 'Linux filesystem' and of size {h}."),
        );
    }

    fn gpt_resize_partition(&mut self, sys: &mut dyn Sys) {
        let Some(pno) = self.ask_partnum(sys, false) else {
            return;
        };
        let slot = pno - 1;
        let (st, cur_end, max_secs) = {
            let LabelState::Gpt(ref gpt) = self.label else {
                return;
            };
            if !gpt.entry_used(slot) {
                return;
            }
            let (s, e) = gpt.entry_lbas(slot);
            let mut upper = gpt.last_usable;
            for i in 0..gpt.num_entries {
                if i != slot && gpt.entry_used(i) {
                    let (os, _) = gpt.entry_lbas(i);
                    if os > s && os - 1 < upper {
                        upper = os - 1;
                    }
                }
            }
            (s, e, upper - s + 1)
        };
        let _ = cur_end;
        let max_bytes = max_secs * self.sector_size;
        let dflt_str = String::from_utf8_lossy(&ul_size_to_human(max_bytes, false, false, false)).into_owned();
        let query = format!("New <size>{{K,M,G,T,P}} in bytes or <size>S in sectors (default {dflt_str})");
        let Some(reply) = self.ask_string(sys, &query) else {
            return;
        };
        let t = reply.trim();
        let new_secs = if t.is_empty() {
            max_secs
        } else if t.ends_with(['s', 'S']) {
            match t[..t.len() - 1].trim().parse::<u64>() {
                Ok(v) if v >= 1 && v <= max_secs => v,
                _ => {
                    self.emit_warnx(sys, "Invalid size");
                    return;
                }
            }
        } else {
            match parse_ul_size_or_err(&self.prog, t.as_bytes(), b"Invalid size") {
                Ok(bytes) => {
                    let secs = bytes / self.sector_size;
                    if secs >= 1 && secs <= max_secs {
                        secs
                    } else {
                        self.emit_warnx(sys, "Invalid size");
                        return;
                    }
                }
                Err(_) => {
                    self.emit_warnx(sys, "Invalid size");
                    return;
                }
            }
        };
        if let LabelState::Gpt(ref mut gpt) = self.label {
            write_u64_le(gpt.entry_slice_mut(slot), 40, st + new_secs - 1);
            gpt.changed = true;
        }
        self.emit_info(sys, &format!("Partition {pno} has been resized."));
    }

    fn change_part_type(&mut self, sys: &mut dyn Sys) {
        let Some(pno) = self.ask_partnum(sys, false) else {
            return;
        };
        let is_gpt = matches!(self.label, LabelState::Gpt(_));
        let query = if is_gpt {
            "\nPartition type or alias (type L to list all): "
        } else {
            "\nHex code or alias (type L to list all): "
        };
        loop {
            let Some(reply) = self.read_reply(sys, query) else {
                return;
            };
            let t = reply.trim();
            if t.eq_ignore_ascii_case("l") {
                continue;
            }
            if t.is_empty() {
                continue;
            }
            match &mut self.label {
                LabelState::Dos(dos) => {
                    let Ok(code) = u8::from_str_radix(t.trim_start_matches("0x"), 16) else {
                        continue;
                    };
                    if pno <= 4 {
                        dos.primary_slice_mut(pno - 1)[4] = code;
                        dos.primary_changed[pno - 1] = true;
                    } else if let Some(log) = dos.logicals.get_mut(pno - 5) {
                        log.buf[450] = code;
                        log.changed = true;
                    }
                    self.emit_info(
                        sys,
                        &format!("Changed type of partition 'Linux' to '{}'.", dos_type_name(code)),
                    );
                    return;
                }
                LabelState::Gpt(gpt) => {
                    let guid = if let Ok(seq) = t.parse::<usize>() {
                        gpt_part_type_guid_by_seq(seq)
                    } else {
                        resolve_gpt_part_type_guid(t.as_bytes())
                    };
                    let Some(g) = guid else {
                        continue;
                    };
                    gpt.entry_slice_mut(pno - 1)[..16].copy_from_slice(&g);
                    gpt.changed = true;
                    let gstr = String::from_utf8_lossy(&format_gpt_guid_upper(&g)).into_owned();
                    let name = String::from_utf8_lossy(gpt_part_type_name(gstr.as_bytes())).into_owned();
                    self.emit_info(sys, &format!("Changed type of partition to '{name}'."));
                    return;
                }
                LabelState::Sun(sun) => {
                    let Ok(code) = u16::from_str_radix(t.trim_start_matches("0x"), 16) else {
                        continue;
                    };
                    let ioff = 142 + (pno - 1) * 4;
                    write_u16_be(&mut sun.buf, ioff, code);
                    sun.update_checksum();
                    sun.changed = true;
                    self.emit_info(
                        sys,
                        &format!("Changed type of partition to '{}'.", sun_type_name(code)),
                    );
                    return;
                }
                LabelState::None => return,
            }
        }
    }

    fn sun_add_partition(&mut self, sys: &mut dyn Sys) {
        let Some(pno) = self.ask_partnum(sys, true) else {
            return;
        };
        let n = pno - 1;
        let spc = self.spc();
        let disk_end = self.cylinders * spc;

        let mut starts = [0u64; SUN_MAXPARTITIONS];
        let mut lens = [0u64; SUN_MAXPARTITIONS];
        let mut whole_in_use = false;
        if let LabelState::Sun(ref sun) = self.label {
            for i in 0..SUN_MAXPARTITIONS {
                let (id, _, sc, ns) = sun.part_info(i);
                if ns != 0 && id != SUN_TAG_WHOLEDISK {
                    starts[i] = u64::from(sc) * spc;
                    lens[i] = u64::from(ns);
                }
                if id == SUN_TAG_WHOLEDISK && ns != 0 && i == 2 {
                    whole_in_use = true;
                }
            }
        }
        let _ = whole_in_use;

        let mut start = 0u64;
        loop {
            let mut moved = false;
            for i in 0..SUN_MAXPARTITIONS {
                if lens[i] > 0 && start >= starts[i] && start < starts[i] + lens[i] {
                    start = starts[i] + lens[i];
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }
        let mut stop = disk_end;
        for i in 0..SUN_MAXPARTITIONS {
            if lens[i] > 0 && starts[i] > start && starts[i] < stop {
                stop = starts[i];
            }
        }

        let low_u = if n == 2 { 0 } else { self.scround(start) };
        let dflt_u = low_u;
        let high_u = self.scround(stop);
        let q1 = if self.use_cylinders { "First cylinder" } else { "First sector" };
        let Some(f_ans) = self.ask_number(sys, q1, low_u, dflt_u, high_u, None) else {
            return;
        };
        let first = if self.use_cylinders { f_ans * spc } else { f_ans };

        let mut seg_stop = disk_end;
        for i in 0..SUN_MAXPARTITIONS {
            if lens[i] > 0 && starts[i] > first && starts[i] < seg_stop {
                seg_stop = starts[i];
            }
        }
        let unit_s = if self.use_cylinders { "cylinder" } else { "sector" };
        let unit_p = if self.use_cylinders { "cylinders" } else { "sectors" };
        let q2 = format!("Last {unit_s} or +/-{unit_p} or +/-size{{K,M,G,T,P}}");
        let Some((l_ans, _)) = self.ask_offset(
            sys,
            &q2,
            self.scround(first),
            self.scround(seg_stop),
            self.scround(seg_stop),
            self.scround(first),
            self.sector_size * self.units_per_sector(),
            true,
        ) else {
            return;
        };
        let last = if self.use_cylinders { l_ans * spc } else { l_ans };
        let sysid = if n == 2 && first == 0 && last >= disk_end {
            SUN_TAG_WHOLEDISK
        } else {
            SUN_TAG_LINUX_NATIVE
        };
        self.sun_set_part(sys, n, first, last, sysid);
    }

    fn enter_nested_bsd(&mut self, sys: &mut dyn Sys) {
        let Some(fd) = self.fd else {
            return;
        };
        let LabelState::Dos(ref dos) = self.label else {
            return;
        };
        let mut found = None;
        for i in 0..4usize {
            let e = dos.primary_slice(i);
            if is_bsd_dos_type(e[4]) && read_u32_le(e, 12) != 0 {
                found = Some((i, u64::from(read_u32_le(e, 8)), u64::from(read_u32_le(e, 12))));
                break;
            }
        }
        let Some((idx, dstart, dsize)) = found else {
            self.emit_warnx(sys, "There is no *BSD partition on this device.");
            return;
        };
        let mut buf = [0u8; BSD_BBSIZE];
        let _ = pread_exact(sys, fd, dstart * self.sector_size, &mut buf);
        let mut bsd = BsdLabel {
            dos_part_idx: idx,
            dos_part_start: dstart,
            dos_part_size: dsize,
            buf,
            changed: false,
        };
        if !bsd.is_valid() {
            let partdev = fdisk_partname(&String::from_utf8_lossy(&self.dev), (idx + 1) as u32);
            self.emit_info(sys, &format!("The device {partdev} does not contain BSD disklabel."));
            let Some(true) = self.ask_yesno(sys, "Do you want to create a BSD disklabel?") else {
                return;
            };
            bsd.buf = [0u8; BSD_BBSIZE];
            let dtype: u16 = if self.dev.starts_with(b"/dev/sd") { 4 } else { 6 };
            let spc = self.spc() as u32;
            let spu = spc.saturating_mul(self.cylinders as u32);
            {
                let lb = bsd.label_bytes_mut();
                write_u32_le(lb, 0, BSD_DISKMAGIC);
                write_u16_le(lb, 4, dtype);
                write_u32_le(lb, 40, 512);
                write_u32_le(lb, 44, self.sectors as u32);
                write_u32_le(lb, 48, self.heads as u32);
                write_u32_le(lb, 52, self.cylinders as u32);
                write_u32_le(lb, 56, spc);
                write_u32_le(lb, 60, spu);
                write_u16_le(lb, 72, 3600);
                write_u16_le(lb, 74, 1);
                write_u32_le(lb, 88, BSD_D_DOSPART);
                write_u32_le(lb, 132, BSD_DISKMAGIC);
                write_u16_le(lb, 138, 4);
                write_u32_le(lb, 140, BSD_BBSIZE as u32);
                write_u32_le(lb, 144, BSD_SBSIZE as u32);
            }
            bsd.set_slice(2, dsize as u32, dstart as u32, 0);
            bsd.set_slice(3, spu, 0, 0);
            bsd.update_checksum();
            bsd.changed = true;
        }
        self.nested_bsd = Some(bsd);
        self.in_bsd = true;
        self.emit_info(sys, "Entering nested BSD disklabel.");
    }

    fn bsd_list_types(&self, sys: &mut dyn Sys) {
        let ntypes = BSD_FSTYPES.len();
        let mut last = [0usize; 4];
        let mut done = 0usize;
        for col in (0..4usize).rev() {
            done += (ntypes + col - done) / (col + 1);
            last[3 - col] = done;
        }
        let mut col = 0usize;
        let mut row = 0usize;
        let mut next = 0usize;
        let mut out = String::new();
        while row < last[0] {
            let (code, name) = BSD_FSTYPES[next];
            if col > 0 {
                out.push_str("  ");
            } else {
                out.push('\n');
            }
            out.push_str(&format!("{code:02x} {name:<15}"));
            next = last[col] + row;
            col += 1;
            if col > 3 || next >= last[col] {
                col = 0;
                row += 1;
                next = row;
            }
        }
        out.push('\n');
        self.write_stdout_str(sys, &out);
    }

    fn bsd_ask_slice(&mut self, sys: &mut dyn Sys, wantnew: bool) -> Option<usize> {
        let Some(ref bsd) = self.nested_bsd else {
            return None;
        };
        let np = bsd.npartitions();
        let mut dflt = None;
        for i in 0..BSD_MAXPARTITIONS {
            let used = i < np && bsd.slice_data(i).0 != 0;
            if wantnew && !used {
                dflt = Some((b'a' + i as u8) as char);
                break;
            } else if !wantnew && used {
                dflt = Some((b'a' + i as u8) as char);
            }
        }
        let d = dflt?;
        let prompt = format!("Partition (a-p, default {d}): ");
        self.info_count = 0;
        loop {
            let reply = self.read_reply(sys, &prompt)?;
            let t = reply.trim();
            let ch = if t.is_empty() {
                d
            } else {
                t.chars().next().unwrap_or(' ').to_ascii_lowercase()
            };
            if ('a'..='p').contains(&ch) {
                return Some((ch as u8 - b'a') as usize);
            }
        }
    }

    fn bsd_add_partition(&mut self, sys: &mut dyn Sys) {
        let Some(idx) = self.bsd_ask_slice(sys, true) else {
            return;
        };
        let (begin_min, end_max) = {
            let Some(ref bsd) = self.nested_bsd else {
                return;
            };
            (bsd.dos_part_start, bsd.dos_part_start + bsd.dos_part_size - 1)
        };
        let q1 = if self.use_cylinders { "First cylinder" } else { "First sector" };
        let Some(f_ans) = self.ask_number(sys, q1, self.cround(begin_min), self.cround(begin_min), self.cround(end_max), None) else {
            return;
        };
        let begin = if self.use_cylinders {
            (f_ans - 1).saturating_mul(self.spc()).max(begin_min)
        } else {
            f_ans
        };
        let q2 = if self.use_cylinders {
            "Last cylinder, +/-cylinders or +/-size{K,M,G,T,P}"
        } else {
            "Last sector, +/-sectors or +/-size{K,M,G,T,P}"
        };
        let Some((l_ans, _)) = self.ask_offset(
            sys,
            q2,
            self.cround(begin),
            self.cround(end_max),
            self.cround(end_max),
            self.cround(begin),
            self.sector_size * self.units_per_sector(),
            true,
        ) else {
            return;
        };
        let end = if self.use_cylinders {
            l_ans.saturating_mul(self.spc()).saturating_sub(1).min(end_max)
        } else {
            l_ans
        };
        if let Some(ref mut bsd) = self.nested_bsd {
            bsd.set_slice(idx, (end - begin + 1) as u32, begin as u32, 0);
            if idx >= bsd.npartitions() {
                bsd.set_npartitions(idx + 1);
            }
            bsd.update_checksum();
            bsd.changed = true;
        }
    }

    fn bsd_change_type(&mut self, sys: &mut dyn Sys) {
        let Some(idx) = self.bsd_ask_slice(sys, false) else {
            return;
        };
        loop {
            let Some(reply) = self.read_reply(sys, "\nHex code or alias (type L to list all): ") else {
                return;
            };
            let t = reply.trim();
            if t.eq_ignore_ascii_case("l") {
                self.bsd_list_types(sys);
                continue;
            }
            if let Ok(code) = u8::from_str_radix(t.trim_start_matches("0x"), 16) {
                if let Some(ref mut bsd) = self.nested_bsd {
                    let lb = bsd.label_bytes_mut();
                    lb[148 + idx * 16 + 12] = code;
                    bsd.update_checksum();
                    bsd.changed = true;
                }
                return;
            }
        }
    }

    fn run_menu_cmd(&mut self, sys: &mut dyn Sys, key: char) -> Option<i32> {
        if self.in_bsd {
            match key {
                'p' => {
                    let s = self.format_list_output();
                    self.write_stdout_str(sys, &s);
                }
                'n' => self.bsd_add_partition(sys),
                't' => self.bsd_change_type(sys),
                'd' => {
                    if let Some(idx) = self.bsd_ask_slice(sys, false) {
                        if let Some(ref mut bsd) = self.nested_bsd {
                            bsd.set_slice(idx, 0, 0, 0);
                            let mut np = bsd.npartitions();
                            while np > 0 && bsd.slice_data(np - 1).0 == 0 {
                                np -= 1;
                            }
                            bsd.set_npartitions(np);
                            bsd.update_checksum();
                            bsd.changed = true;
                        }
                    }
                }
                'l' => self.bsd_list_types(sys),
                'w' => {
                    if let Err(_) = self.write_label(sys) {
                        return Some(1);
                    }
                }
                'r' => {
                    self.in_bsd = false;
                    self.emit_info(sys, "Leaving nested disklabel.");
                }
                'q' => {
                    self.write_stdout_str(sys, "\n");
                    return Some(0);
                }
                _ => self.emit_warnx(sys, &format!("{key}: unknown command")),
            }
            return None;
        }

        if self.expert {
            match key {
                'r' => self.expert = false,
                'i' => {
                    if matches!(self.label, LabelState::Dos(_)) {
                        if let Some(reply) = self.ask_string(sys, "Enter the new disk identifier") {
                            if let Ok(id) = u32::from_str_radix(reply.trim().trim_start_matches("0x"), 16) {
                                if let LabelState::Dos(ref mut dos) = self.label {
                                    write_u32_le(&mut dos.mbr, 0x1b8, id);
                                    dos.non_pt_changed = true;
                                }
                                self.emit_info(sys, &format!("Disk identifier set to 0x{id:08x}."));
                            }
                        }
                    }
                }
                'f' => {
                    if matches!(self.label, LabelState::Dos(_)) {
                        self.dos_reorder(sys);
                    }
                }
                'p' => {
                    let s = self.format_list_output();
                    self.write_stdout_str(sys, &s);
                }
                'q' => {
                    self.write_stdout_str(sys, "\n");
                    return Some(0);
                }
                _ => self.emit_warnx(sys, &format!("{key}: unknown command")),
            }
            return None;
        }

        match key {
            'o' => self.create_dos_label(sys),
            'g' => self.create_gpt_label(sys),
            's' => self.create_sun_label(sys),
            'x' => self.expert = true,
            'p' => {
                let s = self.format_list_output();
                self.write_stdout_str(sys, &s);
            }
            'b' => {
                if matches!(self.label, LabelState::Dos(_)) {
                    self.enter_nested_bsd(sys);
                }
            }
            'n' => match self.label {
                LabelState::Dos(_) => self.dos_add_partition(sys),
                LabelState::Gpt(_) => self.gpt_add_partition(sys),
                LabelState::Sun(_) => self.sun_add_partition(sys),
                LabelState::None => {}
            },
            'd' => match self.label {
                LabelState::Dos(_) => self.dos_delete_partition(sys),
                LabelState::Gpt(_) => {
                    if let Some(pno) = self.ask_partnum(sys, false) {
                        if let LabelState::Gpt(ref mut gpt) = self.label {
                            gpt.entry_slice_mut(pno - 1).fill(0);
                            gpt.changed = true;
                        }
                        self.emit_info(sys, &format!("Partition {pno} has been deleted."));
                    }
                }
                LabelState::Sun(_) => {
                    if let Some(pno) = self.ask_partnum(sys, false) {
                        let idx = pno - 1;
                        if let LabelState::Sun(ref mut sun) = self.label {
                            write_u16_be(&mut sun.buf, 142 + idx * 4, 0);
                            write_u32_be(&mut sun.buf, 444 + idx * 8 + 4, 0);
                            sun.update_checksum();
                            sun.changed = true;
                        }
                        self.emit_info(sys, &format!("Partition {pno} has been deleted."));
                    }
                }
                LabelState::None => {}
            },
            't' => self.change_part_type(sys),
            'a' => match self.label {
                LabelState::Dos(_) => {
                    if let Some(pno) = self.ask_partnum(sys, false) {
                        let active_opt = if let LabelState::Dos(ref mut dos) = self.label {
                            if pno <= 4 {
                                let active = {
                                    let e = dos.primary_slice_mut(pno - 1);
                                    e[0] ^= 0x80;
                                    e[0] == 0x80
                                };
                                dos.primary_changed[pno - 1] = true;
                                Some(active)
                            } else if let Some(log) = dos.logicals.get_mut(pno - 5) {
                                log.buf[446] ^= 0x80;
                                let active = log.buf[446] == 0x80;
                                log.changed = true;
                                Some(active)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(active) = active_opt {
                            let msg = if active {
                                format!("The bootable flag on partition {pno} is enabled now.")
                            } else {
                                format!("The bootable flag on partition {pno} is disabled now.")
                            };
                            self.emit_info(sys, &msg);
                        }
                    }
                }
                LabelState::Sun(_) => {
                    if let Some(pno) = self.ask_partnum(sys, false) {
                        if let LabelState::Sun(ref mut sun) = self.label {
                            let ioff = 142 + (pno - 1) * 4 + 2;
                            let fl = read_u16_be(&sun.buf, ioff) ^ SUN_FLAG_RONLY;
                            write_u16_be(&mut sun.buf, ioff, fl);
                            sun.update_checksum();
                            sun.changed = true;
                        }
                    }
                }
                _ => {}
            },
            'c' => {
                if matches!(self.label, LabelState::Sun(_)) {
                    if let Some(pno) = self.ask_partnum(sys, false) {
                        if let LabelState::Sun(ref mut sun) = self.label {
                            let ioff = 142 + (pno - 1) * 4 + 2;
                            let fl = read_u16_be(&sun.buf, ioff) ^ SUN_FLAG_UNMNT;
                            write_u16_be(&mut sun.buf, ioff, fl);
                            sun.update_checksum();
                            sun.changed = true;
                        }
                    }
                } else if matches!(self.label, LabelState::Dos(_)) {
                    self.dos_compatible = !self.dos_compatible;
                }
            }
            'e' => {
                if matches!(self.label, LabelState::Gpt(_)) {
                    self.gpt_resize_partition(sys);
                }
            }
            'w' => {
                if self.write_label(sys).is_err() {
                    return Some(1);
                }
                self.write_stdout_str(sys, "\n");
                return Some(0);
            }
            'q' => {
                self.write_stdout_str(sys, "\n");
                return Some(0);
            }
            _ => self.emit_warnx(sys, &format!("{key}: unknown command")),
        }
        None
    }

    fn run_interactive(&mut self, sys: &mut dyn Sys) -> i32 {
        self.emit_info(sys, "Welcome to fdisk (util-linux 2.42.4).");
        self.emit_info(
            sys,
            "Changes will remain in memory only, until you decide to write them.\nBe careful before using the write command.\n",
        );

        if matches!(self.label, LabelState::None) {
            self.emit_info(sys, "Device does not contain a recognized partition table.");
            if !self.noauto_pt {
                self.create_dos_label(sys);
            }
        }

        loop {
            let prompt = if self.expert {
                "\nExpert command (m for help): "
            } else {
                "\nCommand (m for help): "
            };
            let Some(line) = self.read_reply(sys, prompt) else {
                self.write_stdout_str(sys, "\n");
                return 0;
            };
            let key = match line.bytes().next() {
                Some(b) => b as char,
                None => continue,
            };
            if let Some(rc) = self.run_menu_cmd(sys, key) {
                return rc;
            }
        }
    }
}

fn open_disk_ctx(
    mut ctx: DiskCtx,
    sys: &mut dyn Sys,
    rw: bool,
    lock_mode: crate::common::DeviceLockMode,
) -> Result<DiskCtx, i32> {
    let fd_res = if rw {
        match crate::safe_fs::open_block_or_image_verified(sys, &ctx.dev, true, false) {
            Ok(vdev) => Ok(vdev.fd),
            Err(13) => {
                ctx.readonly = true;
                crate::safe_fs::open_block_or_image_verified(sys, &ctx.dev, false, false)
                    .map(|v| v.fd)
            }
            Err(e) => Err(e),
        }
    } else {
        ctx.readonly = true;
        crate::safe_fs::open_block_or_image_verified(sys, &ctx.dev, false, false).map(|v| v.fd)
    };
    let fd = match fd_res {
        Ok(f) => f,
        Err(e) => {
            let msg = format_error(&ctx.prog, Some(e), &[b"cannot open ", ctx.dev.as_slice()].concat());
            let _ = emit_stderr(sys, &msg);
            return Err(1);
        }
    };
    if let Err(e) = crate::common::apply_device_lock(sys, fd, lock_mode) {
        let _ = sys.close_fd(fd);
        let msg = format_error(&ctx.prog, Some(e), &[b"failed to lock ", ctx.dev.as_slice()].concat());
        let _ = emit_stderr(sys, &msg);
        return Err(1);
    }
    if rw && !ctx.readonly && crate::common::check_device_use(sys, &ctx.dev).is_in_use() {
        let msg = format!(
            "{}: {}: This disk is currently in use - repartitioning is probably a bad idea.\n",
            String::from_utf8_lossy(&ctx.prog),
            String::from_utf8_lossy(&ctx.dev)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
    }
    let total_bytes = match sys.fstat_fd(fd) {
        Ok(st) if st.size > 0 => st.size as u64,
        _ => sys.blkdev_get_size_bytes(fd).unwrap_or(0),
    };
    if total_bytes < ctx.sector_size {
        let _ = sys.close_fd(fd);
        let msg = format_error(&ctx.prog, Some(22), &[b"cannot open ", ctx.dev.as_slice()].concat());
        let _ = emit_stderr(sys, &msg);
        return Err(1);
    }

    ctx.fd = Some(fd);
    ctx.total_bytes = total_bytes;
    let h = ctx.user_heads.unwrap_or(255).clamp(1, 255);
    let s = ctx.user_sectors.unwrap_or(63).clamp(1, 63);
    ctx.heads = h;
    ctx.sectors = s;
    let total_sec = total_bytes / ctx.sector_size;
    ctx.cylinders = ctx
        .user_cylinders
        .unwrap_or_else(|| (total_sec / (h * s)).max(1));
    probe_disk_label(&mut ctx, sys);
    Ok(ctx)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut list = false;
    let mut details = false;
    let mut show_size = false;
    let mut sector_size = 512u64;
    let mut filter_type: Option<Vec<u8>> = None;
    let mut dos_compatible = false;
    let mut use_cylinders = false;
    let mut size_bytes = false;
    let mut protect_boot = false;
    let mut noauto_pt = false;
    let mut user_heads: Option<u64> = None;
    let mut user_sectors: Option<u64> = None;
    let mut user_cylinders: Option<u64> = None;
    let mut lock_mode = crate::common::DeviceLockMode::No;
    let mut wipe_mode = WipeMode::Auto;
    let mut wipe_parts_mode = WipeMode::Auto;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                98 => match parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"invalid sector size argument") {
                    Ok(v) if matches!(v, 512 | 1024 | 2048 | 4096) => sector_size = v,
                    Ok(_) => {
                        let msg = format!("{}: invalid sector size argument\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                66 => protect_boot = true,
                99 => {
                    if let Some(a) = arg {
                        let a = a.strip_prefix(b"=").unwrap_or(a);
                        if a == b"dos" {
                            dos_compatible = true;
                        } else if a == b"nondos" {
                            dos_compatible = false;
                        } else {
                            let msg = format!(
                                "{}: unknown compatibility mode '{}'\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(a)
                            );
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    }
                }
                117 => {
                    if let Some(a) = arg {
                        let a = a.strip_prefix(b"=").unwrap_or(a);
                        if a == b"cylinders" {
                            use_cylinders = true;
                        } else if a == b"sectors" {
                            use_cylinders = false;
                        } else {
                            let msg = format!("{}: unsupported unit\n", String::from_utf8_lossy(prog));
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    } else {
                        use_cylinders = true;
                    }
                }
                67 => match parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"invalid cylinders argument") {
                    Ok(v) if v >= 1 => user_cylinders = Some(v),
                    Ok(_) => {
                        let msg = format!("{}: invalid cylinders argument\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                72 => match parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"invalid heads argument") {
                    Ok(v) if v >= 1 && v <= 255 => user_heads = Some(v),
                    Ok(_) => {
                        let msg = format!("{}: invalid heads argument\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                83 => match parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"invalid sectors argument") {
                    Ok(v) if v >= 1 && v <= 63 => user_sectors = Some(v),
                    Ok(_) => {
                        let msg = format!("{}: invalid sectors argument\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                108 => list = true,
                120 => {
                    list = true;
                    details = true;
                }
                110 => noauto_pt = true,
                115 => show_size = true,
                116 => filter_type = arg.map(|a| a.to_vec()),
                256 => size_bytes = true,
                257 => match crate::common::parse_device_lock_mode(arg) {
                    Ok(m) => lock_mode = m,
                    Err(()) => {
                        let msg = format!("{}: unsupported lock mode\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                119 | 87 => {
                    let mode = arg.unwrap_or(b"");
                    let parsed_mode = match mode {
                        b"never" => WipeMode::Never,
                        b"auto" => WipeMode::Auto,
                        b"always" => WipeMode::Always,
                        _ => {
                            let msg = format!(
                                "{}: unsupported wipe mode '{}'\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(mode)
                            );
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    };
                    if val == 119 {
                        wipe_mode = parsed_mode;
                    } else {
                        wipe_parts_mode = parsed_mode;
                    }
                }
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 | 118 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    if show_size {
        if parsed.operands.is_empty() {
            let msg = format!(
                "{}: bad usage\nTry '{} --help' for more information.\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(prog)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        let mut out = String::new();
        for dev in &parsed.operands {
            let fd = match sys.open_file_read(dev) {
                Ok(f) => f,
                Err(e) => {
                    let msg = format_error(prog, Some(e), &[b"cannot open ", &dev[..]].concat());
                    let _ = emit_stderr(sys, &msg);
                    return 1;
                }
            };
            let bytes = match sys.fstat_fd(fd) {
                Ok(st) if st.size > 0 => st.size as u64,
                _ => sys.blkdev_get_size_bytes(fd).unwrap_or(0),
            };
            let _ = sys.close_fd(fd);
            if parsed.operands.len() == 1 {
                out.push_str(&format!("{}\n", bytes / 512));
            } else {
                out.push_str(&format!("{}: {}\n", String::from_utf8_lossy(dev), bytes / 512));
            }
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if list {
        if parsed.operands.is_empty() {
            return 0;
        }
        let mut combined = String::new();
        for (idx, dev) in parsed.operands.iter().enumerate() {
            if idx > 0 {
                combined.push('\n');
            }
            let base = DiskCtx {
                prog: prog.to_vec(),
                dev: dev.to_vec(),
                fd: None,
                readonly: true,
                total_bytes: 0,
                sector_size,
                heads: 255,
                sectors: 63,
                cylinders: 1,
                user_heads,
                user_sectors,
                user_cylinders,
                dos_compatible,
                use_cylinders,
                size_bytes,
                details,
                protect_boot,
                noauto_pt,
                filter_type: filter_type.clone(),
                wipe_mode: WipeMode::Never,
                wipe_parts_mode: WipeMode::Never,
                wipe_disk_pending: false,
                pending_part_wipes: Vec::new(),
                expert: false,
                listonly: true,
                info_count: 0,
                label: LabelState::None,
                nested_bsd: None,
                in_bsd: false,
                stdin_buf: Vec::new(),
                stdin_pos: 0,
                stdin_eof: false,
            };
            match open_disk_ctx(base, sys, false, lock_mode) {
                Ok(ctx) => {
                    combined.push_str(&ctx.format_list_output());
                    if let Some(fd) = ctx.fd {
                        let _ = sys.close_fd(fd);
                    }
                }
                Err(rc) => return rc,
            }
        }
        return emit_out(sys, prog, combined.as_bytes());
    }

    if parsed.operands.len() != 1 {
        let msg = format!(
            "{}: bad usage\nTry '{} --help' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let base = DiskCtx {
        prog: prog.to_vec(),
        dev: parsed.operands[0].to_vec(),
        fd: None,
        readonly: false,
        total_bytes: 0,
        sector_size,
        heads: 255,
        sectors: 63,
        cylinders: 1,
        user_heads,
        user_sectors,
        user_cylinders,
        dos_compatible,
        use_cylinders,
        size_bytes,
        details,
        protect_boot,
        noauto_pt,
        filter_type,
        wipe_mode,
        wipe_parts_mode,
        wipe_disk_pending: false,
        pending_part_wipes: Vec::new(),
        expert: false,
        listonly: false,
        info_count: 0,
        label: LabelState::None,
        nested_bsd: None,
        in_bsd: false,
        stdin_buf: Vec::new(),
        stdin_pos: 0,
        stdin_eof: false,
    };

    let mut ctx = match open_disk_ctx(base, sys, true, lock_mode) {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    let mut rc = ctx.run_interactive(sys);
    if let Some(fd) = ctx.fd {
        if let Err(e) = sys.close_fd(fd) {
            let msg = format_error(prog, Some(e), b"close failed");
            let _ = emit_stderr(sys, &msg);
            rc = 1;
        }
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn fdisk_wipe_always_and_wipe_partitions_always() {
        // 1. Seed a 4 MiB image with a valid Linux swap v1 header at offset 0 (signature at 4086).
        // Writing a DOS MBR (o\nw\n) only writes LBA 0 (bytes 0..512), so byte 4086 is ONLY cleared
        // if --wipe=always genuinely probed and wiped the swap superblock.
        let mut disk = vec![0u8; 4 * 1024 * 1024];
        disk[1024..1028].copy_from_slice(&1u32.to_le_bytes());
        disk[1028..1032].copy_from_slice(&100u32.to_le_bytes());
        disk[4086..4096].copy_from_slice(b"SWAPSPACE2");

        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/disk.img".to_vec(), disk);
        sys.stdin = b"o\nw\n".to_vec();
        assert_eq!(run(b"fdisk", &[b"--wipe=always", b"/tmp/disk.img"], &mut sys), 0);
        let after_dos_wipe = sys.files.get(b"/tmp/disk.img".as_slice()).unwrap().clone();
        assert_ne!(&after_dos_wipe[4086..4096], b"SWAPSPACE2", "disk swap signature must be wiped");
        assert_eq!(&after_dos_wipe[510..512], &[0x55, 0xaa], "new DOS MBR must be written");

        // 2. Create GPT, then switch GPT -> DOS: both primary & backup GPT headers must be wiped
        let mut sys_gpt = MockSys::default();
        sys_gpt.files.insert(b"/tmp/disk.img".to_vec(), after_dos_wipe);
        sys_gpt.stdin = b"g\nw\n".to_vec();
        assert_eq!(run(b"fdisk", &[b"/tmp/disk.img"], &mut sys_gpt), 0);
        let after_gpt = sys_gpt.files.get(b"/tmp/disk.img".as_slice()).unwrap().clone();
        assert_eq!(&after_gpt[512..520], b"EFI PART");

        let mut sys2 = MockSys::default();
        sys2.files.insert(b"/tmp/disk.img".to_vec(), after_gpt);
        sys2.stdin = b"o\nw\n".to_vec();
        assert_eq!(run(b"fdisk", &[b"/tmp/disk.img"], &mut sys2), 0);
        let after_dos = sys2.files.get(b"/tmp/disk.img".as_slice()).unwrap();
        assert_ne!(&after_dos[512..520], b"EFI PART", "primary GPT header must be wiped");
        let bak_off = after_dos.len() - 512;
        assert_ne!(&after_dos[bak_off..bak_off + 8], b"EFI PART", "backup GPT header must be wiped");
        assert_eq!(&after_dos[510..512], &[0x55, 0xaa]);

        // 3. --wipe-partitions=always wipes a valid swap signature inside the newly created partition (at sector 2048)
        let mut disk3 = after_dos.clone();
        let part_base = 2048 * 512;
        disk3[part_base + 1024..part_base + 1028].copy_from_slice(&1u32.to_le_bytes());
        disk3[part_base + 1028..part_base + 1032].copy_from_slice(&100u32.to_le_bytes());
        disk3[part_base + 4086..part_base + 4096].copy_from_slice(b"SWAPSPACE2");
        let mut sys3 = MockSys::default();
        sys3.files.insert(b"/tmp/disk.img".to_vec(), disk3);
        sys3.stdin = b"n\np\n1\n2048\n4095\nw\n".to_vec();
        assert_eq!(
            run(b"fdisk", &[b"--wipe-partitions=always", b"/tmp/disk.img"], &mut sys3),
            0
        );
        let after_pw = sys3.files.get(b"/tmp/disk.img".as_slice()).unwrap();
        assert_ne!(
            &after_pw[part_base + 4086..part_base + 4096],
            b"SWAPSPACE2",
            "partition swap signature must be wiped by --wipe-partitions=always"
        );
    }
}
