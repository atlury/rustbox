// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `cpio` archive utility (`newc`, `crc`, `odc`, `bin`, `ustar`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::fnmatch_glob::fnmatch_opts;
use rustbox_core::passwd::{lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name, lookup_uid_in_passwd};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::{AT_FDCWD, FileKind, FileStat, Sys};

use crate::common::{emit_stderr, read_all_stdin, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CpioMode {
    CopyOut,
    CopyIn,
    PassThrough,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CpioFormat {
    Bin,
    Odc,
    Newc,
    Crc,
    Ustar,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

const CPIO_HELP: &[u8] = b"Usage: cpio [OPTION...] [destination-directory]\n\
Copy files to and from a cpio archive.\n\
\n\
  -o, --create                Create the archive (copy-out)\n\
  -i, --extract               Extract files from an archive (copy-in)\n\
  -p, --pass-through          Copy-pass mode\n\
  -t, --list                  Print a table of contents of the input\n\
  -H, --format=FORMAT         Archive format: newc, crc, odc, bin, ustar\n\
  -F, --file=FILE             Use archive FILE instead of stdin/stdout\n\
  -I FILE                     Read archive from FILE\n\
  -O FILE                     Write archive to FILE\n\
  -A, --append                Append to existing archive\n\
  -0, --null                  Filenames in list are NUL-terminated\n\
  -d, --make-directories      Create leading directories where needed\n\
  -m, --preserve-modification-time  Retain previous file modification time\n\
  -u, --unconditional         Replace all files unconditionally\n\
  -L, --dereference           Follow symbolic links\n\
  -l, --link                  Link files instead of copying when possible\n\
  -f, --nonmatching           Only copy files not matching any pattern\n\
  -E, --pattern-file=FILE     Read patterns from FILE\n\
  -n, --numeric-uid-gid       Show numeric UID and GID with -tv\n\
  -R, --owner=[USER][:.][GROUP] Set ownership of copied files\n\
  -B                          Set I/O block size to 5120 bytes\n\
  -C, --io-size=N             Set I/O block size to N bytes\n\
  -v, --verbose               List processed files\n\
      --no-absolute-filenames Strip leading '/' from extracted names\n\
      --to-stdout             Extract files to standard output\n\
      --only-verify-crc       Verify CRC checksums without extracting\n\
      --reproducible          Zero mtimes and renumber inodes deterministically\n\
      --quiet                 Do not print number of blocks copied\n\
      --help                  Display this help and exit\n\
      --version               Output version information and exit\n";

const CPIO_VERSION: &[u8] = b"cpio (rustbox) 2.15\n";

#[derive(Clone)]
struct CpioEntry {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    rdev_maj: u32,
    rdev_min: u32,
    mtime: u64,
    name: Vec<u8>,
    data: Vec<u8>,
    linkname: Option<Vec<u8>>, // Used by ustar hardlinks ('1')
    from_format: CpioFormat,
}

fn trim_trailing_nuls_spaces(b: &[u8]) -> &[u8] {
    let mut end = b.len();
    while end > 0 && (b[end - 1] == 0 || b[end - 1] == b' ') {
        end -= 1;
    }
    let mut start = 0usize;
    while start < end && b[start] == b' ' {
        start += 1;
    }
    &b[start..end]
}

fn parse_hex_u64(b: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for &c in b {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'f' => (c - b'a' + 10) as u64,
            b'A'..=b'F' => (c - b'A' + 10) as u64,
            _ => return None,
        };
        v = (v << 4) | d;
    }
    Some(v)
}

fn parse_oct_u64(b: &[u8]) -> Option<u64> {
    let s = trim_trailing_nuls_spaces(b);
    if s.is_empty() {
        return Some(0);
    }
    let mut v = 0u64;
    for &c in s {
        if !(b'0'..=b'7').contains(&c) {
            return None;
        }
        v = (v << 3) | ((c - b'0') as u64);
    }
    Some(v)
}

#[inline]
fn pad4(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

#[inline]
fn major_num(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

#[inline]
fn minor_num(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

#[inline]
fn make_dev(maj: u32, min: u32) -> u64 {
    ((min & 0xff) as u64) | (((maj & 0xfff) as u64) << 8)
}

fn push_hex8(out: &mut Vec<u8>, v: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for shift in (0..8).rev() {
        out.push(HEX[((v >> (shift * 4)) & 0xf) as usize]);
    }
}

fn push_oct(out: &mut Vec<u8>, mut v: u64, width: usize) {
    let mut tmp = [b'0'; 24];
    for i in (0..width).rev() {
        tmp[i] = b'0' + ((v & 7) as u8);
        v >>= 3;
    }
    out.extend_from_slice(&tmp[..width]);
}

fn encode_newc_or_crc_record(out: &mut Vec<u8>, ent: &CpioEntry, crc_mode: bool) {
    out.extend_from_slice(if crc_mode { b"070702" } else { b"070701" });
    push_hex8(out, ent.ino as u32);
    push_hex8(out, ent.mode);
    push_hex8(out, ent.uid);
    push_hex8(out, ent.gid);
    push_hex8(out, ent.nlink);
    push_hex8(out, ent.mtime as u32);
    push_hex8(out, ent.data.len() as u32);
    push_hex8(out, major_num(ent.dev));
    push_hex8(out, minor_num(ent.dev));
    push_hex8(out, ent.rdev_maj);
    push_hex8(out, ent.rdev_min);
    let namesize = ent.name.len() + 1;
    push_hex8(out, namesize as u32);
    let chk = if crc_mode && (ent.mode & 0o170000) == 0o100000 {
        ent.data.iter().fold(0u32, |acc, &b| acc.wrapping_add(b as u32))
    } else {
        0
    };
    push_hex8(out, chk);

    out.extend_from_slice(&ent.name);
    out.push(0);
    let hdr_pad = pad4(110 + namesize);
    out.resize(out.len() + hdr_pad, 0);

    out.extend_from_slice(&ent.data);
    let data_pad = pad4(ent.data.len());
    out.resize(out.len() + data_pad, 0);
}

fn encode_odc_record(out: &mut Vec<u8>, ent: &CpioEntry) {
    out.extend_from_slice(b"070707");
    push_oct(out, ent.dev, 6);
    push_oct(out, ent.ino, 6);
    push_oct(out, ent.mode as u64, 6);
    push_oct(out, ent.uid as u64, 6);
    push_oct(out, ent.gid as u64, 6);
    push_oct(out, ent.nlink as u64, 6);
    push_oct(out, make_dev(ent.rdev_maj, ent.rdev_min), 6);
    push_oct(out, ent.mtime, 11);
    let namesize = ent.name.len() + 1;
    push_oct(out, namesize as u64, 6);
    push_oct(out, ent.data.len() as u64, 11);
    out.extend_from_slice(&ent.name);
    out.push(0);
    out.extend_from_slice(&ent.data);
}

fn encode_bin_record(out: &mut Vec<u8>, ent: &CpioEntry) {
    let push_u16 = |buf: &mut Vec<u8>, v: u16| buf.extend_from_slice(&v.to_le_bytes());
    let push_long = |buf: &mut Vec<u8>, v: u32| {
        push_u16(buf, (v >> 16) as u16);
        push_u16(buf, (v & 0xffff) as u16);
    };
    push_u16(out, 0o070707);
    push_u16(out, ent.dev as u16);
    push_u16(out, ent.ino as u16);
    push_u16(out, ent.mode as u16);
    push_u16(out, ent.uid as u16);
    push_u16(out, ent.gid as u16);
    push_u16(out, ent.nlink as u16);
    push_u16(out, make_dev(ent.rdev_maj, ent.rdev_min) as u16);
    push_long(out, ent.mtime as u32);
    let namesize = ent.name.len() + 1;
    push_u16(out, namesize as u16);
    push_long(out, ent.data.len() as u32);
    out.extend_from_slice(&ent.name);
    out.push(0);
    if !namesize.is_multiple_of(2) {
        out.push(0);
    }
    out.extend_from_slice(&ent.data);
    if !ent.data.len().is_multiple_of(2) {
        out.push(0);
    }
}

fn write_tar_octal(dst: &mut [u8], val: u64) {
    let w = dst.len();
    dst.fill(b'0');
    if w > 0 {
        dst[w - 1] = 0;
        let mut v = val;
        for i in (0..w - 1).rev() {
            dst[i] = b'0' + ((v & 7) as u8);
            v >>= 3;
        }
    }
}

fn encode_ustar_record(out: &mut Vec<u8>, ent: &CpioEntry) {
    let mut hdr = [0u8; 512];
    let n = ent.name.len().min(100);
    hdr[..n].copy_from_slice(&ent.name[..n]);
    write_tar_octal(&mut hdr[100..108], (ent.mode & 0o7777) as u64);
    write_tar_octal(&mut hdr[108..116], ent.uid as u64);
    write_tar_octal(&mut hdr[116..124], ent.gid as u64);
    let ftype = ent.mode & 0o170000;
    let is_hardlink = ent.linkname.is_some();
    let is_reg = ftype == 0o100000 && !is_hardlink;
    write_tar_octal(&mut hdr[124..136], if is_reg { ent.data.len() as u64 } else { 0 });
    write_tar_octal(&mut hdr[136..148], ent.mtime);
    hdr[148..156].fill(b' ');
    if let Some(ref target) = ent.linkname {
        hdr[156] = b'1';
        let ln = target.len().min(100);
        hdr[157..157 + ln].copy_from_slice(&target[..ln]);
    } else {
        hdr[156] = match ftype {
            0o040000 => b'5',
            0o120000 => b'2',
            0o020000 => b'3',
            0o060000 => b'4',
            0o010000 => b'6',
            _ => b'0',
        };
        if ftype == 0o120000 {
            let ln = ent.data.len().min(100);
            hdr[157..157 + ln].copy_from_slice(&ent.data[..ln]);
        }
    }
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    write_tar_octal(&mut hdr[329..337], ent.rdev_maj as u64);
    write_tar_octal(&mut hdr[337..345], ent.rdev_min as u64);

    let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
    write_tar_octal(&mut hdr[148..155], csum as u64);
    hdr[155] = b' ';

    out.extend_from_slice(&hdr);
    if is_reg && !ent.data.is_empty() {
        out.extend_from_slice(&ent.data);
        let rem = ent.data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
}

fn decode_cpio_stream(
    input: &[u8],
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> Result<Vec<CpioEntry>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < input.len() {
        // Skip padding NULs between concatenated archives or trailer padding
        while pos < input.len() && input[pos] == 0 {
            pos += 1;
        }
        if pos >= input.len() {
            break;
        }
        let rem = &input[pos..];

        if rem.starts_with(b"070701") || rem.starts_with(b"070702") {
            let crc_mode = rem.starts_with(b"070702");
            if rem.len() < 110 {
                return Err("premature end of archive");
            }
            let ino = parse_hex_u64(&rem[6..14]).ok_or("invalid cpio newc header")?;
            let mode = parse_hex_u64(&rem[14..22]).ok_or("invalid cpio newc header")? as u32;
            let uid = parse_hex_u64(&rem[22..30]).ok_or("invalid cpio newc header")? as u32;
            let gid = parse_hex_u64(&rem[30..38]).ok_or("invalid cpio newc header")? as u32;
            let nlink = parse_hex_u64(&rem[38..46]).ok_or("invalid cpio newc header")? as u32;
            let mtime = parse_hex_u64(&rem[46..54]).ok_or("invalid cpio newc header")?;
            let filesize = parse_hex_u64(&rem[54..62]).ok_or("invalid cpio newc header")? as usize;
            let dev_maj = parse_hex_u64(&rem[62..70]).ok_or("invalid cpio newc header")? as u32;
            let dev_min = parse_hex_u64(&rem[70..78]).ok_or("invalid cpio newc header")? as u32;
            let rdev_maj = parse_hex_u64(&rem[78..86]).ok_or("invalid cpio newc header")? as u32;
            let rdev_min = parse_hex_u64(&rem[86..94]).ok_or("invalid cpio newc header")? as u32;
            let namesize = parse_hex_u64(&rem[94..102]).ok_or("invalid cpio newc header")? as usize;
            let chksum = parse_hex_u64(&rem[102..110]).ok_or("invalid cpio newc header")? as u32;

            if namesize == 0 || namesize > 65536 {
                return Err("invalid cpio pathname length");
            }
            let name_end = 110usize.checked_add(namesize).ok_or("overflow")?;
            let hdr_total = name_end + pad4(name_end);
            if hdr_total > rem.len() {
                return Err("premature end of archive");
            }
            let mut raw_name = rem[110..name_end].to_vec();
            if raw_name.last() == Some(&0) {
                raw_name.pop();
            }
            let data_end = hdr_total.checked_add(filesize).ok_or("overflow")?;
            let rec_total = data_end + pad4(filesize);
            if rec_total > rem.len() {
                return Err("premature end of archive");
            }
            pos += rec_total;
            if raw_name == b"TRAILER!!!" {
                continue;
            }
            budget
                .record_entry()
                .map_err(|_| "input exceeds maximum entry count limit")?;
            budget
                .check_item_size(filesize as u64)
                .map_err(|_| "input item exceeds maximum size limit")?;
            rustbox_core::limits::check_path_bounds(&raw_name)
                .map_err(|_| "path exceeds maximum length")?;
            let data = rem[hdr_total..data_end].to_vec();
            if crc_mode && (mode & 0o170000) == 0o100000 && !data.is_empty() {
                let actual_crc = data.iter().fold(0u32, |acc, &b| acc.wrapping_add(b as u32));
                if actual_crc != chksum {
                    return Err("checksum error");
                }
            }
            out.push(CpioEntry {
                dev: make_dev(dev_maj, dev_min),
                ino,
                mode,
                uid,
                gid,
                nlink,
                rdev_maj,
                rdev_min,
                mtime,
                name: raw_name,
                data,
                linkname: None,
                from_format: if crc_mode { CpioFormat::Crc } else { CpioFormat::Newc },
            });
        } else if rem.starts_with(b"070707") {
            if rem.len() < 76 {
                return Err("premature end of archive");
            }
            let dev = parse_oct_u64(&rem[6..12]).ok_or("invalid cpio odc header")?;
            let ino = parse_oct_u64(&rem[12..18]).ok_or("invalid cpio odc header")?;
            let mode = parse_oct_u64(&rem[18..24]).ok_or("invalid cpio odc header")? as u32;
            let uid = parse_oct_u64(&rem[24..30]).ok_or("invalid cpio odc header")? as u32;
            let gid = parse_oct_u64(&rem[30..36]).ok_or("invalid cpio odc header")? as u32;
            let nlink = parse_oct_u64(&rem[36..42]).ok_or("invalid cpio odc header")? as u32;
            let rdev = parse_oct_u64(&rem[42..48]).ok_or("invalid cpio odc header")?;
            let mtime = parse_oct_u64(&rem[48..59]).ok_or("invalid cpio odc header")?;
            let namesize = parse_oct_u64(&rem[59..65]).ok_or("invalid cpio odc header")? as usize;
            let filesize = parse_oct_u64(&rem[65..76]).ok_or("invalid cpio odc header")? as usize;

            if namesize == 0 || namesize > 65536 {
                return Err("invalid cpio pathname length");
            }
            let name_end = 76usize.checked_add(namesize).ok_or("overflow")?;
            let data_end = name_end.checked_add(filesize).ok_or("overflow")?;
            if data_end > rem.len() {
                return Err("premature end of archive");
            }
            let mut raw_name = rem[76..name_end].to_vec();
            if raw_name.last() == Some(&0) {
                raw_name.pop();
            }
            pos += data_end;
            if raw_name == b"TRAILER!!!" {
                continue;
            }
            budget
                .record_entry()
                .map_err(|_| "input exceeds maximum entry count limit")?;
            budget
                .check_item_size(filesize as u64)
                .map_err(|_| "input item exceeds maximum size limit")?;
            rustbox_core::limits::check_path_bounds(&raw_name)
                .map_err(|_| "path exceeds maximum length")?;
            out.push(CpioEntry {
                dev,
                ino,
                mode,
                uid,
                gid,
                nlink,
                rdev_maj: major_num(rdev),
                rdev_min: minor_num(rdev),
                mtime,
                name: raw_name,
                data: rem[name_end..data_end].to_vec(),
                linkname: None,
                from_format: CpioFormat::Odc,
            });
        } else if rem.len() >= 26 && ((rem[0] == 0xc7 && rem[1] == 0x71) || (rem[0] == 0x71 && rem[1] == 0xc7)) {
            let endian = if rem[0] == 0xc7 {
                Endian::Little
            } else {
                Endian::Big
            };
            let rd16 = |off: usize| -> u16 {
                match endian {
                    Endian::Little => u16::from_le_bytes([rem[off], rem[off + 1]]),
                    Endian::Big => u16::from_be_bytes([rem[off], rem[off + 1]]),
                }
            };
            let rd_long = |off: usize| -> u32 {
                ((rd16(off) as u32) << 16) | (rd16(off + 2) as u32)
            };
            let dev = rd16(2) as u64;
            let ino = rd16(4) as u64;
            let mode = rd16(6) as u32;
            let uid = rd16(8) as u32;
            let gid = rd16(10) as u32;
            let nlink = rd16(12) as u32;
            let rdev = rd16(14) as u64;
            let mtime = rd_long(16) as u64;
            let namesize = rd16(20) as usize;
            let filesize = rd_long(22) as usize;
            if namesize == 0 || namesize > 65536 {
                return Err("invalid cpio bin pathname length");
            }
            let name_end = 26 + namesize;
            let name_pad = name_end + (namesize % 2);
            let data_end = name_pad.checked_add(filesize).ok_or("overflow")?;
            let rec_total = data_end + (filesize % 2);
            if rec_total > rem.len() {
                return Err("premature end of archive");
            }
            let mut raw_name = rem[26..name_end].to_vec();
            if raw_name.last() == Some(&0) {
                raw_name.pop();
            }
            pos += rec_total;
            if raw_name == b"TRAILER!!!" {
                continue;
            }
            budget
                .record_entry()
                .map_err(|_| "input exceeds maximum entry count limit")?;
            budget
                .check_item_size(filesize as u64)
                .map_err(|_| "input item exceeds maximum size limit")?;
            rustbox_core::limits::check_path_bounds(&raw_name)
                .map_err(|_| "path exceeds maximum length")?;
            out.push(CpioEntry {
                dev,
                ino,
                mode,
                uid,
                gid,
                nlink,
                rdev_maj: major_num(rdev),
                rdev_min: minor_num(rdev),
                mtime,
                name: raw_name,
                data: rem[name_pad..data_end].to_vec(),
                linkname: None,
                from_format: CpioFormat::Bin,
            });
        } else if rem.len() >= 512 && (&rem[257..262] == b"ustar") {
            let hdr = &rem[..512];
            let stored_csum = parse_oct_u64(&hdr[148..156]).ok_or("invalid tar checksum")? as u32;
            let mut calc_csum = 0u32;
            for (i, &b) in hdr.iter().enumerate() {
                calc_csum += if (148..156).contains(&i) { b' ' as u32 } else { b as u32 };
            }
            if stored_csum != calc_csum {
                return Err("invalid tar header checksum");
            }
            let name_part = trim_trailing_nuls_spaces(&hdr[..100]);
            let prefix_part = trim_trailing_nuls_spaces(&hdr[345..500]);
            let mut full_name = Vec::new();
            if !prefix_part.is_empty() {
                full_name.extend_from_slice(prefix_part);
                full_name.push(b'/');
            }
            full_name.extend_from_slice(name_part);
            let perm = parse_oct_u64(&hdr[100..108]).unwrap_or(0o644) as u32;
            let uid = parse_oct_u64(&hdr[108..116]).unwrap_or(0) as u32;
            let gid = parse_oct_u64(&hdr[116..124]).unwrap_or(0) as u32;
            let size = parse_oct_u64(&hdr[124..136]).unwrap_or(0) as usize;
            let mtime = parse_oct_u64(&hdr[136..148]).unwrap_or(0);
            let tflag = hdr[156];
            let linkname_bytes = trim_trailing_nuls_spaces(&hdr[157..257]);
            let dev_maj = parse_oct_u64(&hdr[329..337]).unwrap_or(0) as u32;
            let dev_min = parse_oct_u64(&hdr[337..345]).unwrap_or(0) as u32;
            let ftype = match tflag {
                b'5' => 0o040000,
                b'2' => 0o120000,
                b'3' => 0o020000,
                b'4' => 0o060000,
                b'6' => 0o010000,
                _ => 0o100000,
            };
            let padded_size = size.div_ceil(512) * 512;
            let total = 512usize.checked_add(padded_size).ok_or("overflow")?;
            if total > rem.len() {
                return Err("premature end of tar archive");
            }
            budget
                .record_entry()
                .map_err(|_| "input exceeds maximum entry count limit")?;
            budget
                .check_item_size(size as u64)
                .map_err(|_| "input item exceeds maximum size limit")?;
            rustbox_core::limits::check_path_bounds(&full_name)
                .map_err(|_| "path exceeds maximum length")?;
            let data = if tflag == b'2' {
                linkname_bytes.to_vec()
            } else {
                rem[512..512 + size].to_vec()
            };
            let hardlink = if tflag == b'1' && !linkname_bytes.is_empty() {
                Some(linkname_bytes.to_vec())
            } else {
                None
            };
            pos += total;
            out.push(CpioEntry {
                dev: 0,
                ino: out.len() as u64 + 1,
                mode: ftype | (perm & 0o7777),
                uid,
                gid,
                nlink: if ftype == 0o040000 { 2 } else { 1 },
                rdev_maj: dev_maj,
                rdev_min: dev_min,
                mtime,
                name: full_name,
                data,
                linkname: hardlink,
                from_format: CpioFormat::Ustar,
            });
        } else {
            return Err("unrecognized cpio archive format");
        }
    }
    Ok(out)
}

fn ensure_parent_dirs(sys: &mut dyn Sys, path: &[u8]) -> Result<(), i32> {
    let mut cur = Vec::with_capacity(path.len());
    let parts: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    for (idx, part) in parts[..parts.len() - 1].iter().enumerate() {
        if part.is_empty() {
            if idx == 0 {
                cur.push(b'/');
            }
            continue;
        }
        if !cur.is_empty() && !cur.ends_with(b"/") {
            cur.push(b'/');
        }
        cur.extend_from_slice(part);
        if sys.lstat_kind(&cur).is_err() {
            match sys.mkdir(&cur, 0o755) {
                Ok(()) => {}
                Err(17) => {} // EEXIST
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn write_all_file(sys: &mut dyn Sys, path: &[u8], data: &[u8], mode: u32) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, mode & 0o7777, true, false)?;
    let mut off = 0usize;
    while off < data.len() {
        match sys.write_fd_partial(fd, &data[off..]) {
            Ok(0) => {
                let _ = sys.close_fd(fd);
                return Err(5);
            }
            Ok(n) => off += n,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    if let Err(e) = sys.fchmod_fd(fd, mode & 0o7777) {
        if e != 38 {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    }
    sys.close_fd(fd)
}

fn open_cpio_parent_nofollow(
    sys: &mut dyn Sys,
    root_dfd: i32,
    dir_parts: &[&[u8]],
    create_missing: bool,
) -> Result<(i32, bool), i32> {
    let mut cur_dfd = root_dfd;
    let mut owns_fd = false;
    for &part in dir_parts {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            if owns_fd {
                let _ = sys.close_fd(cur_dfd);
            }
            return Err(1);
        }
        let next_fd = match sys.open_dir_at(cur_dfd, part, true) {
            Ok(fd) => fd,
            Err(2) if create_missing => {
                match sys.mkdir_at(cur_dfd, part, 0o755) {
                    Ok(()) | Err(17) => {}
                    Err(e) => {
                        if owns_fd {
                            let _ = sys.close_fd(cur_dfd);
                        }
                        return Err(e);
                    }
                }
                match sys.open_dir_at(cur_dfd, part, true) {
                    Ok(fd) => fd,
                    Err(e) => {
                        if owns_fd {
                            let _ = sys.close_fd(cur_dfd);
                        }
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                if owns_fd {
                    let _ = sys.close_fd(cur_dfd);
                }
                return Err(e);
            }
        };
        if owns_fd {
            let _ = sys.close_fd(cur_dfd);
        }
        cur_dfd = next_fd;
        owns_fd = true;
    }
    Ok((cur_dfd, owns_fd))
}

fn write_all_file_at(
    sys: &mut dyn Sys,
    dirfd: i32,
    leaf: &[u8],
    data: &[u8],
    mode: u32,
    unlink_existing: bool,
    owner: Option<(Option<u32>, Option<u32>)>,
    allow_special_bits: bool,
    mtime: Option<(i64, i64)>,
) -> Result<(), i32> {
    if unlink_existing {
        match sys.unlink_at(dirfd, leaf, false) {
            Ok(()) | Err(2) => {}
            Err(e) => return Err(e),
        }
    }
    let fd = sys.open_create_at_nofollow(dirfd, leaf, 0o600, true, true)?;
    let mut off = 0usize;
    while off < data.len() {
        match sys.write_fd_partial(fd, &data[off..]) {
            Ok(0) => {
                let _ = sys.close_fd(fd);
                let _ = sys.unlink_at(dirfd, leaf, false);
                return Err(5);
            }
            Ok(n) => off += n,
            Err(e) => {
                let _ = sys.close_fd(fd);
                let _ = sys.unlink_at(dirfd, leaf, false);
                return Err(e);
            }
        }
    }
    let mut chown_ok = true;
    if let Some((u, g)) = owner {
        let u_clean = u.filter(|&v| v != u32::MAX);
        let g_clean = g.filter(|&v| v != u32::MAX);
        if u_clean.is_some() || g_clean.is_some() {
            match sys.fchown_fd(fd, u_clean, g_clean) {
                Ok(()) | Err(38) => {}
                Err(_) => chown_ok = false,
            }
        }
    }
    let final_mode = if allow_special_bits && chown_ok {
        mode & 0o7777
    } else {
        mode & 0o0777
    };
    if let Err(e) = sys.fchmod_fd(fd, final_mode) {
        if e != 38 {
            let _ = sys.close_fd(fd);
            let _ = sys.unlink_at(dirfd, leaf, false);
            return Err(e);
        }
    }
    if let Some((sec, nsec)) = mtime {
        let _ = sys.utimensat_path(Some(fd), None, Some([(sec, nsec), (sec, nsec)]), false);
    }
    if let Err(e) = sys.close_fd(fd) {
        let _ = sys.unlink_at(dirfd, leaf, false);
        return Err(e);
    }
    Ok(())
}

fn close_cpio_parent(sys: &mut dyn Sys, dfd: i32, owns: bool) {
    if owns {
        let _ = sys.close_fd(dfd);
    }
}

fn open_cpio_dst_parent(
    sys: &mut dyn Sys,
    dst_path: &[u8],
    make_dirs: bool,
) -> Result<(i32, bool, Vec<u8>), i32> {
    let is_abs = dst_path.starts_with(b"/");
    let (root_dfd, root_owns, rel) = if is_abs {
        (sys.open_dir_at(AT_FDCWD, b"/", true)?, true, &dst_path[1..])
    } else {
        (AT_FDCWD, false, dst_path)
    };
    let comps: Vec<&[u8]> = rel
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .collect();
    if comps.is_empty() || comps.contains(&&b".."[..]) {
        close_cpio_parent(sys, root_dfd, root_owns);
        return Err(if comps.is_empty() { 21 } else { 1 });
    }
    let leaf = comps[comps.len() - 1].to_vec();
    let dir_parts = &comps[..comps.len() - 1];
    if dir_parts.is_empty() {
        return Ok((root_dfd, root_owns, leaf));
    }
    match open_cpio_parent_nofollow(sys, root_dfd, dir_parts, make_dirs) {
        Ok((dfd, owns)) => {
            if owns && root_owns {
                close_cpio_parent(sys, root_dfd, true);
                Ok((dfd, true, leaf))
            } else if root_owns {
                Ok((root_dfd, true, leaf))
            } else {
                Ok((dfd, owns, leaf))
            }
        }
        Err(e) => {
            close_cpio_parent(sys, root_dfd, root_owns);
            Err(e)
        }
    }
}

fn link_cpio_paths_at(
    sys: &mut dyn Sys,
    src_path: &[u8],
    dst_path: &[u8],
    make_dirs: bool,
) -> Result<(), i32> {
    let (src_dfd, src_owns, src_leaf) = open_cpio_dst_parent(sys, src_path, false)?;
    let (dst_dfd, dst_owns, dst_leaf) = match open_cpio_dst_parent(sys, dst_path, make_dirs) {
        Ok(v) => v,
        Err(e) => {
            close_cpio_parent(sys, src_dfd, src_owns);
            return Err(e);
        }
    };
    let _ = sys.unlink_at(dst_dfd, &dst_leaf, false);
    let res = sys.link_at(src_dfd, &src_leaf, dst_dfd, &dst_leaf, false);
    close_cpio_parent(sys, dst_dfd, dst_owns);
    close_cpio_parent(sys, src_dfd, src_owns);
    res
}

fn format_cpio_mode(mode: u32) -> [u8; 10] {
    let mut buf = [b'-'; 10];
    buf[0] = match mode & 0o170000 {
        0o040000 => b'd',
        0o120000 => b'l',
        0o060000 => b'b',
        0o020000 => b'c',
        0o010000 => b'p',
        0o140000 => b's',
        _ => b'-',
    };
    let bits = [
        (0o400, b'r', 1),
        (0o200, b'w', 2),
        (0o100, b'x', 3),
        (0o040, b'r', 4),
        (0o020, b'w', 5),
        (0o010, b'x', 6),
        (0o004, b'r', 7),
        (0o002, b'w', 8),
        (0o001, b'x', 9),
    ];
    for &(mask, ch, idx) in &bits {
        if (mode & mask) != 0 {
            buf[idx] = ch;
        }
    }
    if (mode & 0o4000) != 0 {
        buf[3] = if buf[3] == b'x' { b's' } else { b'S' };
    }
    if (mode & 0o2000) != 0 {
        buf[6] = if buf[6] == b'x' { b's' } else { b'S' };
    }
    if (mode & 0o1000) != 0 {
        buf[9] = if buf[9] == b'x' { b't' } else { b'T' };
    }
    buf
}

fn format_long_line(
    ent: &CpioEntry,
    numeric: bool,
    passwd_bytes: &[u8],
    group_bytes: &[u8],
) -> Vec<u8> {
    let perm = format_cpio_mode(ent.mode);
    let user_str = if !numeric {
        lookup_uid_in_passwd(passwd_bytes, ent.uid)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|| format!("{}", ent.uid))
    } else {
        format!("{}", ent.uid)
    };
    let group_str = if !numeric {
        lookup_group_by_gid(group_bytes, ent.gid)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|| format!("{}", ent.gid))
    } else {
        format!("{}", ent.gid)
    };
    let (yr, mo, day, hr, min, _) = unix_to_ymd_hms_utc(ent.mtime as i64);
    let mon_str = MONTH_ABBR[(mo.saturating_sub(1) as usize).min(11)];
    let mut line = format!(
        "{} {:3} {:8} {:8} {:8} {} {:2} {:02}:{:02} {}",
        String::from_utf8_lossy(&perm),
        ent.nlink.max(1),
        user_str,
        group_str,
        ent.data.len(),
        String::from_utf8_lossy(mon_str),
        day,
        hr,
        min,
        String::from_utf8_lossy(&ent.name)
    );
    let _ = yr;
    if (ent.mode & 0o170000) == 0o120000 {
        line.push_str(" -> ");
        line.push_str(&String::from_utf8_lossy(&ent.data));
    }
    line.push('\n');
    line.into_bytes()
}

fn parse_owner_spec(spec: &[u8], sys: &dyn Sys) -> Result<(Option<u32>, Option<u32>), i32> {
    let sep = spec.iter().position(|&b| b == b':' || b == b'.');
    let (u_part, g_part) = match sep {
        Some(idx) => (&spec[..idx], Some(&spec[idx + 1..])),
        None => (spec, None),
    };
    let passwd_bytes = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let group_bytes = sys.read_file(b"/etc/group").unwrap_or_default();
    let uid = if u_part.is_empty() {
        None
    } else if let Ok(s) = core::str::from_utf8(u_part) {
        if let Ok(n) = s.parse::<u32>() {
            Some(n)
        } else if let Some(rec) = lookup_passwd_by_name(&passwd_bytes, u_part) {
            Some(rec.uid)
        } else {
            return Err(1);
        }
    } else {
        return Err(1);
    };
    let gid = match g_part {
        Some(gp) if !gp.is_empty() => {
            if let Ok(s) = core::str::from_utf8(gp) {
                if let Ok(n) = s.parse::<u32>() {
                    Some(n)
                } else if let Some(g) = lookup_group_by_name(&group_bytes, gp) {
                    Some(g)
                } else {
                    return Err(1);
                }
            } else {
                return Err(1);
            }
        }
        _ => None,
    };
    Ok((uid, gid))
}

fn sanitize_extract_path(raw: &[u8], no_abs: bool) -> Vec<u8> {
    let mut p = raw;
    if no_abs {
        while let Some(rest) = p.strip_prefix(b"/") {
            p = rest;
        }
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    let abs = p.starts_with(b"/");
    for comp in p.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            let _ = parts.pop();
            continue;
        }
        parts.push(comp);
    }
    if parts.is_empty() {
        return if abs { b"/".to_vec() } else { b".".to_vec() };
    }
    let mut out = Vec::new();
    if abs {
        out.push(b'/');
    }
    for (i, c) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(c);
    }
    out
}

fn join_dir_file_safe(dir: &[u8], file: &[u8]) -> Result<Vec<u8>, i32> {
    if file.contains(&0) {
        return Err(22);
    }
    let mut rel_parts: Vec<&[u8]> = Vec::new();
    for seg in file.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            return Err(1);
        }
        rel_parts.push(seg);
    }
    if rel_parts.is_empty() {
        return Ok(dir.to_vec());
    }
    let mut out = if dir == b"." {
        Vec::new()
    } else {
        let mut v = dir.to_vec();
        if !v.ends_with(b"/") {
            v.push(b'/');
        }
        v
    };
    for (idx, p) in rel_parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(p);
    }
    Ok(out)
}

fn cpio_chown_nofollow_at(
    sys: &mut dyn Sys,
    parent_dfd: i32,
    leaf: &[u8],
    full_path: &[u8],
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), i32> {
    let u = uid.filter(|&v| v != u32::MAX);
    let g = gid.filter(|&v| v != u32::MAX);
    if u.is_none() && g.is_none() {
        return Ok(());
    }
    match sys.fchown_at(parent_dfd, leaf, u, g, false) {
        Ok(()) => Ok(()),
        Err(38) => sys.chown_path(full_path, u, g, false),
        Err(e) => Err(e),
    }
}

fn cpio_effective_owner(
    sys: &dyn Sys,
    forced_owner: (Option<u32>, Option<u32>),
    preserve_owner: bool,
    ent_uid: u32,
    ent_gid: u32,
) -> Option<(Option<u32>, Option<u32>)> {
    if let (Some(u), g) = forced_owner {
        Some((Some(u), g))
    } else if let Some(g) = forced_owner.1 {
        Some((None, Some(g)))
    } else if preserve_owner && sys.geteuid() == 0 {
        Some((
            (ent_uid != u32::MAX).then_some(ent_uid),
            (ent_gid != u32::MAX).then_some(ent_gid),
        ))
    } else {
        None
    }
}

pub fn run_cpio(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut mode: Option<CpioMode> = None;
    let mut list_only = false;
    let mut format = CpioFormat::Bin;
    let mut format_explicit = false;
    let mut archive_file: Option<&[u8]> = None;
    let mut append = false;
    let mut null_term = false;
    let mut make_dirs = false;
    let mut preserve_mtime = false;
    let mut unconditional = false;
    let mut dereference = false;
    let mut hardlink_pass = false;
    let mut nonmatching = false;
    let mut pattern_file: Option<&[u8]> = None;
    let mut numeric_ids = false;
    let mut owner_spec: Option<&[u8]> = None;
    let mut block_size: usize = 512;
    let mut verbose = false;
    let mut quiet = false;
    let mut no_abs = false;
    let mut to_stdout = false;
    let mut only_verify_crc = false;
    let mut reproducible = false;
    let mut preserve_owner = true;
    let mut patterns: Vec<Vec<u8>> = Vec::new();

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            patterns.push(a.to_vec());
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (name, val) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            match name {
                b"--help" => return write_stdout_checked(sys, program_name, CPIO_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, CPIO_VERSION, 1).err().unwrap_or(0),
                b"--create" => mode = Some(CpioMode::CopyOut),
                b"--extract" => mode = Some(CpioMode::CopyIn),
                b"--pass-through" => mode = Some(CpioMode::PassThrough),
                b"--list" => list_only = true,
                b"--append" => append = true,
                b"--null" => null_term = true,
                b"--make-directories" => make_dirs = true,
                b"--preserve-modification-time" => preserve_mtime = true,
                b"--unconditional" => unconditional = true,
                b"--dereference" => dereference = true,
                b"--link" => hardlink_pass = true,
                b"--nonmatching" => nonmatching = true,
                b"--numeric-uid-gid" => numeric_ids = true,
                b"--verbose" => verbose = true,
                b"--quiet" => quiet = true,
                b"--no-absolute-filenames" => no_abs = true,
                b"--to-stdout" => to_stdout = true,
                b"--only-verify-crc" => only_verify_crc = true,
                b"--reproducible" | b"--ignore-devno" | b"--renumber-inodes" => reproducible = true,
                b"--no-preserve-owner" => preserve_owner = false,
                b"--reset-access-time" => {}
                b"--format" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            emit_stderr(sys, &format_error(program_name, None, b"option '--format' requires an argument"));
                            return 2;
                        }
                    };
                    format_explicit = true;
                    format = match v {
                        b"newc" => CpioFormat::Newc,
                        b"crc" => CpioFormat::Crc,
                        b"odc" => CpioFormat::Odc,
                        b"bin" => CpioFormat::Bin,
                        b"ustar" | b"tar" => CpioFormat::Ustar,
                        _ => {
                            emit_stderr(sys, &format_error(program_name, None, b"invalid archive format"));
                            return 2;
                        }
                    };
                }
                b"--file" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            emit_stderr(sys, &format_error(program_name, None, b"option '--file' requires an argument"));
                            return 2;
                        }
                    };
                    archive_file = Some(v);
                }
                b"--pattern-file" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            emit_stderr(sys, &format_error(program_name, None, b"option '--pattern-file' requires an argument"));
                            return 2;
                        }
                    };
                    pattern_file = Some(v);
                }
                b"--owner" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            emit_stderr(sys, &format_error(program_name, None, b"option '--owner' requires an argument"));
                            return 2;
                        }
                    };
                    owner_spec = Some(v);
                }
                b"--io-size" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            emit_stderr(sys, &format_error(program_name, None, b"option '--io-size' requires an argument"));
                            return 2;
                        }
                    };
                    let parsed = core::str::from_utf8(v).ok().and_then(|s| s.parse::<usize>().ok());
                    let Some(bs) = parsed.filter(|&n| n > 0) else {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid block size"));
                        return 2;
                    };
                    block_size = bs;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 2;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'o' => mode = Some(CpioMode::CopyOut),
                b'i' => mode = Some(CpioMode::CopyIn),
                b'p' => mode = Some(CpioMode::PassThrough),
                b't' => {
                    list_only = true;
                    if mode.is_none() {
                        mode = Some(CpioMode::CopyIn);
                    }
                }
                b'A' => append = true,
                b'0' => null_term = true,
                b'd' => make_dirs = true,
                b'm' => preserve_mtime = true,
                b'u' => unconditional = true,
                b'L' => dereference = true,
                b'l' => hardlink_pass = true,
                b'f' => nonmatching = true,
                b'n' => numeric_ids = true,
                b'B' => block_size = 5120,
                b'v' => verbose = true,
                b'a' | b'r' | b's' | b'S' | b'b' | b'k' => {}
                b'V' => return write_stdout_checked(sys, program_name, CPIO_VERSION, 1).err().unwrap_or(0),
                b'H' | b'F' | b'I' | b'O' | b'E' | b'R' | b'C' => {
                    let opt = a[j];
                    let arg_val = if j + 1 < a.len() {
                        let v = &a[j + 1..];
                        j = a.len();
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        args[i]
                    } else {
                        emit_stderr(sys, &format_error(program_name, None, b"option requires an argument"));
                        return 2;
                    };
                    match opt {
                        b'H' => {
                            format_explicit = true;
                            format = match arg_val {
                                b"newc" => CpioFormat::Newc,
                                b"crc" => CpioFormat::Crc,
                                b"odc" => CpioFormat::Odc,
                                b"bin" => CpioFormat::Bin,
                                b"ustar" | b"tar" => CpioFormat::Ustar,
                                _ => {
                                    emit_stderr(sys, &format_error(program_name, None, b"invalid archive format"));
                                    return 2;
                                }
                            };
                        }
                        b'F' | b'I' | b'O' => archive_file = Some(arg_val),
                        b'E' => pattern_file = Some(arg_val),
                        b'R' => owner_spec = Some(arg_val),
                        b'C' => {
                            let parsed = core::str::from_utf8(arg_val).ok().and_then(|s| s.parse::<usize>().ok());
                            let Some(bs) = parsed.filter(|&n| n > 0) else {
                                emit_stderr(sys, &format_error(program_name, None, b"invalid block size"));
                                return 2;
                            };
                            block_size = bs;
                        }
                        _ => {}
                    }
                    continue;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid option"));
                    return 2;
                }
            }
            j += 1;
        }
        i += 1;
    }

    let eff_mode = match mode {
        Some(m) => m,
        None if list_only => CpioMode::CopyIn,
        None => {
            emit_stderr(sys, &format_error(program_name, None, b"You must specify one of -oipt options."));
            return 2;
        }
    };

    if let Some(pfile) = pattern_file {
        match sys.read_file(pfile) {
            Ok(bytes) => {
                for line in bytes.split(|&b| b == b'\n') {
                    let l = line.strip_suffix(b"\r").unwrap_or(line);
                    if !l.is_empty() {
                        patterns.push(l.to_vec());
                    }
                }
            }
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), pfile));
                return 2;
            }
        }
    }

    let forced_owner = match owner_spec {
        Some(spec) => match parse_owner_spec(spec, sys) {
            Ok(pair) => pair,
            Err(_) => {
                emit_stderr(sys, &format_error(program_name, None, b"invalid user/group specification"));
                return 2;
            }
        },
        None => (None, None),
    };

    match eff_mode {
        CpioMode::CopyOut => {
            let input_list = match read_all_stdin(sys) {
                Ok(v) => v,
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), b"stdin"));
                    return 2;
                }
            };
            let sep = if null_term { b'\0' } else { b'\n' };
            let raw_paths: Vec<Vec<u8>> = input_list
                .split(|&b| b == sep)
                .map(|s| if null_term { s } else { s.strip_suffix(b"\r").unwrap_or(s) })
                .filter(|s| !s.is_empty())
                .map(|s| s.to_vec())
                .collect();

            // Count how many paths map to each (dev, ino) so newc/crc emits payload on final link.
            let mut stats: Vec<(Vec<u8>, FileStat)> = Vec::new();
            let mut ino_counts: BTreeMap<(u64, u64), usize> = BTreeMap::new();
            let mut err_rc = 0i32;

            for p in &raw_paths {
                let st_res = match sys.stat(p, dereference) {
                    Ok(st) => Ok(st),
                    Err(_e) if !dereference && sys.lstat_kind(p) == Ok(FileKind::Symlink) => {
                        Ok(FileStat {
                            dev: 1,
                            ino: 0,
                            nlink: 1,
                            mode: 0o120777,
                            ..Default::default()
                        })
                    }
                    Err(e) => Err(e),
                };
                match st_res {
                    Ok(st) => {
                        if (st.mode & 0o170000) == 0o100000 && st.nlink > 1 {
                            *ino_counts.entry((st.dev, st.ino)).or_insert(0) += 1;
                        }
                        stats.push((p.clone(), st));
                    }
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), p));
                        err_rc = 2;
                    }
                }
            }

            let mut out = Vec::new();
            if append {
                if let Some(af) = archive_file {
                    if let Ok(existing) = sys.read_file(af) {
                        let mut append_budget =
                            crate::security_gate::resource_budget_for_env(b"cpio", sys);
                        if let Ok(old_ents) = decode_cpio_stream(&existing, &mut append_budget) {
                            if !format_explicit {
                                if let Some(first) = old_ents.first() {
                                    format = first.from_format;
                                }
                            }
                            for oe in &old_ents {
                                match format {
                                    CpioFormat::Newc => encode_newc_or_crc_record(&mut out, oe, false),
                                    CpioFormat::Crc => encode_newc_or_crc_record(&mut out, oe, true),
                                    CpioFormat::Odc => encode_odc_record(&mut out, oe),
                                    CpioFormat::Bin => encode_bin_record(&mut out, oe),
                                    CpioFormat::Ustar => encode_ustar_record(&mut out, oe),
                                }
                            }
                        }
                    }
                }
            }

            let mut seen_counts: BTreeMap<(u64, u64), usize> = BTreeMap::new();
            let mut ustar_first_link: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
            let mut repro_ino = 1u64;

            for (p, st) in &stats {
                let ftype = st.mode & 0o170000;
                let mut data = Vec::new();
                let mut linkname = None;

                if ftype == 0o120000 {
                    match sys.readlink(p) {
                        Ok(t) => data = t,
                        Err(e) => {
                            emit_stderr(sys, &format_error(program_name, Some(e), p));
                            err_rc = 2;
                            continue;
                        }
                    }
                } else if ftype == 0o100000 {
                    let key = (st.dev, st.ino);
                    let total_group = ino_counts.get(&key).copied().unwrap_or(1);
                    let seen = seen_counts.entry(key).or_insert(0);
                    *seen += 1;
                    let emit_data = match format {
                        CpioFormat::Newc | CpioFormat::Crc => *seen == total_group,
                        CpioFormat::Ustar => {
                            if let Some(target) = ustar_first_link.get(&key) {
                                linkname = Some(target.clone());
                                false
                            } else {
                                if total_group > 1 {
                                    ustar_first_link.insert(key, p.clone());
                                }
                                true
                            }
                        }
                        CpioFormat::Odc | CpioFormat::Bin => true,
                    };
                    if emit_data {
                        match sys.read_file(p) {
                            Ok(bytes) => data = bytes,
                            Err(e) => {
                                emit_stderr(sys, &format_error(program_name, Some(e), p));
                                err_rc = 2;
                                continue;
                            }
                        }
                    }
                }

                let ent = CpioEntry {
                    dev: if reproducible { 0 } else { st.dev },
                    ino: if reproducible {
                        let cur = repro_ino;
                        repro_ino += 1;
                        cur
                    } else {
                        st.ino
                    },
                    mode: st.mode,
                    uid: forced_owner.0.unwrap_or(st.uid),
                    gid: forced_owner.1.unwrap_or(st.gid),
                    nlink: st.nlink as u32,
                    rdev_maj: major_num(st.rdev),
                    rdev_min: minor_num(st.rdev),
                    mtime: if reproducible { 0 } else { st.mtime_sec.max(0) as u64 },
                    name: p.clone(),
                    data,
                    linkname,
                    from_format: format,
                };

                if verbose {
                    let mut line = p.clone();
                    line.push(b'\n');
                    emit_stderr(sys, &line);
                }

                match format {
                    CpioFormat::Newc => encode_newc_or_crc_record(&mut out, &ent, false),
                    CpioFormat::Crc => encode_newc_or_crc_record(&mut out, &ent, true),
                    CpioFormat::Odc => encode_odc_record(&mut out, &ent),
                    CpioFormat::Bin => encode_bin_record(&mut out, &ent),
                    CpioFormat::Ustar => encode_ustar_record(&mut out, &ent),
                }
            }

            if format == CpioFormat::Ustar {
                out.resize(out.len() + 1024, 0);
            } else {
                let trailer = CpioEntry {
                    dev: 0,
                    ino: 0,
                    mode: 0,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    rdev_maj: 0,
                    rdev_min: 0,
                    mtime: 0,
                    name: b"TRAILER!!!".to_vec(),
                    data: Vec::new(),
                    linkname: None,
                    from_format: format,
                };
                match format {
                    CpioFormat::Newc => encode_newc_or_crc_record(&mut out, &trailer, false),
                    CpioFormat::Crc => encode_newc_or_crc_record(&mut out, &trailer, true),
                    CpioFormat::Odc => encode_odc_record(&mut out, &trailer),
                    CpioFormat::Bin => encode_bin_record(&mut out, &trailer),
                    CpioFormat::Ustar => {}
                }
                let rem = out.len() % block_size;
                if rem != 0 {
                    out.resize(out.len() + (block_size - rem), 0);
                }
            }

            if let Some(af) = archive_file {
                if let Err(e) = write_all_file(sys, af, &out, 0o644) {
                    emit_stderr(sys, &format_error(program_name, Some(e), af));
                    return 2;
                }
            } else if let Err(rc) = write_stdout_checked(sys, program_name, &out, 2) {
                return rc;
            }

            if !quiet {
                let blocks = out.len().div_ceil(512);
                let msg = format!("{blocks} {}\n", if blocks == 1 { "block" } else { "blocks" });
                emit_stderr(sys, msg.as_bytes());
            }
            err_rc
        }

        CpioMode::CopyIn => {
            let archive_bytes = match archive_file {
                Some(af) => match sys.read_file(af) {
                    Ok(v) => v,
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), af));
                        return 2;
                    }
                },
                None => match read_all_stdin(sys) {
                    Ok(v) => v,
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), b"stdin"));
                        return 2;
                    }
                },
            };

            let mut cpio_budget = crate::security_gate::resource_budget_for_env(b"cpio", sys);
            let entries = match decode_cpio_stream(&archive_bytes, &mut cpio_budget) {
                Ok(v) => v,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };

            let passwd_bytes = if list_only && verbose && !numeric_ids {
                sys.read_file(b"/etc/passwd").unwrap_or_default()
            } else {
                Vec::new()
            };
            let group_bytes = if list_only && verbose && !numeric_ids {
                sys.read_file(b"/etc/group").unwrap_or_default()
            } else {
                Vec::new()
            };

            let matches_filter = |name: &[u8]| -> bool {
                if patterns.is_empty() {
                    return true;
                }
                let matched = patterns.iter().any(|pat| fnmatch_opts(pat, name, false));
                if nonmatching { !matched } else { matched }
            };

            let mut deferred_links: BTreeMap<(u64, u64), Vec<Vec<u8>>> = BTreeMap::new();
            let mut extracted_by_ino: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
            let mut deferred_symlinks: Vec<(Vec<u8>, Vec<u8>, Option<(Option<u32>, Option<u32>)>)> = Vec::new();
            let mut err_rc = 0i32;

            for ent in &entries {
                if !matches_filter(&ent.name) {
                    continue;
                }
                if only_verify_crc {
                    continue;
                }
                if list_only {
                    let line = if verbose {
                        format_long_line(ent, numeric_ids, &passwd_bytes, &group_bytes)
                    } else {
                        let mut l = ent.name.clone();
                        l.push(b'\n');
                        l
                    };
                    if let Err(rc) = write_stdout_checked(sys, program_name, &line, 2) {
                        return rc;
                    }
                    continue;
                }

                let dst_path = sanitize_extract_path(&ent.name, no_abs);
                if to_stdout {
                    if (ent.mode & 0o170000) == 0o100000 {
                        if let Err(rc) = write_stdout_checked(sys, program_name, &ent.data, 2) {
                            return rc;
                        }
                    }
                    continue;
                }

                if dst_path == b"." || dst_path == b"/" {
                    continue;
                }

                if let Some(ref target) = ent.linkname {
                    let t_clean = sanitize_extract_path(target, no_abs);
                    if let Err(e) = link_cpio_paths_at(sys, &t_clean, &dst_path, make_dirs) {
                        emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                        err_rc = 2;
                    }
                    continue;
                }

                let ftype = ent.mode & 0o170000;
                let desired_owner =
                    cpio_effective_owner(sys, forced_owner, preserve_owner, ent.uid, ent.gid);
                let allow_special_bits =
                    sys.geteuid() != 0 || preserve_owner || forced_owner.0.is_some() || forced_owner.1.is_some();
                if ftype == 0o120000 {
                    deferred_symlinks.push((dst_path, ent.data.clone(), desired_owner));
                    if verbose {
                        let mut l = ent.name.clone();
                        l.push(b'\n');
                        emit_stderr(sys, &l);
                    }
                    continue;
                }

                let (parent_dfd, parent_owns, leaf) = match open_cpio_dst_parent(sys, &dst_path, make_dirs) {
                    Ok(v) => v,
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                        err_rc = 2;
                        continue;
                    }
                };

                // Skip existing newer or same-age files unless `-u`
                let mut existing_older = false;
                if ftype != 0o040000 {
                    if let Ok(existing_st) = sys.fstat_at(parent_dfd, &leaf, false) {
                        if !unconditional && existing_st.mtime_sec >= ent.mtime as i64 {
                            close_cpio_parent(sys, parent_dfd, parent_owns);
                            continue;
                        }
                        existing_older = true;
                    }
                }

                let perm = ent.mode & 0o7777;
                let mut meta_applied = false;
                match ftype {
                    0o040000 => {
                        match sys.mkdir_at(parent_dfd, &leaf, perm & 0o0777) {
                            Ok(()) | Err(17) => {
                                if let Ok(dfd) = sys.open_dir_at(parent_dfd, &leaf, true) {
                                    let mut chown_ok = true;
                                    if let Some((u, g)) = desired_owner {
                                        if let Err(e) = sys.fchown_fd(dfd, u, g) {
                                            if e != 38 {
                                                chown_ok = false;
                                            }
                                        }
                                    }
                                    let dmode = if allow_special_bits && chown_ok {
                                        perm
                                    } else {
                                        perm & 0o0777
                                    };
                                    let _ = sys.fchmod_fd(dfd, dmode);
                                    if preserve_mtime {
                                        let t = ent.mtime as i64;
                                        let _ = sys.utimensat_path(
                                            Some(dfd),
                                            None,
                                            Some([(t, 0), (t, 0)]),
                                            false,
                                        );
                                    }
                                    let _ = sys.close_fd(dfd);
                                    meta_applied = true;
                                } else {
                                    close_cpio_parent(sys, parent_dfd, parent_owns);
                                    emit_stderr(sys, &format_error(program_name, Some(20), &dst_path));
                                    err_rc = 2;
                                    continue;
                                }
                            }
                            Err(e) => {
                                close_cpio_parent(sys, parent_dfd, parent_owns);
                                emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                                err_rc = 2;
                                continue;
                            }
                        }
                    }
                    0o010000 => {
                        let _ = sys.unlink_at(parent_dfd, &leaf, false);
                        let res = match sys.mkfifo_at(parent_dfd, &leaf, perm & 0o0777) {
                            Err(38) => sys.mkfifo(&dst_path, perm & 0o0777),
                            other => other,
                        };
                        if let Err(e) = res {
                            close_cpio_parent(sys, parent_dfd, parent_owns);
                            emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                            err_rc = 2;
                            continue;
                        }
                    }
                    0o020000 | 0o060000 => {
                        let _ = sys.unlink_at(parent_dfd, &leaf, false);
                        let rdev = make_dev(ent.rdev_maj, ent.rdev_min);
                        let res = match sys.mknod_at(parent_dfd, &leaf, ftype | (perm & 0o0777), rdev) {
                            Err(38) => sys.mknod(&dst_path, ftype | (perm & 0o0777), rdev),
                            other => other,
                        };
                        if let Err(e) = res {
                            close_cpio_parent(sys, parent_dfd, parent_owns);
                            emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                            err_rc = 2;
                            continue;
                        }
                    }
                    _ => {
                        let key = (ent.dev, ent.ino);
                        if ent.nlink > 1 && ent.data.is_empty() && ent.from_format != CpioFormat::Ustar {
                            close_cpio_parent(sys, parent_dfd, parent_owns);
                            if let Some(first_path) = extracted_by_ino.get(&key) {
                                if let Err(e) = link_cpio_paths_at(sys, first_path, &dst_path, make_dirs) {
                                    emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                                    err_rc = 2;
                                }
                                if verbose {
                                    let mut l = ent.name.clone();
                                    l.push(b'\n');
                                    emit_stderr(sys, &l);
                                }
                                continue;
                            }
                            deferred_links.entry(key).or_default().push(dst_path.clone());
                            if verbose {
                                let mut l = ent.name.clone();
                                l.push(b'\n');
                                emit_stderr(sys, &l);
                            }
                            continue;
                        }

                        let mtime_opt = preserve_mtime.then_some((ent.mtime as i64, 0i64));
                        if let Err(e) = write_all_file_at(
                            sys,
                            parent_dfd,
                            &leaf,
                            &ent.data,
                            perm,
                            unconditional || existing_older,
                            desired_owner,
                            allow_special_bits,
                            mtime_opt,
                        ) {
                            close_cpio_parent(sys, parent_dfd, parent_owns);
                            emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                            err_rc = 2;
                            continue;
                        }
                        meta_applied = true;
                        if ent.nlink > 1 {
                            extracted_by_ino.insert(key, dst_path.clone());
                            if let Some(links) = deferred_links.remove(&key) {
                                for lp in links {
                                    if let Err(e) = link_cpio_paths_at(sys, &dst_path, &lp, make_dirs) {
                                        emit_stderr(sys, &format_error(program_name, Some(e), &lp));
                                        err_rc = 2;
                                    }
                                }
                            }
                        }
                    }
                }

                if !meta_applied {
                    if let Some((u, g)) = desired_owner {
                        let _ = cpio_chown_nofollow_at(sys, parent_dfd, &leaf, &dst_path, u, g);
                    }
                    if preserve_mtime {
                        let t = ent.mtime as i64;
                        if sys.utimensat_at(parent_dfd, &leaf, Some([(t, 0), (t, 0)]), true) == Err(38) {
                            let _ = sys.utimensat_path(None, Some(&dst_path), Some([(t, 0), (t, 0)]), true);
                        }
                    }
                }
                close_cpio_parent(sys, parent_dfd, parent_owns);
                if verbose {
                    let mut l = ent.name.clone();
                    l.push(b'\n');
                    emit_stderr(sys, &l);
                }
            }

            // Any deferred empty hardlinks (all members genuinely 0 bytes)
            for (_key, paths) in deferred_links {
                if let Some(first) = paths.first() {
                    let first_res = open_cpio_dst_parent(sys, first, make_dirs).and_then(|(dfd, owns, leaf)| {
                        let r = write_all_file_at(sys, dfd, &leaf, b"", 0o644, unconditional, None, false, None);
                        close_cpio_parent(sys, dfd, owns);
                        r
                    });
                    if let Err(e) = first_res {
                        emit_stderr(sys, &format_error(program_name, Some(e), first));
                        err_rc = 2;
                        continue;
                    }
                    for other in &paths[1..] {
                        if let Err(e) = link_cpio_paths_at(sys, first, other, make_dirs) {
                            emit_stderr(sys, &format_error(program_name, Some(e), other));
                            err_rc = 2;
                        }
                    }
                }
            }

            // Create symlinks only after all regular files/dirs/links have been extracted
            for (dst_path, target, owner) in deferred_symlinks {
                match open_cpio_dst_parent(sys, &dst_path, make_dirs) {
                    Ok((parent_dfd, parent_owns, leaf)) => {
                        let skip = if !unconditional {
                            sys.fstat_at(parent_dfd, &leaf, false).is_ok()
                        } else {
                            let _ = sys.unlink_at(parent_dfd, &leaf, false);
                            false
                        };
                        if !skip {
                            if let Err(e) = sys.symlink_at(&target, parent_dfd, &leaf) {
                                emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                                err_rc = 2;
                            } else if let Some((u, g)) = owner {
                                let _ = cpio_chown_nofollow_at(sys, parent_dfd, &leaf, &dst_path, u, g);
                            }
                        }
                        close_cpio_parent(sys, parent_dfd, parent_owns);
                    }
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), &dst_path));
                        err_rc = 2;
                    }
                }
            }

            if !quiet && !list_only && !to_stdout {
                let blocks = archive_bytes.len().div_ceil(512);
                let msg = format!("{blocks} {}\n", if blocks == 1 { "block" } else { "blocks" });
                emit_stderr(sys, msg.as_bytes());
            }
            err_rc
        }

        CpioMode::PassThrough => {
            let Some(dst_dir) = patterns.first() else {
                emit_stderr(sys, &format_error(program_name, None, b"missing destination directory"));
                return 2;
            };
            if let Ok(st) = sys.stat(dst_dir, true) {
                if (st.mode & 0o170000) != 0o040000 {
                    emit_stderr(sys, &format_error(program_name, Some(20), dst_dir));
                    return 2;
                }
            } else if make_dirs {
                let _ = ensure_parent_dirs(sys, dst_dir);
                let _ = sys.mkdir(dst_dir, 0o755);
            } else {
                emit_stderr(sys, &format_error(program_name, Some(2), dst_dir));
                return 2;
            }

            let input_list = match read_all_stdin(sys) {
                Ok(v) => v,
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), b"stdin"));
                    return 2;
                }
            };
            let sep = if null_term { b'\0' } else { b'\n' };
            let mut copied_bytes = 0usize;
            let mut err_rc = 0i32;
            let mut deferred_pass_symlinks: Vec<(Vec<u8>, Vec<u8>, Option<(Option<u32>, Option<u32>)>)> = Vec::new();
            for raw in input_list.split(|&b| b == sep) {
                let src = if null_term { raw } else { raw.strip_suffix(b"\r").unwrap_or(raw) };
                if src.is_empty() {
                    continue;
                }
                let st = match sys.stat(src, dereference) {
                    Ok(s) => s,
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), src));
                        err_rc = 2;
                        continue;
                    }
                };
                let dst = match join_dir_file_safe(dst_dir, src) {
                    Ok(p) => p,
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), src));
                        err_rc = 2;
                        continue;
                    }
                };
                let ftype = st.mode & 0o170000;
                let perm = st.mode & 0o7777;
                let desired_owner =
                    cpio_effective_owner(sys, forced_owner, preserve_owner, st.uid, st.gid);
                let allow_special_bits =
                    sys.geteuid() != 0 || preserve_owner || forced_owner.0.is_some() || forced_owner.1.is_some();

                if ftype == 0o120000 {
                    if let Ok(target) = sys.readlink(src) {
                        deferred_pass_symlinks.push((dst, target, desired_owner));
                    }
                    continue;
                }

                let (parent_dfd, parent_owns, leaf) = match open_cpio_dst_parent(sys, &dst, make_dirs) {
                    Ok(v) => v,
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), &dst));
                        err_rc = 2;
                        continue;
                    }
                };

                let mut existing_older = false;
                if ftype != 0o040000 {
                    if let Ok(existing_st) = sys.fstat_at(parent_dfd, &leaf, false) {
                        if !unconditional && existing_st.mtime_sec >= st.mtime_sec {
                            close_cpio_parent(sys, parent_dfd, parent_owns);
                            continue;
                        }
                        existing_older = true;
                    }
                }

                let mtime_opt = preserve_mtime.then_some((st.mtime_sec, st.mtime_nsec));
                let mut meta_applied = false;
                match ftype {
                    0o040000 => {
                        match sys.mkdir_at(parent_dfd, &leaf, perm & 0o0777) {
                            Ok(()) | Err(17) => {
                                if let Ok(dfd) = sys.open_dir_at(parent_dfd, &leaf, true) {
                                    let mut chown_ok = true;
                                    if let Some((u, g)) = desired_owner {
                                        if let Err(e) = sys.fchown_fd(dfd, u, g) {
                                            if e != 38 {
                                                chown_ok = false;
                                            }
                                        }
                                    }
                                    let dmode = if allow_special_bits && chown_ok {
                                        perm
                                    } else {
                                        perm & 0o0777
                                    };
                                    let _ = sys.fchmod_fd(dfd, dmode);
                                    if let Some((sec, nsec)) = mtime_opt {
                                        let _ = sys.utimensat_path(
                                            Some(dfd),
                                            None,
                                            Some([(sec, nsec), (sec, nsec)]),
                                            false,
                                        );
                                    }
                                    let _ = sys.close_fd(dfd);
                                    meta_applied = true;
                                } else {
                                    close_cpio_parent(sys, parent_dfd, parent_owns);
                                    emit_stderr(sys, &format_error(program_name, Some(20), &dst));
                                    err_rc = 2;
                                    continue;
                                }
                            }
                            Err(e) => {
                                close_cpio_parent(sys, parent_dfd, parent_owns);
                                emit_stderr(sys, &format_error(program_name, Some(e), &dst));
                                err_rc = 2;
                                continue;
                            }
                        }
                    }
                    0o010000 => {
                        if unconditional || existing_older {
                            let _ = sys.unlink_at(parent_dfd, &leaf, false);
                        }
                        let res = match sys.mkfifo_at(parent_dfd, &leaf, perm & 0o0777) {
                            Err(38) => sys.mkfifo(&dst, perm & 0o0777),
                            other => other,
                        };
                        if let Err(e) = res {
                            close_cpio_parent(sys, parent_dfd, parent_owns);
                            emit_stderr(sys, &format_error(program_name, Some(e), &dst));
                            err_rc = 2;
                            continue;
                        }
                    }
                    0o020000 | 0o060000 => {
                        if unconditional || existing_older {
                            let _ = sys.unlink_at(parent_dfd, &leaf, false);
                        }
                        let res = match sys.mknod_at(parent_dfd, &leaf, ftype | (perm & 0o0777), st.rdev) {
                            Err(38) => sys.mknod(&dst, ftype | (perm & 0o0777), st.rdev),
                            other => other,
                        };
                        if let Err(e) = res {
                            close_cpio_parent(sys, parent_dfd, parent_owns);
                            emit_stderr(sys, &format_error(program_name, Some(e), &dst));
                            err_rc = 2;
                            continue;
                        }
                    }
                    0o140000 => {
                        close_cpio_parent(sys, parent_dfd, parent_owns);
                        emit_stderr(sys, &format_error(program_name, None, b"socket ignored"));
                        continue;
                    }
                    _ => {
                        let linked = if hardlink_pass {
                            if unconditional || existing_older {
                                let _ = sys.unlink_at(parent_dfd, &leaf, false);
                            }
                            link_cpio_paths_at(sys, src, &dst, make_dirs).is_ok()
                        } else {
                            false
                        };
                        if !linked {
                            match sys.read_file(src) {
                                Ok(bytes) => {
                                    copied_bytes += bytes.len();
                                    if let Err(e) = write_all_file_at(
                                        sys,
                                        parent_dfd,
                                        &leaf,
                                        &bytes,
                                        perm,
                                        unconditional || existing_older,
                                        desired_owner,
                                        allow_special_bits,
                                        mtime_opt,
                                    ) {
                                        close_cpio_parent(sys, parent_dfd, parent_owns);
                                        emit_stderr(sys, &format_error(program_name, Some(e), &dst));
                                        err_rc = 2;
                                        continue;
                                    }
                                    meta_applied = true;
                                }
                                Err(e) => {
                                    close_cpio_parent(sys, parent_dfd, parent_owns);
                                    emit_stderr(sys, &format_error(program_name, Some(e), src));
                                    err_rc = 2;
                                    continue;
                                }
                            }
                        } else {
                            meta_applied = true;
                        }
                    }
                }
                if !meta_applied {
                    if let Some((u, g)) = desired_owner {
                        let _ = cpio_chown_nofollow_at(sys, parent_dfd, &leaf, &dst, u, g);
                    }
                    if let Some((sec, nsec)) = mtime_opt {
                        if sys.utimensat_at(parent_dfd, &leaf, Some([(sec, nsec), (sec, nsec)]), true) == Err(38) {
                            let _ = sys.utimensat_path(None, Some(&dst), Some([(sec, nsec), (sec, nsec)]), true);
                        }
                    }
                }
                close_cpio_parent(sys, parent_dfd, parent_owns);
                if verbose {
                    let mut l = dst;
                    l.push(b'\n');
                    emit_stderr(sys, &l);
                }
            }
            for (dst, target, owner) in deferred_pass_symlinks {
                match open_cpio_dst_parent(sys, &dst, make_dirs) {
                    Ok((parent_dfd, parent_owns, leaf)) => {
                        let skip = if !unconditional {
                            sys.fstat_at(parent_dfd, &leaf, false).is_ok()
                        } else {
                            let _ = sys.unlink_at(parent_dfd, &leaf, false);
                            false
                        };
                        if !skip {
                            if let Err(e) = sys.symlink_at(&target, parent_dfd, &leaf) {
                                emit_stderr(sys, &format_error(program_name, Some(e), &dst));
                                err_rc = 2;
                            } else if let Some((u, g)) = owner {
                                let _ = cpio_chown_nofollow_at(sys, parent_dfd, &leaf, &dst, u, g);
                            }
                        }
                        close_cpio_parent(sys, parent_dfd, parent_owns);
                        if verbose {
                            let mut l = dst;
                            l.push(b'\n');
                            emit_stderr(sys, &l);
                        }
                    }
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), &dst));
                        err_rc = 2;
                    }
                }
            }
            if !quiet {
                let blocks = copied_bytes.div_ceil(512);
                let msg = format!("{blocks} {}\n", if blocks == 1 { "block" } else { "blocks" });
                emit_stderr(sys, msg.as_bytes());
            }
            let _ = short_program_name;
            err_rc
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn cpio_newc_crc_odc_bin_and_passthrough_roundtrip() {
        for fmt in [b"newc".as_slice(), b"crc", b"odc", b"bin", b"ustar"] {
            let mut src_sys = MockSys::default();
            src_sys.files.insert(b"dir/alpha.txt".to_vec(), b"initramfs payload\n".to_vec());
            src_sys.dirs.push(b"dir".to_vec());
            src_sys.symlinks.insert(b"dir/link.txt".to_vec(), b"alpha.txt".to_vec());
            src_sys.stdin = b"dir\ndir/alpha.txt\ndir/link.txt\n".to_vec();

            assert_eq!(run_cpio(b"cpio", &[b"-o", b"-H", fmt, b"--quiet"], &mut src_sys), 0);
            let archive = src_sys.stdout.clone();
            assert!(!archive.is_empty());

            // List contents
            let mut list_sys = MockSys::default();
            list_sys.stdin = archive.clone();
            assert_eq!(run_cpio(b"cpio", &[b"-t", b"--quiet"], &mut list_sys), 0);
            assert!(String::from_utf8_lossy(&list_sys.stdout).contains("dir/alpha.txt"));

            // Extract archive
            let mut dst_sys = MockSys::default();
            dst_sys.stdin = archive;
            assert_eq!(run_cpio(b"cpio", &[b"-i", b"-d", b"--quiet"], &mut dst_sys), 0);
            assert_eq!(dst_sys.files.get(b"dir/alpha.txt".as_slice()).unwrap(), b"initramfs payload\n");
            assert_eq!(dst_sys.symlinks.get(b"dir/link.txt".as_slice()).unwrap(), b"alpha.txt");
        }

        // Pass-through mode
        let mut pass_sys = MockSys::default();
        pass_sys.files.insert(b"a/hello.txt".to_vec(), b"world".to_vec());
        pass_sys.dirs.push(b"out".to_vec());
        pass_sys.stdin = b"a/hello.txt\n".to_vec();
        assert_eq!(run_cpio(b"cpio", &[b"-p", b"-d", b"--quiet", b"out"], &mut pass_sys), 0);
        assert_eq!(pass_sys.files.get(b"out/a/hello.txt".as_slice()).unwrap(), b"world");
    }

    #[test]
    fn cpio_blocks_symlink_parent_traversal_and_defers_symlinks() {
        let mut src_sys = MockSys::default();
        src_sys.dirs.push(b"sub".to_vec());
        src_sys.files.insert(b"sub/pwn.txt".to_vec(), b"evil".to_vec());
        src_sys.stdin = b"sub/pwn.txt\n".to_vec();
        assert_eq!(run_cpio(b"cpio", &[b"-o", b"-H", b"newc", b"--quiet"], &mut src_sys), 0);
        let archive = src_sys.stdout.clone();

        let mut dst_sys = MockSys::default();
        dst_sys.dirs.push(b"escape".to_vec());
        dst_sys.symlinks.insert(b"sub".to_vec(), b"escape".to_vec());
        dst_sys.stdin = archive;
        assert_ne!(run_cpio(b"cpio", &[b"-i", b"-d", b"--quiet"], &mut dst_sys), 0);
        assert!(!dst_sys.files.contains_key(b"escape/pwn.txt".as_slice()));
        assert!(!dst_sys.files.contains_key(b"sub/pwn.txt".as_slice()));
    }
}
