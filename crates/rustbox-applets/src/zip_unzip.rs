// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `zip` and `unzip` PKZIP archive utilities (Store, DEFLATE, Bzip2).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::bzip2::bzip2_decompress;
use rustbox_core::diag::format_error;
use rustbox_core::digest::crc32b_ieee;
use rustbox_core::fnmatch_glob::fnmatch_opts;
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_core::zlib_cramfs::{deflate_raw, inflate_raw};
use rustbox_sys::{FileKind, Sys};

use crate::common::{emit_stderr, read_all_stdin, write_stdout_checked};

const ZIP_HELP: &[u8] = b"Usage: zip [OPTIONS] zipfile [file ...]\n\
Package and compress (archive) files in PKZIP format.\n\
\n\
  -r, --recurse-paths   travel the directory structure recursively\n\
  -q, --quiet           quiet operation\n\
  -v, --verbose         verbose operation / print version info\n\
  -0 .. -9              compression level (0 = store, 1..9 = deflate)\n\
  -j, --junk-paths      junk (do not record) directory names\n\
  -y, --symlinks        store symbolic links as links instead of target\n\
  -d, --delete          delete matching entries from existing archive\n\
  -u, --update          update existing entries if newer or add new\n\
  -f, --freshen         update only existing entries if newer\n\
  -T, --test            test zipfile integrity after writing\n\
  -@, --names-stdin     read file paths to add from standard input\n\
  -x, --exclude PAT     exclude files matching pattern PAT\n\
  -h, --help            display this help and exit\n\
  -V, --version         display version information and exit\n";

const UNZIP_HELP: &[u8] = b"Usage: unzip [-Z] [OPTIONS] file[.zip] [list...] [-x xlist...]\n\
List, test and extract compressed files in a ZIP archive.\n\
\n\
  -l                    list archive files (short format)\n\
  -v                    list archive files (verbose format) / version info\n\
  -t                    test archive data\n\
  -p                    extract files to stdout (pipe)\n\
  -c                    extract files to stdout with file headers\n\
  -d DIR                extract files into directory DIR\n\
  -o                    overwrite existing files without prompting\n\
  -n                    never overwrite existing files\n\
  -j                    junk paths (do not create directories)\n\
  -q, -qq               quiet mode\n\
  -Z, -1                zipinfo / bare filename list\n\
  -x PAT...             exclude files matching patterns\n\
  -h, --help            display this help and exit\n\
      --version         display version information and exit\n";

const ZIP_VERSION: &[u8] = b"Zip 3.0 (rustbox)\n";
const UNZIP_VERSION: &[u8] = b"UnZip 6.00 (rustbox)\n";

#[derive(Clone)]
struct ZipMember {
    name: Vec<u8>,
    method: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    dos_time: u16,
    dos_date: u16,
    unix_mode: u32,
    mtime_unix: Option<i64>,
    comp_data: Vec<u8>,
}

#[inline]
pub fn unix_to_dos_time_date(unix_secs: i64) -> (u16, u16) {
    let (yr, mo, day, hr, min, sec) = unix_to_ymd_hms_utc(unix_secs);
    let y = (yr.clamp(1980, 2107) - 1980) as u16;
    let m = (mo as u16).clamp(1, 12);
    let d = (day as u16).clamp(1, 31);
    let h = (hr as u16).min(23);
    let mn = (min as u16).min(59);
    let sc2 = ((sec as u16) / 2).min(29);
    let dos_time = (h << 11) | (mn << 5) | sc2;
    let dos_date = (y << 9) | (m << 5) | d;
    (dos_time, dos_date)
}

#[inline]
fn dos_date_time_to_tuple(dos_time: u16, dos_date: u16) -> (u16, u16, u16, u16, u16) {
    let yr = 1980 + ((dos_date >> 9) & 0x7f);
    let mo = ((dos_date >> 5) & 0x0f).max(1);
    let dy = (dos_date & 0x1f).max(1);
    let hr = (dos_time >> 11) & 0x1f;
    let mn = (dos_time >> 5) & 0x3f;
    (yr, mo, dy, hr, mn)
}

fn rd16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn rd32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65535);
    let mut pos = data.len() - 22;
    loop {
        if &data[pos..pos + 4] == b"PK\x05\x06" {
            let clen = rd16_le(data, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + clen == data.len() {
                return Some(pos);
            }
        }
        if pos <= min_pos {
            break;
        }
        pos -= 1;
    }
    None
}

fn parse_zip_archive(data: &[u8]) -> Result<Vec<ZipMember>, &'static str> {
    let eocd = find_eocd(data).ok_or("End-of-central-directory signature not found.")?;
    let mut total_entries = rd16_le(data, eocd + 10).unwrap_or(0) as u64;
    let mut cd_offset = rd32_le(data, eocd + 16).unwrap_or(0) as u64;

    if eocd >= 20 && &data[eocd - 20..eocd - 16] == b"PK\x06\x07" {
        let loc64 = rd64_le(data, eocd - 12).unwrap_or(0) as usize;
        if let Some(hdr64) = data.get(loc64..loc64 + 56) {
            if hdr64.starts_with(b"PK\x06\x06") {
                if total_entries == 0xffff {
                    total_entries = rd64_le(hdr64, 32).unwrap_or(total_entries);
                }
                if cd_offset == 0xffff_ffff {
                    cd_offset = rd64_le(hdr64, 48).unwrap_or(cd_offset);
                }
            }
        }
    }

    let mut pos = usize::try_from(cd_offset).map_err(|_| "central directory offset overflow")?;
    let mut out = Vec::new();
    for _ in 0..total_entries {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02") || pos + 46 > data.len() {
            return Err("corrupt central directory header");
        }
        let version_made = rd16_le(data, pos + 4).unwrap_or(0);
        let method = rd16_le(data, pos + 10).unwrap_or(0);
        let dos_time = rd16_le(data, pos + 12).unwrap_or(0);
        let dos_date = rd16_le(data, pos + 14).unwrap_or(0);
        let crc32 = rd32_le(data, pos + 16).unwrap_or(0);
        let mut comp_size = rd32_le(data, pos + 20).unwrap_or(0) as u64;
        let mut uncomp_size = rd32_le(data, pos + 24).unwrap_or(0) as u64;
        let name_len = rd16_le(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = rd16_le(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = rd16_le(data, pos + 32).unwrap_or(0) as usize;
        let ext_attr = rd32_le(data, pos + 38).unwrap_or(0);
        let mut lfh_off = rd32_le(data, pos + 42).unwrap_or(0) as u64;

        let name_start = pos + 46;
        let extra_start = name_start.checked_add(name_len).ok_or("zip cd overflow")?;
        let next_pos = extra_start
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or("zip cd overflow")?;
        if next_pos > data.len() {
            return Err("truncated central directory entry");
        }
        let name = data[name_start..extra_start].to_vec();
        let cd_extra = &data[extra_start..extra_start + extra_len];

        // Parse ZIP64 (0x0001) and Extended Timestamp (0x5455) in central directory extra field
        let mut mtime_unix = None;
        let mut ep = 0usize;
        while ep + 4 <= cd_extra.len() {
            let tag = rd16_le(cd_extra, ep).unwrap_or(0);
            let sz = rd16_le(cd_extra, ep + 2).unwrap_or(0) as usize;
            let body = cd_extra.get(ep + 4..ep + 4 + sz).unwrap_or(&[]);
            if tag == 0x0001 {
                let mut zoff = 0usize;
                if uncomp_size == 0xffff_ffff && zoff + 8 <= body.len() {
                    uncomp_size = rd64_le(body, zoff).unwrap_or(0);
                    zoff += 8;
                }
                if comp_size == 0xffff_ffff && zoff + 8 <= body.len() {
                    comp_size = rd64_le(body, zoff).unwrap_or(0);
                    zoff += 8;
                }
                if lfh_off == 0xffff_ffff && zoff + 8 <= body.len() {
                    lfh_off = rd64_le(body, zoff).unwrap_or(0);
                }
            } else if tag == 0x5455 && body.len() >= 5 && (body[0] & 1) != 0 {
                if let Some(ts) = rd32_le(body, 1) {
                    mtime_unix = Some(ts as i32 as i64);
                }
            }
            ep = ep.saturating_add(4 + sz);
        }

        let loff = usize::try_from(lfh_off).map_err(|_| "local file header offset overflow")?;
        if data.get(loff..loff + 4) != Some(b"PK\x03\x04") || loff + 30 > data.len() {
            return Err("missing local file header");
        }
        let l_nlen = rd16_le(data, loff + 26).unwrap_or(0) as usize;
        let l_elen = rd16_le(data, loff + 28).unwrap_or(0) as usize;
        let data_start = loff
            .checked_add(30)
            .and_then(|v| v.checked_add(l_nlen))
            .and_then(|v| v.checked_add(l_elen))
            .ok_or("zip data offset overflow")?;
        let csize = usize::try_from(comp_size).map_err(|_| "zip member too large")?;
        let data_end = data_start.checked_add(csize).ok_or("zip data length overflow")?;
        if data_end > data.len() {
            return Err("truncated compressed member payload");
        }
        let comp_data = data[data_start..data_end].to_vec();

        let made_by = (version_made >> 8) as u8;
        let mut unix_mode = if made_by == 3 || made_by == 19 {
            (ext_attr >> 16) & 0xffff
        } else if name.ends_with(b"/") {
            0o040755
        } else {
            0o100644
        };
        if (unix_mode & 0o170000) == 0 {
            unix_mode |= if name.ends_with(b"/") { 0o040000 } else { 0o100000 };
        }

        out.push(ZipMember {
            name,
            method,
            crc32,
            comp_size,
            uncomp_size,
            dos_time,
            dos_date,
            unix_mode,
            mtime_unix,
            comp_data,
        });
        pos = next_pos;
    }
    Ok(out)
}

fn decompress_zip_member(m: &ZipMember) -> Result<Vec<u8>, &'static str> {
    let raw = match m.method {
        0 => m.comp_data.clone(),
        8 => {
            let max_out = (m.uncomp_size as usize).max(64 * 1024 * 1024);
            let (out, _) = inflate_raw(&m.comp_data, max_out).map_err(|()| "invalid deflate stream")?;
            out
        }
        12 => bzip2_decompress(&m.comp_data)?,
        _ => return Err("unsupported compression method"),
    };
    if raw.len() as u64 != m.uncomp_size {
        return Err("uncompressed size mismatch");
    }
    if crc32b_ieee(&raw) != m.crc32 {
        return Err("bad CRC-32 checksum");
    }
    Ok(raw)
}

fn build_zip_archive(members: &[ZipMember]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(members.len());

    for m in members {
        offsets.push(out.len() as u32);
        let ut_extra = if let Some(ts) = m.mtime_unix {
            let mut ex = Vec::with_capacity(9);
            ex.extend_from_slice(&0x5455u16.to_le_bytes());
            ex.extend_from_slice(&5u16.to_le_bytes());
            ex.push(1);
            ex.extend_from_slice(&(ts as i32 as u32).to_le_bytes());
            ex
        } else {
            Vec::new()
        };

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0u16.to_le_bytes()); // gp flag
        out.extend_from_slice(&m.method.to_le_bytes());
        out.extend_from_slice(&m.dos_time.to_le_bytes());
        out.extend_from_slice(&m.dos_date.to_le_bytes());
        out.extend_from_slice(&m.crc32.to_le_bytes());
        out.extend_from_slice(&(m.comp_data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(m.uncomp_size as u32).to_le_bytes());
        out.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(ut_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&m.name);
        out.extend_from_slice(&ut_extra);
        out.extend_from_slice(&m.comp_data);
    }

    let cd_start = out.len() as u32;
    for (idx, m) in members.iter().enumerate() {
        let ut_extra = if let Some(ts) = m.mtime_unix {
            let mut ex = Vec::with_capacity(9);
            ex.extend_from_slice(&0x5455u16.to_le_bytes());
            ex.extend_from_slice(&5u16.to_le_bytes());
            ex.push(1);
            ex.extend_from_slice(&(ts as i32 as u32).to_le_bytes());
            ex
        } else {
            Vec::new()
        };
        let ext_attr = (m.unix_mode << 16)
            | if (m.unix_mode & 0o170000) == 0o040000 { 0x10 } else { 0 };

        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&((3u16 << 8) | 30u16).to_le_bytes()); // Unix made by + 3.0
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&m.method.to_le_bytes());
        out.extend_from_slice(&m.dos_time.to_le_bytes());
        out.extend_from_slice(&m.dos_date.to_le_bytes());
        out.extend_from_slice(&m.crc32.to_le_bytes());
        out.extend_from_slice(&(m.comp_data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(m.uncomp_size as u32).to_le_bytes());
        out.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(ut_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // int attr
        out.extend_from_slice(&ext_attr.to_le_bytes());
        out.extend_from_slice(&offsets[idx].to_le_bytes());
        out.extend_from_slice(&m.name);
        out.extend_from_slice(&ut_extra);
    }
    let cd_size = (out.len() as u32) - cd_start;

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn ensure_zip_parent_dirs(sys: &mut dyn Sys, path: &[u8]) -> Result<(), i32> {
    let parts: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    let mut cur = Vec::new();
    for (idx, part) in parts[..parts.len() - 1].iter().enumerate() {
        if part.is_empty() {
            if idx == 0 {
                cur.push(b'/');
            }
            continue;
        }
        if *part == b"." {
            continue;
        }
        if !cur.is_empty() && !cur.ends_with(b"/") {
            cur.push(b'/');
        }
        cur.extend_from_slice(part);
        if sys.lstat_kind(&cur).is_err() {
            match sys.mkdir(&cur, 0o755) {
                Ok(()) | Err(17) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn write_zip_file(sys: &mut dyn Sys, path: &[u8], data: &[u8], mode: u32) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, mode & 0o7777, true, false)?;
    let mut off = 0usize;
    while off < data.len() {
        let n = sys.write_fd_partial(fd, &data[off..])?;
        if n == 0 {
            let _ = sys.close_fd(fd);
            return Err(5);
        }
        off += n;
    }
    sys.close_fd(fd)
}

fn collect_recursive(
    sys: &dyn Sys,
    path: &[u8],
    symlinks_as_links: bool,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), i32> {
    let kind = if symlinks_as_links {
        sys.lstat_kind(path)?
    } else {
        let st = sys.stat(path, true)?;
        if (st.mode & 0o170000) == 0o040000 {
            FileKind::Dir
        } else {
            FileKind::Other
        }
    };
    out.push(path.to_vec());
    if kind == FileKind::Dir {
        if let Ok(mut ents) = sys.read_dir(path) {
            ents.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, _) in ents {
                if name == b"." || name == b".." {
                    continue;
                }
                let mut child = path.to_vec();
                if !child.ends_with(b"/") {
                    child.push(b'/');
                }
                child.extend_from_slice(&name);
                collect_recursive(sys, &child, symlinks_as_links, out)?;
            }
        }
    }
    Ok(())
}

fn sanitize_zip_member_path(raw: &[u8], junk: bool) -> Vec<u8> {
    let trimmed = raw.trim_ascii_end();
    if junk {
        let no_trail = trimmed.strip_suffix(b"/").unwrap_or(trimmed);
        return no_trail
            .rsplit(|&b| b == b'/')
            .next()
            .unwrap_or(b"")
            .to_vec();
    }
    let mut comps: Vec<&[u8]> = Vec::new();
    for c in raw.split(|&b| b == b'/') {
        if c.is_empty() || c == b"." {
            continue;
        }
        if c == b".." {
            let _ = comps.pop();
            continue;
        }
        comps.push(c);
    }
    let mut out = Vec::new();
    for (i, c) in comps.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(c);
    }
    out
}

pub fn run_zip(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut recurse = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut level: u8 = 6;
    let mut junk_paths = false;
    let mut symlinks = false;
    let mut delete_mode = false;
    let mut update_mode = false;
    let mut freshen_mode = false;
    let mut test_after = false;
    let mut names_stdin = false;
    let mut excludes: Vec<Vec<u8>> = Vec::new();
    let mut operands: Vec<Vec<u8>> = Vec::new();

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            operands.push(a.to_vec());
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            match a {
                b"--help" => return write_stdout_checked(sys, program_name, ZIP_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, ZIP_VERSION, 1).err().unwrap_or(0),
                b"--recurse-paths" => recurse = true,
                b"--quiet" => quiet = true,
                b"--verbose" => verbose = true,
                b"--junk-paths" => junk_paths = true,
                b"--symlinks" => symlinks = true,
                b"--delete" => delete_mode = true,
                b"--update" => update_mode = true,
                b"--freshen" => freshen_mode = true,
                b"--test" => test_after = true,
                b"--names-stdin" => names_stdin = true,
                b"--exclude" => {
                    if i + 1 < args.len() {
                        i += 1;
                        excludes.push(args[i].to_vec());
                    } else {
                        return 16;
                    }
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 16;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'h' => return write_stdout_checked(sys, program_name, ZIP_HELP, 1).err().unwrap_or(0),
                b'V' => return write_stdout_checked(sys, program_name, ZIP_VERSION, 1).err().unwrap_or(0),
                b'r' => recurse = true,
                b'q' => quiet = true,
                b'v' => verbose = true,
                b'j' => junk_paths = true,
                b'y' => symlinks = true,
                b'd' => delete_mode = true,
                b'u' => update_mode = true,
                b'f' => freshen_mode = true,
                b'T' => test_after = true,
                b'@' => names_stdin = true,
                b'0'..=b'9' => level = a[j] - b'0',
                b'x' => {
                    if j + 1 < a.len() {
                        excludes.push(a[j + 1..].to_vec());
                        j = a.len();
                        continue;
                    } else if i + 1 < args.len() {
                        i += 1;
                        excludes.push(args[i].to_vec());
                        j = a.len();
                        continue;
                    } else {
                        return 16;
                    }
                }
                b'Z' => {
                    if i + 1 < args.len() {
                        i += 1;
                        let _ = args[i];
                    }
                    j = a.len();
                    continue;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 16;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if verbose && operands.is_empty() {
        return write_stdout_checked(sys, program_name, ZIP_VERSION, 1).err().unwrap_or(0);
    }

    if operands.is_empty() {
        emit_stderr(sys, &format_error(program_name, None, b"missing archive name"));
        return 16;
    }

    let raw_zip_name = operands[0].clone();
    let zip_to_stdout = raw_zip_name == b"-";
    let zip_path = if !zip_to_stdout && !raw_zip_name.ends_with(b".zip") && sys.lstat_kind(&raw_zip_name).is_err() {
        let mut alt = raw_zip_name.clone();
        alt.extend_from_slice(b".zip");
        if sys.lstat_kind(&alt).is_ok() {
            alt
        } else {
            let mut p = raw_zip_name;
            if !p.contains(&b'.') {
                p.extend_from_slice(b".zip");
            }
            p
        }
    } else {
        raw_zip_name
    };

    let mut inputs: Vec<Vec<u8>> = operands[1..].to_vec();
    if names_stdin {
        if let Ok(lines) = read_all_stdin(sys) {
            for ln in lines.split(|&b| b == b'\n') {
                let s = ln.strip_suffix(b"\r").unwrap_or(ln);
                if !s.is_empty() {
                    inputs.push(s.to_vec());
                }
            }
        }
    }

    let mut existing: Vec<ZipMember> = if !zip_to_stdout {
        match sys.read_file(&zip_path) {
            Ok(bytes) if !bytes.is_empty() => match parse_zip_archive(&bytes) {
                Ok(v) => v,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 3;
                }
            },
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };

    if delete_mode {
        let before = existing.len();
        existing.retain(|m| !inputs.iter().any(|pat| fnmatch_opts(pat, &m.name, false)));
        if existing.len() == before {
            return 12;
        }
        let out_bytes = build_zip_archive(&existing);
        if let Err(e) = write_zip_file(sys, &zip_path, &out_bytes, 0o644) {
            emit_stderr(sys, &format_error(program_name, Some(e), &zip_path));
            return 15;
        }
        return 0;
    }

    let mut expanded_paths: Vec<Vec<u8>> = Vec::new();
    for inp in &inputs {
        if inp == b"-" {
            expanded_paths.push(b"-".to_vec());
            continue;
        }
        if recurse {
            if let Err(e) = collect_recursive(sys, inp, symlinks, &mut expanded_paths) {
                emit_stderr(sys, &format_error(program_name, Some(e), inp));
                return 18;
            }
        } else {
            expanded_paths.push(inp.clone());
        }
    }

    if expanded_paths.is_empty() && test_after {
        for m in &existing {
            if let Err(msg) = decompress_zip_member(m) {
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return 3;
            }
        }
        return 0;
    }

    if expanded_paths.is_empty() {
        emit_stderr(sys, &format_error(program_name, None, b"nothing to do"));
        return 12;
    }

    for p in expanded_paths {
        if excludes.iter().any(|pat| fnmatch_opts(pat, &p, false)) {
            continue;
        }
        let is_stdin = p == b"-";
        let (raw_bytes, st_opt, is_sym, is_dir) = if is_stdin {
            let Ok(b) = read_all_stdin(sys) else {
                return 18;
            };
            (b, None, false, false)
        } else if symlinks && sys.lstat_kind(&p) == Ok(FileKind::Symlink) {
            let Ok(target) = sys.readlink(&p) else {
                emit_stderr(sys, &format_error(program_name, Some(2), &p));
                return 18;
            };
            (target, sys.stat(&p, false).ok(), true, false)
        } else {
            let st = match sys.stat(&p, true) {
                Ok(s) => s,
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), &p));
                    return 18;
                }
            };
            if (st.mode & 0o170000) == 0o040000 {
                (Vec::new(), Some(st), false, true)
            } else {
                match sys.read_file(&p) {
                    Ok(b) => (b, Some(st), false, false),
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), &p));
                        return 18;
                    }
                }
            }
        };

        let mut arc_name = if is_stdin {
            b"-".to_vec()
        } else if junk_paths {
            sanitize_zip_member_path(&p, true)
        } else {
            let clean = p.strip_prefix(b"/").unwrap_or(&p);
            let mut n = clean.strip_prefix(b"./").unwrap_or(clean).to_vec();
            if is_dir && !n.ends_with(b"/") {
                n.push(b'/');
            }
            n
        };
        if is_dir && junk_paths {
            continue;
        }
        if arc_name.is_empty() {
            continue;
        }
        if is_dir && !arc_name.ends_with(b"/") {
            arc_name.push(b'/');
        }

        let mtime = st_opt.map(|s| s.mtime_sec).unwrap_or_else(|| sys.clock_realtime_sec().unwrap_or(0));
        if let Some(pos) = existing.iter().position(|m| m.name == arc_name) {
            if update_mode || freshen_mode {
                if let Some(old_ts) = existing[pos].mtime_unix {
                    if mtime <= old_ts {
                        continue;
                    }
                }
            }
            existing.remove(pos);
        } else if freshen_mode {
            continue;
        }

        let (dos_time, dos_date) = unix_to_dos_time_date(mtime);
        let unix_mode = if is_sym {
            0o120777
        } else if is_dir {
            st_opt.map(|s| s.mode).unwrap_or(0o040755)
        } else {
            st_opt.map(|s| s.mode).unwrap_or(0o100644)
        };
        let crc32 = crc32b_ieee(&raw_bytes);
        let uncomp_size = raw_bytes.len() as u64;
        let (method, comp_data) = if is_dir || is_sym || level == 0 || raw_bytes.is_empty() {
            (0u16, raw_bytes)
        } else {
            let def = deflate_raw(&raw_bytes);
            if def.len() < raw_bytes.len() {
                (8u16, def)
            } else {
                (0u16, raw_bytes)
            }
        };

        if !quiet && !zip_to_stdout {
            let msg = format!(
                "  adding: {} ({} {})\n",
                String::from_utf8_lossy(&arc_name),
                if method == 8 { "deflated" } else { "stored" },
                if method == 8 && uncomp_size > 0 {
                    format!("{}%", 100i64 - ((comp_data.len() as i64 * 100) / uncomp_size as i64))
                } else {
                    "0%".into()
                }
            );
            let _ = write_stdout_checked(sys, program_name, msg.as_bytes(), 1);
        }

        existing.push(ZipMember {
            name: arc_name,
            method,
            crc32,
            comp_size: comp_data.len() as u64,
            uncomp_size,
            dos_time,
            dos_date,
            unix_mode,
            mtime_unix: Some(mtime),
            comp_data,
        });
    }

    if test_after {
        for m in &existing {
            if let Err(msg) = decompress_zip_member(m) {
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return 3;
            }
        }
    }

    let archive_bytes = build_zip_archive(&existing);
    if zip_to_stdout {
        if let Err(rc) = write_stdout_checked(sys, program_name, &archive_bytes, 15) {
            return rc;
        }
    } else if let Err(e) = write_zip_file(sys, &zip_path, &archive_bytes, 0o644) {
        emit_stderr(sys, &format_error(program_name, Some(e), &zip_path));
        return 15;
    }
    0
}

pub fn run_unzip(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut list_short = false;
    let mut list_verbose = false;
    let mut test_only = false;
    let mut to_pipe = false;
    let mut to_pipe_hdr = false;
    let mut bare_names = false;
    let mut overwrite = false;
    let mut never_overwrite = false;
    let mut junk_paths = false;
    let mut quiet = 0u8;
    let mut dest_dir: Option<Vec<u8>> = None;
    let mut positionals: Vec<Vec<u8>> = Vec::new();
    let mut excludes: Vec<Vec<u8>> = Vec::new();
    let mut reading_excludes = false;

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if !end_opts && a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with(b"-") && a.len() > 1 && !reading_excludes {
            if a.starts_with(b"--") {
                match a {
                    b"--help" => return write_stdout_checked(sys, program_name, UNZIP_HELP, 1).err().unwrap_or(0),
                    b"--version" => return write_stdout_checked(sys, program_name, UNZIP_VERSION, 1).err().unwrap_or(0),
                    _ => {
                        emit_stderr(sys, &format_error(program_name, None, a));
                        return 10;
                    }
                }
            }
            let mut j = 1usize;
            while j < a.len() {
                match a[j] {
                    b'h' => return write_stdout_checked(sys, program_name, UNZIP_HELP, 1).err().unwrap_or(0),
                    b'l' => list_short = true,
                    b'v' => list_verbose = true,
                    b't' => test_only = true,
                    b'p' => to_pipe = true,
                    b'c' => to_pipe_hdr = true,
                    b'Z' | b'1' => bare_names = true,
                    b'o' => overwrite = true,
                    b'n' => never_overwrite = true,
                    b'j' => junk_paths = true,
                    b'q' => quiet = quiet.saturating_add(1),
                    b'x' => {
                        if j + 1 < a.len() {
                            excludes.push(a[j + 1..].to_vec());
                        }
                        reading_excludes = true;
                        break;
                    }
                    b'd' => {
                        let d = if j + 1 < a.len() {
                            let rest = a[j + 1..].to_vec();
                            j = a.len();
                            rest
                        } else if i + 1 < args.len() {
                            i += 1;
                            j = a.len();
                            args[i].to_vec()
                        } else {
                            return 10;
                        };
                        dest_dir = Some(d);
                        continue;
                    }
                    b'a' | b'b' | b'C' | b'L' | b'M' | b'u' | b'f' => {}
                    _ => {
                        emit_stderr(sys, &format_error(program_name, None, a));
                        return 10;
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }

        if reading_excludes {
            excludes.push(a.to_vec());
        } else {
            positionals.push(a.to_vec());
        }
        i += 1;
    }

    if list_verbose && positionals.is_empty() {
        return write_stdout_checked(sys, program_name, UNZIP_VERSION, 1).err().unwrap_or(0);
    }
    if positionals.is_empty() {
        emit_stderr(sys, &format_error(program_name, None, b"missing archive filename"));
        return 10;
    }

    let raw_arc = &positionals[0];
    let arc_path = if sys.lstat_kind(raw_arc).is_ok() || raw_arc.ends_with(b".zip") {
        raw_arc.clone()
    } else {
        let mut alt = raw_arc.clone();
        alt.extend_from_slice(b".zip");
        alt
    };
    let include_pats = &positionals[1..];

    let bytes = match sys.read_file(&arc_path) {
        Ok(b) => b,
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), &arc_path));
            return 9;
        }
    };
    let members = match parse_zip_archive(&bytes) {
        Ok(v) => v,
        Err(msg) => {
            emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
            return 3;
        }
    };

    let selected: Vec<&ZipMember> = members
        .iter()
        .filter(|m| {
            let inc_ok = include_pats.is_empty()
                || include_pats.iter().any(|pat| fnmatch_opts(pat, &m.name, false));
            let exc_ok = !excludes.iter().any(|pat| fnmatch_opts(pat, &m.name, false));
            inc_ok && exc_ok
        })
        .collect();

    if bare_names {
        for m in &selected {
            let mut l = m.name.clone();
            l.push(b'\n');
            if let Err(rc) = write_stdout_checked(sys, program_name, &l, 1) {
                return rc;
            }
        }
        return 0;
    }

    if list_short || list_verbose {
        if quiet == 0 {
            let header = if list_verbose {
                b" Length   Method    Size  Cmpr    Date    Time   CRC-32   Name\n--------  ------  ------- ---- ---------- ----- --------  ----\n".as_slice()
            } else {
                b"  Length      Date    Time    Name\n---------  ---------- -----   ----\n".as_slice()
            };
            if let Err(rc) = write_stdout_checked(sys, program_name, header, 1) {
                return rc;
            }
        }
        let mut total_u = 0u64;
        for m in &selected {
            total_u += m.uncomp_size;
            let (yr, mo, dy, hr, mn) = dos_date_time_to_tuple(m.dos_time, m.dos_date);
            let line = if list_verbose {
                let meth = match m.method {
                    0 => "Stored",
                    8 => "Defl:N",
                    12 => "BZip2 ",
                    _ => "Other ",
                };
                let pct = if m.uncomp_size > 0 {
                    100i64 - ((m.comp_size as i64 * 100) / m.uncomp_size as i64)
                } else {
                    0
                };
                format!(
                    "{:8}  {meth}  {:7} {:3}% {:04}-{:02}-{:02} {:02}:{:02} {:08x}  {}\n",
                    m.uncomp_size,
                    m.comp_size,
                    pct,
                    yr,
                    mo,
                    dy,
                    hr,
                    mn,
                    m.crc32,
                    String::from_utf8_lossy(&m.name)
                )
            } else {
                format!(
                    "{:9}  {:04}-{:02}-{:02} {:02}:{:02}   {}\n",
                    m.uncomp_size,
                    yr,
                    mo,
                    dy,
                    hr,
                    mn,
                    String::from_utf8_lossy(&m.name)
                )
            };
            if let Err(rc) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                return rc;
            }
        }
        if quiet == 0 {
            let foot = format!("---------                     -------\n{:9}                     {} files\n", total_u, selected.len());
            let _ = write_stdout_checked(sys, program_name, foot.as_bytes(), 1);
        }
        return 0;
    }

    if let Some(ref d) = dest_dir {
        if sys.lstat_kind(d).is_err() {
            let mut dd = d.clone();
            dd.push(b'/');
            let _ = ensure_zip_parent_dirs(sys, &dd);
        }
    }

    let mut err_rc = 0i32;
    for m in selected {
        let is_dir = m.name.ends_with(b"/") || (m.unix_mode & 0o170000) == 0o040000;
        let is_sym = (m.unix_mode & 0o170000) == 0o120000;

        let plain = match decompress_zip_member(m) {
            Ok(p) => p,
            Err(msg) => {
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                err_rc = 3;
                continue;
            }
        };

        if test_only {
            if quiet == 0 {
                let msg = format!("    testing: {}   OK\n", String::from_utf8_lossy(&m.name));
                let _ = write_stdout_checked(sys, program_name, msg.as_bytes(), 1);
            }
            continue;
        }

        if to_pipe || to_pipe_hdr {
            if !is_dir {
                if to_pipe_hdr {
                    let hdr = format!(" extracting: {}\n", String::from_utf8_lossy(&m.name));
                    let _ = write_stdout_checked(sys, program_name, hdr.as_bytes(), 1);
                }
                if let Err(rc) = write_stdout_checked(sys, program_name, &plain, 1) {
                    return rc;
                }
            }
            continue;
        }

        let rel = sanitize_zip_member_path(&m.name, junk_paths);
        if rel.is_empty() {
            continue;
        }
        let target = if let Some(ref d) = dest_dir {
            let mut full = d.clone();
            if !full.ends_with(b"/") {
                full.push(b'/');
            }
            full.extend_from_slice(&rel);
            full
        } else {
            rel
        };

        if is_dir {
            if !junk_paths {
                let mut tmp = target.clone();
                tmp.push(b'/');
                let _ = ensure_zip_parent_dirs(sys, &tmp);
            }
            continue;
        }

        if let Err(e) = ensure_zip_parent_dirs(sys, &target) {
            emit_stderr(sys, &format_error(program_name, Some(e), &target));
            err_rc = 50;
            continue;
        }
        if never_overwrite && sys.lstat_kind(&target).is_ok() {
            continue;
        }
        let _ = overwrite;
        if is_sym {
            let _ = sys.unlink(&target);
            if let Err(e) = sys.symlink(&plain, &target) {
                emit_stderr(sys, &format_error(program_name, Some(e), &target));
                err_rc = 50;
            }
        } else {
            let mode = if (m.unix_mode & 0o777) != 0 { m.unix_mode & 0o777 } else { 0o644 };
            if let Err(e) = write_zip_file(sys, &target, &plain, mode) {
                emit_stderr(sys, &format_error(program_name, Some(e), &target));
                err_rc = 50;
                continue;
            }
            let _ = sys.chmod_path(&target, mode);
            if let Some(ts) = m.mtime_unix {
                let _ = sys.utimensat_path(None, Some(&target), Some([(ts, 0), (ts, 0)]), false);
            }
            if quiet == 0 {
                let msg = format!("  inflating: {}\n", String::from_utf8_lossy(&target));
                let _ = write_stdout_checked(sys, program_name, msg.as_bytes(), 1);
            }
        }
    }

    let _ = vec![0u8];
    err_rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn zip_unzip_roundtrip_list_test_pipe_and_delete() {
        let mut sys = MockSys::default();
        sys.files.insert(b"doc/a.txt".to_vec(), b"hello zip world! ".repeat(10));
        sys.files.insert(b"doc/b.bin".to_vec(), vec![1, 2, 3, 4]);
        sys.dirs.push(b"doc".to_vec());

        assert_eq!(run_zip(b"zip", &[b"-r", b"-q", b"arc.zip", b"doc"], &mut sys), 0);
        assert!(sys.files.contains_key(b"arc.zip".as_slice()));

        // Test integrity
        assert_eq!(run_unzip(b"unzip", &[b"-t", b"-q", b"arc.zip"], &mut sys), 0);

        // List contents
        assert_eq!(run_unzip(b"unzip", &[b"-l", b"arc.zip"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.stdout).contains("doc/a.txt"));

        // Pipe one member
        sys.stdout.clear();
        assert_eq!(run_unzip(b"unzip", &[b"-p", b"arc.zip", b"doc/b.bin"], &mut sys), 0);
        assert_eq!(sys.stdout, vec![1, 2, 3, 4]);

        // Extract to subdirectory
        assert_eq!(run_unzip(b"unzip", &[b"-o", b"-q", b"-d", b"out", b"arc.zip"], &mut sys), 0);
        assert_eq!(
            sys.files.get(b"out/doc/a.txt".as_slice()).unwrap(),
            &b"hello zip world! ".repeat(10)
        );

        // Delete one member
        assert_eq!(run_zip(b"zip", &[b"-d", b"arc.zip", b"doc/b.bin"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run_unzip(b"unzip", &[b"-Z", b"arc.zip"], &mut sys), 0);
        let listing = String::from_utf8_lossy(&sys.stdout);
        assert!(listing.contains("doc/a.txt"));
        assert!(!listing.contains("doc/b.bin"));
    }
}
