// SPDX-License-Identifier: GPL-3.0-or-later

//! First-principles safe-Rust `tar` archive engine (`ustar`, `gnu`, `pax`/`posix`, `v7`).
//!
//! Enforces manifest `ResourceBudget` entry/size/amplification limits, descriptor-pinned
//! `O_NOFOLLOW` extraction confinement, deferred symlink creation, and 100% in-process
//! compression/decompression (`gzip`, `bzip2`, `xz`/`lzma`, `zstd`, `lz4`) with `no-child` policy.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::Cell;
use rustbox_core::archive_net_awk::ustar_pad_blocks as padded_payload_bytes;
use rustbox_core::bzip2::{bzip2_compress, bzip2_decompress_to_limit};
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::fnmatch_glob::fnmatch_opts;
use rustbox_core::limits::ResourceBudget;
use rustbox_core::mode::{ModeChange, mode_adjust, mode_compile};
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name, lookup_uid_in_passwd,
};
use rustbox_core::tz_datetime::{TzRule, load_tz_rule, parse_epoch_seconds, parse_gnu_datetime};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_sys::{AT_FDCWD, FileKind, Sys};

use crate::common::{emit_stderr, read_all_stdin, write_stdout_checked};

const TAR_VERSION: &[u8] = b"tar (rustbox) 1.35\n";
const TAR_HELP: &[u8] = b"\
Usage: tar [OPTION...] [FILE...]
  -c, --create               create a new archive
  -x, --extract, --get       extract files from an archive
  -t, --list                 list the contents of an archive
  -r, --append               append files to the end of an archive
  -u, --update               only append files newer than copy in archive
      --delete               delete from the archive
  -f, --file=ARCHIVE         use archive file or `-` for stdio
  -C, --directory=DIR        change to directory DIR
  -v, --verbose              verbosely list files processed
  -O, --to-stdout            extract files to standard output
  -p, --preserve-permissions extract information about file permissions
  -k, --keep-old-files       don't replace existing files when extracting
      --skip-old-files       don't replace existing files, silently skip
      --overwrite            overwrite existing files when extracting
  -U, --unlink-first         remove each file prior to extracting over it
  -m, --touch                don't extract file modified time
  -h, --dereference          follow symlinks; archive the files they point to
  -P, --absolute-names       don't strip leading '/'s from file names
  -z, --gzip                 filter the archive through gzip
  -j, --bzip2                filter the archive through bzip2
  -J, --xz                   filter the archive through xz
      --lzma                 filter the archive through lzma
      --zstd                 filter the archive through zstd
      --lz4                  filter the archive through lz4
  -a, --auto-compress        use archive suffix to determine compression
  -H, --format=FORMAT        create archive of given format (gnu, ustar, pax, v7)
      --strip-components=N   strip N leading components from file names on extraction
      --exclude=PATTERN      exclude files, given as a PATTERN
  -X, --exclude-from=FILE    exclude patterns listed in FILE
  -T, --files-from=FILE      get names to extract or create from FILE
      --null                 -T reads null-terminated names
      --no-recursion         avoid descending automatically in directories
      --numeric-owner        always use numbers for user/group names
      --owner=NAME[:UID]     force NAME/UID as owner for added files
      --group=NAME[:GID]     force NAME/GID as group for added files
      --mode=CHANGES         force (symbolic or octal) mode CHANGES for added files
      --mtime=DATE           set mtime for added files
      --clamp-mtime          only set time when file is more recent than --mtime
      --sort=ORDER           directory sorting order: none or name
      --one-top-level[=DIR]  create a subdirectory to avoid having loose files
      --remove-files         remove files after adding them to the archive
";

const VCS_EXCLUDES: &[&[u8]] = &[
    b".git", b".gitignore", b".gitmodules", b".gitattributes", b".hg", b".svn", b"CVS", b".bzr",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum TarOp {
    None,
    Create,
    List,
    Extract,
    Append,
    Update,
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TarFormat {
    Gnu,
    Ustar,
    Pax,
    V7,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompressKind {
    None,
    Auto,
    Gzip,
    Bzip2,
    Xz,
    Lzma,
    Zstd,
    Lz4,
}

#[derive(Clone)]
struct OperandItem {
    path: Vec<u8>,
    ch_dir: Option<Vec<u8>>,
    recursion: bool,
}

#[derive(Clone, Default)]
struct IdOverride {
    name: Option<Vec<u8>>,
    id: Option<u32>,
}

#[derive(Clone)]
struct TarEntry {
    name: Vec<u8>,
    linkname: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    uname: Vec<u8>,
    gname: Vec<u8>,
    size: u64,
    mtime: i64,
    typeflag: u8,
    devmajor: u32,
    devminor: u32,
    data: Vec<u8>,
}

struct DeferredDirectory<'a> {
    absolute: bool,
    parts: Vec<Vec<u8>>,
    entry: &'a TarEntry,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
}

struct TarOpts {
    op: TarOp,
    format: TarFormat,
    compress: CompressKind,
    archive: Option<Vec<u8>>,
    verbose: usize,
    to_stdout: bool,
    keep_old: bool,
    skip_old: bool,
    unlink_first: bool,
    touch_mtime: bool,
    preserve_perms: Option<bool>,
    same_owner: Option<bool>,
    numeric_owner: bool,
    dereference: bool,
    absolute_names: bool,
    sort_name: bool,
    recursion: bool,
    null_files_from: bool,
    strip_components: usize,
    owner: Option<IdOverride>,
    group: Option<IdOverride>,
    mode_changes: Option<Vec<ModeChange>>,
    mtime: Option<i64>,
    clamp_mtime: bool,
    one_top_level: Option<Vec<u8>>,
    remove_files: bool,
    excludes: Vec<Vec<u8>>,
    operands: Vec<OperandItem>,
    cur_chdir: Option<Vec<u8>>,
}

impl Default for TarOpts {
    fn default() -> Self {
        Self {
            op: TarOp::None,
            format: TarFormat::Gnu,
            compress: CompressKind::None,
            archive: None,
            verbose: 0,
            to_stdout: false,
            keep_old: false,
            skip_old: false,
            unlink_first: false,
            touch_mtime: false,
            preserve_perms: None,
            same_owner: None,
            numeric_owner: false,
            dereference: false,
            absolute_names: false,
            sort_name: false,
            recursion: true,
            null_files_from: false,
            strip_components: 0,
            owner: None,
            group: None,
            mode_changes: None,
            mtime: None,
            clamp_mtime: false,
            one_top_level: None,
            remove_files: false,
            excludes: Vec::new(),
            operands: Vec::new(),
            cur_chdir: None,
        }
    }
}

// ---------- Tar Header & PAX / GNU Binary Field Encoding & Decoding ----------

fn cstr_bytes(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

fn parse_tar_u64(src: &[u8]) -> Option<u64> {
    if src.is_empty() {
        return Some(0);
    }
    if (src[0] & 0x80) != 0 {
        if (src[0] & 0x40) != 0 {
            return None; // negative base-256 not valid for unsigned size/uid/gid
        }
        let mut acc = u64::from(src[0] & 0x3f);
        for &b in &src[1..] {
            acc = acc.checked_shl(8)? | u64::from(b);
        }
        return Some(acc);
    }
    let mut v = 0u64;
    let mut seen = false;
    for &b in src {
        if b == 0 || b == b' ' {
            if seen {
                break;
            }
            continue;
        }
        if (b'0'..=b'7').contains(&b) {
            seen = true;
            v = v.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
        } else {
            return None;
        }
    }
    Some(v)
}

fn parse_tar_i64(src: &[u8]) -> Option<i64> {
    if src.is_empty() {
        return Some(0);
    }
    if (src[0] & 0x80) != 0 {
        let neg = (src[0] & 0x40) != 0;
        let mut acc: u64 = if neg { u64::MAX ^ 0x3f } else { 0 };
        acc |= u64::from(src[0] & 0x3f);
        for &b in &src[1..] {
            acc = (acc << 8) | u64::from(b);
        }
        return Some(acc as i64);
    }
    parse_tar_u64(src).map(|v| v as i64)
}

fn write_tar_octal_or_b256(dst: &mut [u8], val: u64, allow_b256: bool) {
    let digits = dst.len().saturating_sub(1);
    let max_oct = if digits >= 21 { u64::MAX } else { (1u64 << (digits * 3)) - 1 };
    if val <= max_oct {
        dst.fill(b'0');
        if !dst.is_empty() {
            dst[dst.len() - 1] = 0;
            let mut v = val;
            for idx in (0..digits).rev() {
                dst[idx] = b'0' + ((v & 7) as u8);
                v >>= 3;
            }
        }
    } else if allow_b256 && dst.len() >= 8 {
        dst.fill(0);
        let be = val.to_be_bytes();
        let start = dst.len() - 8;
        dst[start..].copy_from_slice(&be);
        dst[0] |= 0x80;
    } else {
        dst.fill(b'7');
        if !dst.is_empty() {
            dst[dst.len() - 1] = 0;
        }
    }
}

fn write_tar_i64(dst: &mut [u8], val: i64, allow_b256: bool) {
    if val >= 0 {
        write_tar_octal_or_b256(dst, val as u64, allow_b256);
    } else if allow_b256 && dst.len() >= 8 {
        dst.fill(0xff);
        let be = (val as u64).to_be_bytes();
        let start = dst.len() - 8;
        dst[start..].copy_from_slice(&be);
        dst[0] |= 0xc0;
    } else {
        write_tar_octal_or_b256(dst, 0, false);
    }
}

fn stamp_tar_checksum(hdr: &mut [u8; 512]) {
    hdr[148..156].fill(b' ');
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk = format!("{:06o}\0 ", sum & 0x3ffff);
    hdr[148..156].copy_from_slice(chk.as_bytes());
}

fn verify_tar_checksum(hdr: &[u8; 512]) -> bool {
    let Some(stored) = parse_tar_u64(&hdr[148..156]) else {
        return false;
    };
    let mut usum = 0u32;
    let mut ssum = 0i32;
    for (idx, &b) in hdr.iter().enumerate() {
        let eb = if (148..156).contains(&idx) { b' ' } else { b };
        usum += u32::from(eb);
        ssum += i32::from(eb as i8);
    }
    stored == u64::from(usum) || stored == (ssum as i64 as u64)
}

fn encode_pax_record(key: &[u8], val: &[u8]) -> Vec<u8> {
    let body_len = 1 + key.len() + 1 + val.len() + 1; // " " + key + "=" + val + "\n"
    let mut digits = 1usize;
    let mut total = digits + body_len;
    while format!("{total}").len() != digits {
        digits = format!("{total}").len();
        total = digits + body_len;
    }
    let mut rec = Vec::with_capacity(total);
    rec.extend_from_slice(format!("{total} ").as_bytes());
    rec.extend_from_slice(key);
    rec.push(b'=');
    rec.extend_from_slice(val);
    rec.push(b'\n');
    rec
}

fn parse_pax_headers(payload: &[u8], attrs: &mut BTreeMap<Vec<u8>, Vec<u8>>) -> Result<(), &'static str> {
    let mut pos = 0usize;
    while pos < payload.len() {
        if payload[pos] == 0 {
            break;
        }
        let sp_rel = payload[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or("malformed pax header length")?;
        let len_str = core::str::from_utf8(&payload[pos..pos + sp_rel]).map_err(|_| "invalid pax length")?;
        let rec_len = len_str.parse::<usize>().map_err(|_| "invalid pax length")?;
        if rec_len <= sp_rel + 2 || pos.checked_add(rec_len).is_none_or(|end| end > payload.len()) {
            return Err("pax record length out of bounds");
        }
        let rec = &payload[pos + sp_rel + 1..pos + rec_len];
        let body = rec.strip_suffix(b"\n").ok_or("missing pax newline")?;
        let eq = body.iter().position(|&b| b == b'=').ok_or("missing pax '='")?;
        let key = &body[..eq];
        let val = &body[eq + 1..];
        if val.is_empty() {
            attrs.remove(key);
        } else {
            attrs.insert(key.to_vec(), val.to_vec());
        }
        pos += rec_len;
    }
    Ok(())
}

fn split_ustar_prefix(path: &[u8]) -> Option<(&[u8], &[u8])> {
    if path.len() <= 100 {
        return Some((b"", path));
    }
    if path.len() > 256 {
        return None;
    }
    for (idx, &b) in path.iter().enumerate() {
        if b == b'/' && idx <= 155 && path.len() - idx - 1 <= 100 && path.len() - idx - 1 > 0 {
            return Some((&path[..idx], &path[idx + 1..]));
        }
    }
    None
}

fn emit_raw_block_entry(
    out: &mut Vec<u8>,
    name: &[u8],
    linkname: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    uname: &[u8],
    gname: &[u8],
    mtime: i64,
    typeflag: u8,
    devmajor: u32,
    devminor: u32,
    payload: &[u8],
    format: TarFormat,
) {
    let mut hdr = [0u8; 512];
    let allow_b256 = format == TarFormat::Gnu;
    let (prefix, short_name) = if matches!(format, TarFormat::Ustar | TarFormat::Pax) {
        split_ustar_prefix(name).unwrap_or((b"", &name[..name.len().min(100)]))
    } else {
        (b"".as_slice(), &name[..name.len().min(100)])
    };
    hdr[..short_name.len()].copy_from_slice(short_name);
    write_tar_octal_or_b256(&mut hdr[100..108], u64::from(mode & 0o7777), allow_b256);
    write_tar_octal_or_b256(&mut hdr[108..116], u64::from(uid), allow_b256);
    write_tar_octal_or_b256(&mut hdr[116..124], u64::from(gid), allow_b256);
    write_tar_octal_or_b256(&mut hdr[124..136], payload.len() as u64, allow_b256);
    write_tar_i64(&mut hdr[136..148], mtime, allow_b256);
    hdr[156] = typeflag;
    let ln_take = linkname.len().min(100);
    hdr[157..157 + ln_take].copy_from_slice(&linkname[..ln_take]);

    match format {
        TarFormat::Gnu => {
            hdr[257..265].copy_from_slice(b"ustar  \0");
        }
        TarFormat::Ustar | TarFormat::Pax => {
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            if !prefix.is_empty() {
                hdr[345..345 + prefix.len()].copy_from_slice(prefix);
            }
        }
        TarFormat::V7 => {}
    }

    if format != TarFormat::V7 {
        let un = uname.len().min(31);
        hdr[265..265 + un].copy_from_slice(&uname[..un]);
        let gn = gname.len().min(31);
        hdr[297..297 + gn].copy_from_slice(&gname[..gn]);
        if matches!(typeflag, b'3' | b'4') {
            write_tar_octal_or_b256(&mut hdr[329..337], u64::from(devmajor), allow_b256);
            write_tar_octal_or_b256(&mut hdr[337..345], u64::from(devminor), allow_b256);
        }
    }

    stamp_tar_checksum(&mut hdr);
    out.extend_from_slice(&hdr);
    if !payload.is_empty() {
        out.extend_from_slice(payload);
        let pad = padded_payload_bytes(payload.len()) - payload.len();
        if pad > 0 {
            out.resize(out.len() + pad, 0);
        }
    }
}

fn encode_tar_entry(out: &mut Vec<u8>, ent: &TarEntry, format: TarFormat) -> Result<(), &'static str> {
    match format {
        TarFormat::Ustar if split_ustar_prefix(&ent.name).is_none() => {
            return Err("file name is too long (max 256) for ustar format");
        }
        TarFormat::Ustar if ent.linkname.len() > 100 => {
            return Err("link target is too long (max 100) for ustar format");
        }
        TarFormat::Gnu => {
            if ent.linkname.len() > 100 {
                let mut lpayload = ent.linkname.clone();
                lpayload.push(0);
                emit_raw_block_entry(
                    out, b"././@LongLink", b"", 0, 0, 0, b"root", b"root", 0, b'K', 0, 0, &lpayload, TarFormat::Gnu,
                );
            }
            if ent.name.len() > 100 {
                let mut npayload = ent.name.clone();
                npayload.push(0);
                emit_raw_block_entry(
                    out, b"././@LongLink", b"", 0, 0, 0, b"root", b"root", 0, b'L', 0, 0, &npayload, TarFormat::Gnu,
                );
            }
        }
        TarFormat::Pax => {
            let mut pax = Vec::new();
            if ent.name.len() > 100 || ent.name.iter().any(|&b| b >= 0x80) {
                pax.extend_from_slice(&encode_pax_record(b"path", &ent.name));
            }
            if ent.linkname.len() > 100 || ent.linkname.iter().any(|&b| b >= 0x80) {
                pax.extend_from_slice(&encode_pax_record(b"linkpath", &ent.linkname));
            }
            if ent.uid > 0o777_7777 {
                pax.extend_from_slice(&encode_pax_record(b"uid", format!("{}", ent.uid).as_bytes()));
            }
            if ent.gid > 0o777_7777 {
                pax.extend_from_slice(&encode_pax_record(b"gid", format!("{}", ent.gid).as_bytes()));
            }
            if ent.data.len() as u64 > 0o777_7777_7777 {
                pax.extend_from_slice(&encode_pax_record(b"size", format!("{}", ent.data.len()).as_bytes()));
            }
            if !pax.is_empty() {
                emit_raw_block_entry(
                    out, b"PaxHeader/entry", b"", 0o644, 0, 0, b"", b"", ent.mtime, b'x', 0, 0, &pax, TarFormat::Ustar,
                );
            }
        }
        _ => {}
    }

    let payload: &[u8] = if matches!(ent.typeflag, b'0' | 0 | b'7') {
        &ent.data
    } else {
        b""
    };
    emit_raw_block_entry(
        out,
        &ent.name,
        &ent.linkname,
        ent.mode,
        ent.uid,
        ent.gid,
        &ent.uname,
        &ent.gname,
        ent.mtime,
        ent.typeflag,
        ent.devmajor,
        ent.devminor,
        payload,
        format,
    );
    Ok(())
}

fn decode_tar_stream(input: &[u8], budget: &mut ResourceBudget) -> Result<Vec<TarEntry>, &'static str> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    let mut global_pax: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut next_pax: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut gnu_longname: Option<Vec<u8>> = None;
    let mut gnu_longlink: Option<Vec<u8>> = None;

    while pos + 512 <= input.len() {
        let hdr: &[u8; 512] = input[pos..pos + 512].try_into().unwrap();
        pos += 512;

        if hdr.iter().all(|&b| b == 0) {
            continue;
        }
        if !verify_tar_checksum(hdr) {
            return Err("invalid tar header checksum");
        }

        let raw_size = parse_tar_u64(&hdr[124..136]).ok_or("invalid tar member size")?;
        let typeflag = hdr[156];

        // Check size budget BEFORE allocating or slicing payload
        budget
            .check_item_size(raw_size)
            .map_err(|_| "input item exceeds maximum size limit")?;
        let size_usize = usize::try_from(raw_size).map_err(|_| "input item exceeds maximum size limit")?;
        let padded = padded_payload_bytes(size_usize);

        // Every header block (including GNU L/K and PAX x/g extensions) counts toward entry budget
        budget
            .record_entry()
            .map_err(|_| "input exceeds maximum entry count limit")?;

        if typeflag == b'L' || typeflag == b'K' {
            if pos.checked_add(padded).is_none_or(|end| end > input.len()) {
                return Err("unexpected EOF in GNU long header");
            }
            let raw_str = cstr_bytes(&input[pos..pos + size_usize]).to_vec();
            rustbox_core::limits::check_path_bounds(&raw_str)
                .map_err(|_| "path exceeds maximum length")?;
            if typeflag == b'L' {
                gnu_longname = Some(raw_str);
            } else {
                gnu_longlink = Some(raw_str);
            }
            pos += padded;
            continue;
        }

        if typeflag == b'x' || typeflag == b'g' {
            if pos.checked_add(padded).is_none_or(|end| end > input.len()) {
                return Err("unexpected EOF in PAX extended header");
            }
            let target_map = if typeflag == b'g' { &mut global_pax } else { &mut next_pax };
            parse_pax_headers(&input[pos..pos + size_usize], target_map)?;
            let map_bytes: u64 = target_map
                .iter()
                .map(|(k, v)| (k.len() + v.len()) as u64)
                .sum();
            budget
                .check_item_size(map_bytes)
                .map_err(|_| "input item exceeds maximum size limit")?;
            if target_map.len() as u64 > budget.max_entries {
                return Err("input exceeds maximum entry count limit");
            }
            pos += padded;
            continue;
        }

        let local_pax = core::mem::take(&mut next_pax);
        let get_pax = |key: &[u8]| -> Option<&[u8]> {
            local_pax
                .get(key)
                .or_else(|| global_pax.get(key))
                .map(Vec::as_slice)
        };

        let effective_size = if let Some(ps) = get_pax(b"size") {
            let sz = core::str::from_utf8(ps)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .ok_or("invalid pax size")?;
            budget
                .check_item_size(sz)
                .map_err(|_| "input item exceeds maximum size limit")?;
            sz
        } else {
            raw_size
        };
        let eff_size_usize =
            usize::try_from(effective_size).map_err(|_| "input item exceeds maximum size limit")?;
        let has_data = matches!(typeflag, b'0' | 0 | b'7');
        let data_blocks = if has_data {
            padded_payload_bytes(eff_size_usize)
        } else {
            padded
        };
        if pos.checked_add(data_blocks).is_none_or(|end| end > input.len()) {
            return Err("unexpected EOF in tar archive");
        }

        let name = if let Some(ln) = gnu_longname.take() {
            ln
        } else if let Some(p) = get_pax(b"path") {
            p.to_vec()
        } else {
            let n_part = cstr_bytes(&hdr[0..100]);
            let is_ustar = &hdr[257..262] == b"ustar" && &hdr[257..265] != b"ustar  \0";
            let p_part = if is_ustar { cstr_bytes(&hdr[345..500]) } else { b"" };
            if p_part.is_empty() {
                n_part.to_vec()
            } else {
                let mut full = Vec::with_capacity(p_part.len() + 1 + n_part.len());
                full.extend_from_slice(p_part);
                full.push(b'/');
                full.extend_from_slice(n_part);
                full
            }
        };
        rustbox_core::limits::check_path_bounds(&name).map_err(|_| "path exceeds maximum length")?;

        let linkname = if let Some(ll) = gnu_longlink.take() {
            ll
        } else if let Some(lp) = get_pax(b"linkpath") {
            lp.to_vec()
        } else {
            cstr_bytes(&hdr[157..257]).to_vec()
        };
        if !linkname.is_empty() {
            rustbox_core::limits::check_path_bounds(&linkname)
                .map_err(|_| "link target exceeds maximum length")?;
        }

        let mode = parse_tar_u64(&hdr[100..108]).unwrap_or(0o644) as u32;
        let uid = get_pax(b"uid")
            .and_then(|v| core::str::from_utf8(v).ok()?.trim().parse::<u32>().ok())
            .unwrap_or_else(|| parse_tar_u64(&hdr[108..116]).unwrap_or(0) as u32);
        let gid = get_pax(b"gid")
            .and_then(|v| core::str::from_utf8(v).ok()?.trim().parse::<u32>().ok())
            .unwrap_or_else(|| parse_tar_u64(&hdr[116..124]).unwrap_or(0) as u32);
        let mtime = get_pax(b"mtime")
            .and_then(|v| {
                let s = core::str::from_utf8(v).ok()?.trim();
                let int_part = s.split('.').next().unwrap_or(s);
                int_part.parse::<i64>().ok()
            })
            .unwrap_or_else(|| parse_tar_i64(&hdr[136..148]).unwrap_or(0));
        let uname = get_pax(b"uname")
            .map(|v| v.to_vec())
            .unwrap_or_else(|| cstr_bytes(&hdr[265..297]).to_vec());
        let gname = get_pax(b"gname")
            .map(|v| v.to_vec())
            .unwrap_or_else(|| cstr_bytes(&hdr[297..329]).to_vec());
        let devmajor = parse_tar_u64(&hdr[329..337]).unwrap_or(0) as u32;
        let devminor = parse_tar_u64(&hdr[337..345]).unwrap_or(0) as u32;

        let norm_type = if (typeflag == 0 || typeflag == b'0') && name.ends_with(b"/") {
            b'5'
        } else if typeflag == 0 || typeflag == b'7' {
            b'0'
        } else if typeflag == b'D' {
            b'5'
        } else {
            typeflag
        };

        let data = if has_data && norm_type == b'0' {
            input[pos..pos + eff_size_usize].to_vec()
        } else {
            Vec::new()
        };
        pos += data_blocks;

        if matches!(typeflag, b'V' | b'M') {
            continue;
        }

        entries.push(TarEntry {
            name,
            linkname,
            mode,
            uid,
            gid,
            uname,
            gname,
            size: effective_size,
            mtime,
            typeflag: norm_type,
            devmajor,
            devminor,
            data,
        });
    }
    Ok(entries)
}

// ---------- In-Process Compression & Decompression ----------

fn detect_compress_by_name(archive: &[u8]) -> CompressKind {
    let lower: Vec<u8> = archive.iter().map(|b| b.to_ascii_lowercase()).collect();
    if lower.ends_with(b".tar.gz") || lower.ends_with(b".tgz") || lower.ends_with(b".taz") {
        CompressKind::Gzip
    } else if lower.ends_with(b".tar.bz2") || lower.ends_with(b".tbz2") || lower.ends_with(b".tbz") {
        CompressKind::Bzip2
    } else if lower.ends_with(b".tar.xz") || lower.ends_with(b".txz") {
        CompressKind::Xz
    } else if lower.ends_with(b".tar.lzma") || lower.ends_with(b".tlz") {
        CompressKind::Lzma
    } else if lower.ends_with(b".tar.zst") || lower.ends_with(b".tzst") {
        CompressKind::Zstd
    } else if lower.ends_with(b".tar.lz4") || lower.ends_with(b".tlz4") {
        CompressKind::Lz4
    } else {
        CompressKind::None
    }
}

fn detect_compress_by_magic(raw: &[u8]) -> CompressKind {
    if raw.starts_with(b"\x1f\x8b\x08") || raw.starts_with(b"\x1f\x9d") {
        CompressKind::Gzip
    } else if raw.len() >= 4 && &raw[..3] == b"BZh" && (b'1'..=b'9').contains(&raw[3]) {
        CompressKind::Bzip2
    } else if raw.starts_with(b"\xfd7zXZ\x00") {
        CompressKind::Xz
    } else if raw.starts_with(b"\x28\xb5\x2f\xfd") {
        CompressKind::Zstd
    } else if raw.starts_with(b"\x04\x22\x4d\x18") {
        CompressKind::Lz4
    } else {
        CompressKind::None
    }
}

fn compress_archive_bytes(
    data: Vec<u8>,
    kind: CompressKind,
    archive_name: Option<&[u8]>,
) -> Result<Vec<u8>, &'static str> {
    let eff = match kind {
        CompressKind::Auto => archive_name.map_or(CompressKind::None, detect_compress_by_name),
        other => other,
    };
    match eff {
        CompressKind::None | CompressKind::Auto => Ok(data),
        CompressKind::Gzip => Ok(crate::gzip_cmd::gzip_compress_bytes(&data, 6)),
        CompressKind::Bzip2 => Ok(bzip2_compress(&data, 9)),
        CompressKind::Xz | CompressKind::Lzma => crate::xz_cmd::xz_compress_bytes(&data, 6),
        CompressKind::Zstd => crate::zstd_cmd::zstd_compress_bytes(&data, 3),
        CompressKind::Lz4 => Ok(crate::lz4_cmd::lz4_compress_bytes(&data, 1)),
    }
}

fn decompress_archive_bytes(
    raw: Vec<u8>,
    kind: CompressKind,
    budget: &mut ResourceBudget,
) -> Result<Vec<u8>, String> {
    let eff = match kind {
        CompressKind::None | CompressKind::Auto => detect_compress_by_magic(&raw),
        other => other,
    };
    match eff {
        CompressKind::None | CompressKind::Auto => Ok(raw),
        CompressKind::Gzip => crate::gzip_cmd::gzip_decompress_with_budget(&raw, budget),
        // The item limit applies to individual tar entries. The ratio covers the whole archive.
        CompressKind::Bzip2 => bzip2_decompress_to_limit(&raw, budget, isize::MAX as usize)
            .map_err(ToString::to_string),
        CompressKind::Xz | CompressKind::Lzma => {
            crate::xz_cmd::xz_decompress_bytes_with_budget(&raw, budget).map_err(ToString::to_string)
        }
        CompressKind::Zstd => {
            crate::zstd_cmd::zstd_decompress_with_budget(&raw, None, false, None, budget)
                .map_err(ToString::to_string)
        }
        CompressKind::Lz4 => {
            crate::lz4_cmd::lz4_decompress_with_budget(&raw, budget).map_err(ToString::to_string)
        }
    }
}

// ---------- Path Normalization, Filtering, and Descriptor-Pinned Extraction ----------

fn join_path(a: &[u8], b: &[u8]) -> Vec<u8> {
    if a.is_empty() || a == b"." {
        return b.to_vec();
    }
    if b.is_empty() || b == b"." {
        return a.to_vec();
    }
    let mut out = a.to_vec();
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(b);
    out
}

fn is_excluded(path: &[u8], excludes: &[Vec<u8>]) -> bool {
    let trimmed = path.strip_suffix(b"/").unwrap_or(path);
    let base = trimmed.rsplit(|&b| b == b'/').next().unwrap_or(trimmed);
    for pat in excludes {
        if fnmatch_opts(pat, trimmed, false) || fnmatch_opts(pat, base, false) {
            return true;
        }
    }
    false
}

fn matches_member_filter(entry_name: &[u8], filters: &[OperandItem]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let clean_ent = entry_name
        .strip_prefix(b"./")
        .unwrap_or(entry_name)
        .strip_suffix(b"/")
        .unwrap_or(entry_name);
    for f in filters {
        let pat = f
            .path
            .strip_prefix(b"./")
            .unwrap_or(&f.path)
            .strip_suffix(b"/")
            .unwrap_or(&f.path);
        if pat.is_empty() || pat == b"." || clean_ent == pat {
            return true;
        }
        if clean_ent.starts_with(pat) && clean_ent.get(pat.len()) == Some(&b'/') {
            return true;
        }
        if fnmatch_opts(pat, clean_ent, false) {
            return true;
        }
    }
    false
}

/// Sanitize an archive member path for extraction:
/// - Rejects any `..` segment or NUL byte unconditionally (fail closed!).
/// - Strips leading `/` unless `absolute_names` (`-P`) is set.
/// - Applies `--strip-components` and optional `--one-top-level` prefix.
fn prepare_extract_segments(
    raw_name: &[u8],
    absolute_names: bool,
    strip_components: usize,
    one_top: Option<&[u8]>,
) -> Result<Option<(bool, Vec<Vec<u8>>)>, &'static str> {
    if raw_name.contains(&0) {
        return Err("archive member path contains NUL byte");
    }
    let is_abs = absolute_names && raw_name.starts_with(b"/");
    let mut segs: Vec<&[u8]> = Vec::new();
    for seg in raw_name.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            return Err("Member name contains '..'");
        }
        segs.push(seg);
    }
    if segs.len() <= strip_components {
        return Ok(None);
    }
    let kept = &segs[strip_components..];
    let mut out_segs: Vec<Vec<u8>> = Vec::with_capacity(kept.len() + 1);
    if let Some(top) = one_top.filter(|t| !t.is_empty()) {
        if kept.first().copied() != Some(top) {
            for ts in top.split(|&b| b == b'/').filter(|s| !s.is_empty() && *s != b".") {
                if ts == b".." {
                    return Err("invalid --one-top-level directory");
                }
                out_segs.push(ts.to_vec());
            }
        }
    }
    for &s in kept {
        out_segs.push(s.to_vec());
    }
    if out_segs.is_empty() {
        Ok(None)
    } else {
        Ok(Some((is_abs, out_segs)))
    }
}

fn restore_fd_metadata(
    sys: &mut dyn Sys, fd: i32, mode: u32, uid: Option<u32>, gid: Option<u32>, mtime: Option<i64>,
) -> Result<(), i32> {
    let owner = if uid.is_some() || gid.is_some() { sys.fchown_fd(fd, uid, gid) } else { Ok(()) };
    let mode_result = sys.fchmod_fd(fd, if owner.is_ok() { mode } else { mode & 0o0777 });
    let time_result = match mtime {
        Some(sec) => sys.utimensat_path(Some(fd), None, Some([(sec, 0); 2]), false),
        None => Ok(()),
    };
    owner.and(mode_result).and(time_result)
}

fn close_owned_fd(sys: &mut dyn Sys, dfd: i32, owns: bool) {
    if owns {
        let _ = sys.close_fd(dfd);
    }
}

fn open_extract_parent_nofollow(
    sys: &mut dyn Sys,
    base_dir: Option<&[u8]>,
    is_abs: bool,
    segs: &[Vec<u8>],
    create_parents: bool,
) -> Result<(i32, bool, Vec<u8>), i32> {
    let (mut cur_dfd, mut owns) = if is_abs {
        (sys.open_dir_at(AT_FDCWD, b"/", true)?, true)
    } else if let Some(base) = base_dir.filter(|b| !b.is_empty() && *b != b".") {
        (sys.open_dir_at(AT_FDCWD, base, true)?, true)
    } else {
        (AT_FDCWD, false)
    };

    for dir_seg in &segs[..segs.len() - 1] {
        let next_fd = match sys.open_dir_at(cur_dfd, dir_seg, true) {
            Ok(fd) => fd,
            Err(2) if create_parents => {
                match sys.mkdir_at(cur_dfd, dir_seg, 0o755) {
                    Ok(()) | Err(17) => {}
                    Err(e) => {
                        close_owned_fd(sys, cur_dfd, owns);
                        return Err(e);
                    }
                }
                match sys.open_dir_at(cur_dfd, dir_seg, true) {
                    Ok(fd) => fd,
                    Err(e) => {
                        close_owned_fd(sys, cur_dfd, owns);
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                close_owned_fd(sys, cur_dfd, owns);
                return Err(e);
            }
        };
        close_owned_fd(sys, cur_dfd, owns);
        cur_dfd = next_fd;
        owns = true;
    }

    Ok((cur_dfd, owns, segs[segs.len() - 1].clone()))
}

fn format_tar_mode(typeflag: u8, mode: u32) -> [u8; 10] {
    let mut s = [b'-'; 10];
    s[0] = match typeflag {
        b'5' => b'd',
        b'2' => b'l',
        b'1' => b'h',
        b'3' => b'c',
        b'4' => b'b',
        b'6' => b'p',
        _ => b'-',
    };
    let triples = [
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
    for &(m, c, idx) in &triples {
        if (mode & m) != 0 {
            s[idx] = c;
        }
    }
    if (mode & 0o4000) != 0 {
        s[3] = if s[3] == b'x' { b's' } else { b'S' };
    }
    if (mode & 0o2000) != 0 {
        s[6] = if s[6] == b'x' { b's' } else { b'S' };
    }
    if (mode & 0o1000) != 0 {
        s[9] = if s[9] == b'x' { b't' } else { b'T' };
    }
    s
}

fn format_verbose_entry(ent: &TarEntry, numeric_owner: bool) -> Vec<u8> {
    let perms = format_tar_mode(ent.typeflag, ent.mode);
    let owner = if numeric_owner || ent.uname.is_empty() {
        format!("{}", ent.uid)
    } else {
        String::from_utf8_lossy(&ent.uname).into_owned()
    };
    let group = if numeric_owner || ent.gname.is_empty() {
        format!("{}", ent.gid)
    } else {
        String::from_utf8_lossy(&ent.gname).into_owned()
    };
    let (yr, mo, day, hr, min, _) = unix_to_ymd_hms_utc(ent.mtime);
    let mut line = format!(
        "{} {}/{} {:>8} {:04}-{:02}-{:02} {:02}:{:02} {}",
        String::from_utf8_lossy(&perms),
        owner,
        group,
        ent.size,
        yr,
        mo,
        day,
        hr,
        min,
        String::from_utf8_lossy(&ent.name)
    );
    if ent.typeflag == b'2' {
        line.push_str(&format!(" -> {}", String::from_utf8_lossy(&ent.linkname)));
    } else if ent.typeflag == b'1' {
        line.push_str(&format!(" link to {}", String::from_utf8_lossy(&ent.linkname)));
    }
    line.push('\n');
    line.into_bytes()
}

// ---------- Tree Collection for Create / Append / Update ----------

fn parse_id_override(spec: &[u8], is_group: bool, sys: &dyn Sys) -> Result<IdOverride, &'static str> {
    if let Some(col) = spec.iter().position(|&b| b == b':') {
        let name_part = &spec[..col];
        let num_part = &spec[col + 1..];
        let id = if num_part.is_empty() {
            None
        } else {
            Some(
                core::str::from_utf8(num_part)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .ok_or("invalid numeric owner/group id")?,
            )
        };
        return Ok(IdOverride {
            name: (!name_part.is_empty()).then(|| name_part.to_vec()),
            id,
        });
    }
    if let Some(num) = core::str::from_utf8(spec).ok().and_then(|s| s.parse::<u32>().ok()) {
        return Ok(IdOverride { name: None, id: Some(num) });
    }
    if is_group {
        let gbytes = sys.read_file(b"/etc/group").unwrap_or_default();
        let gid = lookup_group_by_name(&gbytes, spec).unwrap_or(0);
        Ok(IdOverride { name: Some(spec.to_vec()), id: Some(gid) })
    } else {
        let pbytes = sys.read_file(b"/etc/passwd").unwrap_or_default();
        let uid = lookup_passwd_by_name(&pbytes, spec).map_or(0, |r| r.uid);
        Ok(IdOverride { name: Some(spec.to_vec()), id: Some(uid) })
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_create_entries(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    fs_path: &[u8],
    arc_path: &[u8],
    recursion: bool,
    passwd_db: &[u8],
    group_db: &[u8],
    hardlinks: &mut BTreeMap<(u64, u64), Vec<u8>>,
    out: &mut Vec<TarEntry>,
    remove_after: &mut Vec<(bool, Vec<u8>)>,
    depth: usize,
) -> Result<(), i32> {
    if depth > 256 {
        return Err(40);
    }
    if !arc_path.is_empty() && arc_path != b"." && is_excluded(arc_path, &opts.excludes) {
        return Ok(());
    }

    let is_symlink = !opts.dereference && sys.lstat_kind(fs_path) == Ok(FileKind::Symlink);
    let is_dir = !is_symlink
        && (sys.lstat_kind(fs_path) == Ok(FileKind::Dir)
            || sys
                .stat(fs_path, opts.dereference)
                .is_ok_and(|st| (st.mode & 0o170000) == 0o040000));
    let st = sys.stat(fs_path, opts.dereference).unwrap_or_default();

    let mut stored_name = if opts.absolute_names {
        arc_path.to_vec()
    } else {
        let mut s = arc_path;
        while let Some(r) = s.strip_prefix(b"/") {
            s = r;
        }
        s.to_vec()
    };

    let emit_this = !(stored_name.is_empty() || stored_name == b".");
    if emit_this {
        if is_dir && !stored_name.ends_with(b"/") {
            stored_name.push(b'/');
        }
        let raw_perm = if st.mode == 0 {
            if is_dir { 0o755 } else { 0o644 }
        } else {
            st.mode & 0o7777
        };
        let mode = match opts.mode_changes {
            Some(ref changes) => mode_adjust(raw_perm, is_dir, 0, changes),
            None => raw_perm,
        };
        let uid = opts.owner.as_ref().and_then(|o| o.id).unwrap_or(st.uid);
        let gid = opts.group.as_ref().and_then(|g| g.id).unwrap_or(st.gid);
        let uname = if opts.numeric_owner {
            Vec::new()
        } else if let Some(name) = opts.owner.as_ref().and_then(|o| o.name.clone()) {
            name
        } else {
            lookup_uid_in_passwd(passwd_db, uid).map_or_else(Vec::new, <[u8]>::to_vec)
        };
        let gname = if opts.numeric_owner {
            Vec::new()
        } else if let Some(name) = opts.group.as_ref().and_then(|g| g.name.clone()) {
            name
        } else {
            lookup_group_by_gid(group_db, gid).map_or_else(Vec::new, <[u8]>::to_vec)
        };
        let mtime = match opts.mtime {
            Some(mt) if !opts.clamp_mtime || st.mtime_sec > mt => mt,
            _ => st.mtime_sec,
        };

        if is_symlink {
            let target = sys.readlink(fs_path)?;
            out.push(TarEntry {
                name: stored_name,
                linkname: target,
                mode: 0o777,
                uid,
                gid,
                uname,
                gname,
                size: 0,
                mtime,
                typeflag: b'2',
                devmajor: 0,
                devminor: 0,
                data: Vec::new(),
            });
            if opts.remove_files {
                remove_after.push((false, fs_path.to_vec()));
            }
            return Ok(());
        }

        if is_dir {
            out.push(TarEntry {
                name: stored_name,
                linkname: Vec::new(),
                mode,
                uid,
                gid,
                uname,
                gname,
                size: 0,
                mtime,
                typeflag: b'5',
                devmajor: 0,
                devminor: 0,
                data: Vec::new(),
            });
        } else {
            let ftype = st.mode & 0o170000;
            if ftype == 0o010000 {
                out.push(TarEntry {
                    name: stored_name,
                    linkname: Vec::new(),
                    mode,
                    uid,
                    gid,
                    uname,
                    gname,
                    size: 0,
                    mtime,
                    typeflag: b'6',
                    devmajor: 0,
                    devminor: 0,
                    data: Vec::new(),
                });
            } else if ftype == 0o020000 || ftype == 0o060000 {
                let maj = (((st.rdev >> 8) & 0xfff) | ((st.rdev >> 32) & !0xfff)) as u32;
                let min = ((st.rdev & 0xff) | ((st.rdev >> 12) & !0xff)) as u32;
                out.push(TarEntry {
                    name: stored_name,
                    linkname: Vec::new(),
                    mode,
                    uid,
                    gid,
                    uname,
                    gname,
                    size: 0,
                    mtime,
                    typeflag: if ftype == 0o020000 { b'3' } else { b'4' },
                    devmajor: maj,
                    devminor: min,
                    data: Vec::new(),
                });
            } else {
                if st.nlink > 1 && st.ino != 0 {
                    if let Some(prev) = hardlinks.get(&(st.dev, st.ino)) {
                        out.push(TarEntry {
                            name: stored_name,
                            linkname: prev.clone(),
                            mode,
                            uid,
                            gid,
                            uname,
                            gname,
                            size: 0,
                            mtime,
                            typeflag: b'1',
                            devmajor: 0,
                            devminor: 0,
                            data: Vec::new(),
                        });
                        if opts.remove_files {
                            remove_after.push((false, fs_path.to_vec()));
                        }
                        return Ok(());
                    }
                    hardlinks.insert((st.dev, st.ino), stored_name.clone());
                }
                let data = sys.read_file(fs_path)?;
                let size = data.len() as u64;
                out.push(TarEntry {
                    name: stored_name,
                    linkname: Vec::new(),
                    mode,
                    uid,
                    gid,
                    uname,
                    gname,
                    size,
                    mtime,
                    typeflag: b'0',
                    devmajor: 0,
                    devminor: 0,
                    data,
                });
                if opts.remove_files {
                    remove_after.push((false, fs_path.to_vec()));
                }
                return Ok(());
            }
        }
    }

    if is_dir && recursion {
        let mut children = sys.read_dir(fs_path)?;
        if opts.sort_name {
            crate::common::sort_dir_entries(&mut children);
        }
        for (child_name, _) in children {
            if child_name == b"." || child_name == b".." {
                continue;
            }
            let child_fs = join_path(fs_path, &child_name);
            let child_arc = if arc_path == b"." {
                let mut p = b"./".to_vec();
                p.extend_from_slice(&child_name);
                p
            } else {
                join_path(arc_path.strip_suffix(b"/").unwrap_or(arc_path), &child_name)
            };
            collect_create_entries(
                sys,
                opts,
                &child_fs,
                &child_arc,
                true,
                passwd_db,
                group_db,
                hardlinks,
                out,
                remove_after,
                depth + 1,
            )?;
        }
        if emit_this && opts.remove_files {
            remove_after.push((true, fs_path.to_vec()));
        }
    }
    Ok(())
}

// ---------- CLI Option Parsing ----------

fn set_tar_op(opts: &mut TarOpts, new_op: TarOp) -> Result<(), &'static [u8]> {
    if opts.op != TarOp::None && opts.op != new_op {
        return Err(b"You may not specify more than one '-Acdtrux', '--delete' or '--test-label' option");
    }
    opts.op = new_op;
    Ok(())
}

fn load_list_file(sys: &mut dyn Sys, path: &[u8], null_sep: bool) -> Result<Vec<Vec<u8>>, i32> {
    let raw = if path == b"-" { read_all_stdin(sys)? } else { sys.read_file(path)? };
    let sep = if null_sep { 0u8 } else { b'\n' };
    let mut items = Vec::new();
    for part in raw.split(|&b| b == sep) {
        let clean = if null_sep { part } else { part.strip_suffix(b"\r").unwrap_or(part) };
        if !clean.is_empty() {
            items.push(clean.to_vec());
        }
    }
    Ok(items)
}

fn parse_mtime_spec(spec: &[u8], sys: &mut dyn Sys) -> Result<i64, &'static [u8]> {
    if let Some(rest) = spec.strip_prefix(b"@") {
        return parse_epoch_seconds(rest).map(|(sec, _)| sec).ok_or(b"invalid --mtime");
    }
    if spec.starts_with(b"/") || spec.starts_with(b"./") {
        if let Ok(st) = sys.stat(spec, true) {
            return Ok(st.mtime_sec);
        }
    }
    let now = sys.clock_realtime_timespec().unwrap_or((0, 0));
    let env_tz = match sys.env_var(b"TZ") {
        Some(tz_spec) => load_tz_rule(&tz_spec, &mut |p| sys.read_file(p).ok()),
        None => match sys.read_file(b"/etc/localtime") {
            Ok(bytes) => TzRule::from_env_or_zoneinfo(b"localtime", Some(&bytes)),
            Err(_) => TzRule::utc(),
        },
    };
    parse_gnu_datetime(spec, now.0, now.1, &env_tz, &mut |p| sys.read_file(p).ok())
        .ok()
        .map(|dt| dt.sec)
        .ok_or(b"invalid --mtime specification".as_slice())
}

fn parse_tar_cli(
    program_name: &[u8],
    raw_args: &[&[u8]],
    sys: &mut dyn Sys,
) -> Result<(TarOpts, Option<i32>), i32> {
    let missing_arg = Cell::new(false);
    let res = parse_tar_cli_inner(program_name, raw_args, sys, &missing_arg);
    if missing_arg.get() {
        emit_stderr(sys, &format_error(program_name, None, b"option requires an argument"));
    }
    res
}

fn parse_tar_cli_inner(
    program_name: &[u8],
    raw_args: &[&[u8]],
    sys: &mut dyn Sys,
    missing_arg: &Cell<bool>,
) -> Result<(TarOpts, Option<i32>), i32> {
    let mut opts = TarOpts::default();
    let mut args: Vec<Vec<u8>> = Vec::with_capacity(raw_args.len());
    let env_prefix_count = 0usize;
    for &a in raw_args {
        args.push(a.to_vec());
    }

    let mut i = 0usize;
    let mut stop_opts = false;

    // Old-style bundled keyletters on first real CLI argument (e.g., `tar czf out.tgz dir`)
    if args.len() > env_prefix_count {
        let first = args[env_prefix_count].clone();
        if !first.is_empty() && !first.starts_with(b"-") {
            // Execute env options first if any, then rewrite `first` as `-<first>`
            let mut expanded = Vec::with_capacity(first.len() + 1);
            expanded.push(b'-');
            expanded.extend_from_slice(&first);
            // Note: in old-style `tar cfv archive.tar dir`, option arguments follow the bundle sequentially!
            let mut cursor = env_prefix_count + 1;
            let mut residual_flags = Vec::from(b"-".as_slice());
            for &ch in &first {
                match ch {
                    b'f' if cursor < args.len() => {
                        opts.archive = Some(args[cursor].clone());
                        cursor += 1;
                    }
                    b'C' if cursor < args.len() => {
                        let d = args[cursor].clone();
                        opts.cur_chdir = Some(match opts.cur_chdir {
                            Some(ref prev) if !d.starts_with(b"/") => join_path(prev, &d),
                            _ => d,
                        });
                        cursor += 1;
                    }
                    b'T' if cursor < args.len() => {
                        let lf = args[cursor].clone();
                        cursor += 1;
                        let names = load_list_file(sys, &lf, opts.null_files_from).map_err(|e| {
                            emit_stderr(sys, &format_error(program_name, Some(e), &lf));
                            2
                        })?;
                        for n in names {
                            opts.operands.push(OperandItem {
                                path: n,
                                ch_dir: opts.cur_chdir.clone(),
                                recursion: opts.recursion,
                            });
                        }
                    }
                    b'X' if cursor < args.len() => {
                        let xf = args[cursor].clone();
                        cursor += 1;
                        let pats = load_list_file(sys, &xf, false).map_err(|e| {
                            emit_stderr(sys, &format_error(program_name, Some(e), &xf));
                            2
                        })?;
                        opts.excludes.extend(pats);
                    }
                    b'b' if cursor < args.len() => {
                        cursor += 1;
                    }
                    other => residual_flags.push(other),
                }
            }
            args.splice(env_prefix_count..cursor, [residual_flags]);
        }
    }

    while i < args.len() {
        let a = args[i].clone();
        i += 1;
        if stop_opts {
            opts.operands.push(OperandItem {
                path: a,
                ch_dir: opts.cur_chdir.clone(),
                recursion: opts.recursion,
            });
            continue;
        }
        if a == b"--" {
            stop_opts = true;
            continue;
        }
        if a == b"-" || !a.starts_with(b"-") {
            opts.operands.push(OperandItem {
                path: a,
                ch_dir: opts.cur_chdir.clone(),
                recursion: opts.recursion,
            });
            continue;
        }
        if a.starts_with(b"--") {
            let (opt, inline) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a.as_slice(), None),
            };
            let take_val = |inline: Option<&[u8]>, idx: &mut usize, argv: &[Vec<u8>]| -> Result<Vec<u8>, i32> {
                if let Some(v) = inline {
                    Ok(v.to_vec())
                } else if *idx < argv.len() {
                    let v = argv[*idx].clone();
                    *idx += 1;
                    Ok(v)
                } else {
                    missing_arg.set(true);
                    Err(2)
                }
            };
            match opt {
                b"--help" | b"--usage" => {
                    let rc = write_stdout_checked(sys, program_name, TAR_HELP, 2).err().unwrap_or(0);
                    return Ok((opts, Some(rc)));
                }
                b"--version" => {
                    let rc = write_stdout_checked(sys, program_name, TAR_VERSION, 2).err().unwrap_or(0);
                    return Ok((opts, Some(rc)));
                }
                b"--create" => set_tar_op(&mut opts, TarOp::Create).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b"--list" => set_tar_op(&mut opts, TarOp::List).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b"--extract" | b"--get" => set_tar_op(&mut opts, TarOp::Extract).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b"--append" => set_tar_op(&mut opts, TarOp::Append).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b"--update" => set_tar_op(&mut opts, TarOp::Update).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b"--delete" => set_tar_op(&mut opts, TarOp::Delete).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b"--file" => opts.archive = Some(take_val(inline, &mut i, &args)?),
                b"--directory" => {
                    let d = take_val(inline, &mut i, &args)?;
                    opts.cur_chdir = Some(match opts.cur_chdir {
                        Some(ref prev) if !d.starts_with(b"/") => join_path(prev, &d),
                        _ => d,
                    });
                }
                b"--verbose" => opts.verbose += 1,
                b"--to-stdout" => opts.to_stdout = true,
                b"--keep-old-files" => opts.keep_old = true,
                b"--skip-old-files" => opts.skip_old = true,
                b"--overwrite" => {
                    opts.keep_old = false;
                    opts.skip_old = false;
                }
                b"--no-overwrite-dir" | b"--overwrite-dir" | b"--delay-directory-restore"
                | b"--no-delay-directory-restore" | b"--force-local" | b"--wildcards"
                | b"--no-wildcards" | b"--anchored" | b"--no-anchored" | b"--ignore-zeros"
                | b"--check-links" | b"--ignore-failed-read" | b"--totals" | b"--posix" => {
                    if opt == b"--posix" {
                        opts.format = TarFormat::Pax;
                    }
                }
                b"--unlink-first" | b"--recursive-unlink" => opts.unlink_first = true,
                b"--touch" => opts.touch_mtime = true,
                b"--preserve-permissions" | b"--same-permissions" => opts.preserve_perms = Some(true),
                b"--no-same-permissions" => opts.preserve_perms = Some(false),
                b"--same-owner" => opts.same_owner = Some(true),
                b"--no-same-owner" => opts.same_owner = Some(false),
                b"--numeric-owner" => opts.numeric_owner = true,
                b"--dereference" | b"--hard-dereference" => opts.dereference = true,
                b"--absolute-names" => opts.absolute_names = true,
                b"--recursion" => opts.recursion = true,
                b"--no-recursion" => opts.recursion = false,
                b"--null" => opts.null_files_from = true,
                b"--no-null" => opts.null_files_from = false,
                b"--remove-files" => opts.remove_files = true,
                b"--clamp-mtime" => opts.clamp_mtime = true,
                b"--gzip" | b"--gunzip" | b"--ungzip" => opts.compress = CompressKind::Gzip,
                b"--bzip2" => opts.compress = CompressKind::Bzip2,
                b"--xz" => opts.compress = CompressKind::Xz,
                b"--lzma" => opts.compress = CompressKind::Lzma,
                b"--zstd" => opts.compress = CompressKind::Zstd,
                b"--lz4" => opts.compress = CompressKind::Lz4,
                b"--auto-compress" => opts.compress = CompressKind::Auto,
                b"--no-auto-compress" => opts.compress = CompressKind::None,
                b"--use-compress-program" => {
                    let prog_spec = take_val(inline, &mut i, &args)?;
                    let first_tok = prog_spec.split(u8::is_ascii_whitespace).next().unwrap_or(b"");
                    let base = short_program_name(first_tok);
                    opts.compress = match base {
                        b"gzip" | b"pigz" | b"gunzip" => CompressKind::Gzip,
                        b"bzip2" | b"pbzip2" | b"lbzip2" => CompressKind::Bzip2,
                        b"xz" | b"pxz" => CompressKind::Xz,
                        b"lzma" => CompressKind::Lzma,
                        b"zstd" | b"pzstd" | b"zstdmt" => CompressKind::Zstd,
                        b"lz4" => CompressKind::Lz4,
                        _ => {
                            emit_stderr(sys, &format_error(program_name, None, b"unsupported external compress program under no-child sandbox"));
                            return Err(2);
                        }
                    };
                }
                b"--format" => {
                    let v = take_val(inline, &mut i, &args)?;
                    opts.format = match v.as_slice() {
                        b"gnu" | b"oldgnu" => TarFormat::Gnu,
                        b"ustar" => TarFormat::Ustar,
                        b"pax" | b"posix" => TarFormat::Pax,
                        b"v7" => TarFormat::V7,
                        _ => {
                            emit_stderr(sys, &format_error(program_name, None, b"unknown archive format"));
                            return Err(2);
                        }
                    };
                }
                b"--sort" => {
                    let v = take_val(inline, &mut i, &args)?;
                    opts.sort_name = match v.as_slice() {
                        b"name" => true,
                        b"none" | b"inode" => false,
                        _ => {
                            emit_stderr(sys, &format_error(program_name, None, b"invalid --sort value"));
                            return Err(2);
                        }
                    };
                }
                b"--strip-components" => {
                    let v = take_val(inline, &mut i, &args)?;
                    let Some(n) = core::str::from_utf8(&v).ok().and_then(|s| s.parse::<usize>().ok()) else {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid --strip-components count"));
                        return Err(2);
                    };
                    opts.strip_components = n;
                }
                b"--exclude" => opts.excludes.push(take_val(inline, &mut i, &args)?),
                b"--exclude-from" => {
                    let xf = take_val(inline, &mut i, &args)?;
                    let pats = load_list_file(sys, &xf, false).map_err(|e| {
                        emit_stderr(sys, &format_error(program_name, Some(e), &xf));
                        2
                    })?;
                    opts.excludes.extend(pats);
                }
                b"--exclude-vcs" => {
                    for &p in VCS_EXCLUDES {
                        opts.excludes.push(p.to_vec());
                    }
                }
                b"--files-from" => {
                    let lf = take_val(inline, &mut i, &args)?;
                    let names = load_list_file(sys, &lf, opts.null_files_from).map_err(|e| {
                        emit_stderr(sys, &format_error(program_name, Some(e), &lf));
                        2
                    })?;
                    for n in names {
                        opts.operands.push(OperandItem {
                            path: n,
                            ch_dir: opts.cur_chdir.clone(),
                            recursion: opts.recursion,
                        });
                    }
                }
                b"--add-file" => {
                    let p = take_val(inline, &mut i, &args)?;
                    opts.operands.push(OperandItem {
                        path: p,
                        ch_dir: opts.cur_chdir.clone(),
                        recursion: opts.recursion,
                    });
                }
                b"--owner" => {
                    let v = take_val(inline, &mut i, &args)?;
                    opts.owner = Some(parse_id_override(&v, false, sys).map_err(|m| {
                        emit_stderr(sys, &format_error(program_name, None, m.as_bytes()));
                        2
                    })?);
                }
                b"--group" => {
                    let v = take_val(inline, &mut i, &args)?;
                    opts.group = Some(parse_id_override(&v, true, sys).map_err(|m| {
                        emit_stderr(sys, &format_error(program_name, None, m.as_bytes()));
                        2
                    })?);
                }
                b"--mode" => {
                    let v = take_val(inline, &mut i, &args)?;
                    let Some(mc) = mode_compile(&v) else {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid --mode"));
                        return Err(2);
                    };
                    opts.mode_changes = Some(mc);
                }
                b"--mtime" => {
                    let v = take_val(inline, &mut i, &args)?;
                    opts.mtime = Some(parse_mtime_spec(&v, sys).map_err(|m| {
                        emit_stderr(sys, &format_error(program_name, None, m));
                        2
                    })?);
                }
                b"--one-top-level" => {
                    let dir = match inline {
                        Some(v) => v.to_vec(),
                        None => Vec::new(),
                    };
                    opts.one_top_level = Some(dir);
                }
                b"--blocking-factor" | b"--record-size" | b"--pax-option" | b"--warning" | b"--quoting-style" => {
                    let _ = take_val(inline, &mut i, &args)?;
                }
                _ => {
                    let msg = format!("unrecognized option '{}'", String::from_utf8_lossy(&a));
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return Err(2);
                }
            }
            continue;
        }

        // Short bundled options (`-czf out.tgz`, `-xvf out.tar`, etc.)
        let mut j = 1usize;
        while j < a.len() {
            let ch = a[j];
            j += 1;
            let take_short = |j_pos: &mut usize, idx: &mut usize, argv: &[Vec<u8>]| -> Result<Vec<u8>, i32> {
                if *j_pos < a.len() {
                    let rest = a[*j_pos..].to_vec();
                    *j_pos = a.len();
                    Ok(rest)
                } else if *idx < argv.len() {
                    let v = argv[*idx].clone();
                    *idx += 1;
                    Ok(v)
                } else {
                    missing_arg.set(true);
                    Err(2)
                }
            };
            match ch {
                b'?' => {
                    let rc = write_stdout_checked(sys, program_name, TAR_HELP, 2).err().unwrap_or(0);
                    return Ok((opts, Some(rc)));
                }
                b'c' => set_tar_op(&mut opts, TarOp::Create).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b't' => set_tar_op(&mut opts, TarOp::List).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b'x' => set_tar_op(&mut opts, TarOp::Extract).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b'r' => set_tar_op(&mut opts, TarOp::Append).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b'u' => set_tar_op(&mut opts, TarOp::Update).map_err(|m| { emit_stderr(sys, &format_error(program_name, None, m)); 2 })?,
                b'v' => opts.verbose += 1,
                b'O' => opts.to_stdout = true,
                b'p' => opts.preserve_perms = Some(true),
                b'k' => opts.keep_old = true,
                b'U' => opts.unlink_first = true,
                b'm' => opts.touch_mtime = true,
                b'h' => opts.dereference = true,
                b'P' => opts.absolute_names = true,
                b'z' => opts.compress = CompressKind::Gzip,
                b'j' => opts.compress = CompressKind::Bzip2,
                b'J' => opts.compress = CompressKind::Xz,
                b'a' => opts.compress = CompressKind::Auto,
                b'Z' => opts.compress = CompressKind::Gzip,
                b'S' | b'n' | b'B' | b'i' | b'l' | b'R' | b'w' | b'o' => {
                    if ch == b'o' {
                        opts.same_owner = Some(false);
                    }
                }
                b'f' => opts.archive = Some(take_short(&mut j, &mut i, &args)?),
                b'C' => {
                    let d = take_short(&mut j, &mut i, &args)?;
                    opts.cur_chdir = Some(match opts.cur_chdir {
                        Some(ref prev) if !d.starts_with(b"/") => join_path(prev, &d),
                        _ => d,
                    });
                }
                b'H' => {
                    let v = take_short(&mut j, &mut i, &args)?;
                    opts.format = match v.as_slice() {
                        b"gnu" | b"oldgnu" => TarFormat::Gnu,
                        b"ustar" => TarFormat::Ustar,
                        b"pax" | b"posix" => TarFormat::Pax,
                        b"v7" => TarFormat::V7,
                        _ => {
                            emit_stderr(sys, &format_error(program_name, None, b"unknown archive format"));
                            return Err(2);
                        }
                    };
                }
                b'T' => {
                    let lf = take_short(&mut j, &mut i, &args)?;
                    let names = load_list_file(sys, &lf, opts.null_files_from).map_err(|e| {
                        emit_stderr(sys, &format_error(program_name, Some(e), &lf));
                        2
                    })?;
                    for n in names {
                        opts.operands.push(OperandItem {
                            path: n,
                            ch_dir: opts.cur_chdir.clone(),
                            recursion: opts.recursion,
                        });
                    }
                }
                b'X' => {
                    let xf = take_short(&mut j, &mut i, &args)?;
                    let pats = load_list_file(sys, &xf, false).map_err(|e| {
                        emit_stderr(sys, &format_error(program_name, Some(e), &xf));
                        2
                    })?;
                    opts.excludes.extend(pats);
                }
                b'I' => {
                    let prog_spec = take_short(&mut j, &mut i, &args)?;
                    let first_tok = prog_spec.split(u8::is_ascii_whitespace).next().unwrap_or(b"");
                    opts.compress = match short_program_name(first_tok) {
                        b"gzip" | b"pigz" | b"gunzip" => CompressKind::Gzip,
                        b"bzip2" | b"pbzip2" | b"lbzip2" => CompressKind::Bzip2,
                        b"xz" | b"pxz" => CompressKind::Xz,
                        b"lzma" => CompressKind::Lzma,
                        b"zstd" | b"pzstd" | b"zstdmt" => CompressKind::Zstd,
                        b"lz4" => CompressKind::Lz4,
                        _ => {
                            emit_stderr(sys, &format_error(program_name, None, b"unsupported external compress program"));
                            return Err(2);
                        }
                    };
                }
                b'b' | b'V' | b'K' | b'N' => {
                    let _ = take_short(&mut j, &mut i, &args)?;
                }
                other => {
                    let msg = format!("invalid option -- '{}'", other as char);
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return Err(2);
                }
            }
        }
    }

    Ok((opts, None))
}

// ---------- Top-Level Operations ----------

fn read_archive_source(opts: &TarOpts, program_name: &[u8], sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    match opts.archive.as_deref() {
        None | Some(b"-") => read_all_stdin(sys).map_err(|e| {
            emit_stderr(sys, &format_error(program_name, Some(e), b"stdin"));
            2
        }),
        Some(path) => sys.read_file(path).map_err(|e| {
            emit_stderr(sys, &format_error(program_name, Some(e), path));
            2
        }),
    }
}

fn write_archive_dest(
    opts: &TarOpts,
    program_name: &[u8],
    payload: &[u8],
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    match opts.archive.as_deref() {
        None | Some(b"-") => write_stdout_checked(sys, program_name, payload, 2),
        Some(path) => {
            let fd = match sys.open_create_at_nofollow(AT_FDCWD, path, 0o666, true, false) {
                Ok(fd) => fd,
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), path));
                    return Err(2);
                }
            };
            let res = sys.write_fd(fd, payload);
            let close_res = sys.close_fd(fd);
            if let Err(e) = res.and(close_res) {
                emit_stderr(sys, &format_error(program_name, Some(e), path));
                return Err(2);
            }
            Ok(())
        }
    }
}

pub fn run_tar_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (mut opts, early) = match parse_tar_cli(program_name, args, sys) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    if let Some(rc) = early {
        return rc;
    }
    if opts.op == TarOp::None {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"You must specify one of the '-Acdtrux', '--delete' or '--test-label' options"),
        );
        return 2;
    }

    if let Some(ref mut top) = opts.one_top_level {
        if top.is_empty() {
            if let Some(ref arc) = opts.archive {
                let base = short_program_name(arc);
                let stem = [
                    b".tar.gz".as_slice(), b".tgz", b".tar.bz2", b".tbz2", b".tbz",
                    b".tar.xz", b".txz", b".tar.zst", b".tzst", b".tar.lz4", b".tlz4", b".tar",
                ]
                .iter()
                .find_map(|suf| base.strip_suffix(*suf))
                .unwrap_or(base);
                *top = stem.to_vec();
            }
        }
    }

    let mut budget = crate::security_gate::resource_budget_for_env(b"tar", sys);

    match opts.op {
        TarOp::Create | TarOp::Append | TarOp::Update => {
            if opts.op == TarOp::Create && opts.operands.is_empty() {
                emit_stderr(sys, &format_error(program_name, None, b"Cowardly refusing to create an empty archive"));
                return 2;
            }
            let mut entries: Vec<TarEntry> = if matches!(opts.op, TarOp::Append | TarOp::Update) {
                match read_archive_source(&opts, program_name, sys) {
                    Ok(raw) if !raw.is_empty() => {
                        let uncomp = match decompress_archive_bytes(raw, opts.compress, &mut budget) {
                            Ok(v) => v,
                            Err(msg) => {
                                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                                return 2;
                            }
                        };
                        match decode_tar_stream(&uncomp, &mut budget) {
                            Ok(e) => e,
                            Err(msg) => {
                                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                                return 2;
                            }
                        }
                    }
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            };

            let mut existing_mtimes: BTreeMap<Vec<u8>, i64> = BTreeMap::new();
            if opts.op == TarOp::Update {
                for e in &entries {
                    let key = e.name.strip_suffix(b"/").unwrap_or(&e.name).to_vec();
                    let prev = existing_mtimes.entry(key).or_insert(i64::MIN);
                    if e.mtime > *prev {
                        *prev = e.mtime;
                    }
                }
            }

            let passwd_db = if opts.numeric_owner {
                Vec::new()
            } else {
                sys.read_file(b"/etc/passwd").unwrap_or_default()
            };
            let group_db = if opts.numeric_owner {
                Vec::new()
            } else {
                sys.read_file(b"/etc/group").unwrap_or_default()
            };

            let mut hardlinks: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
            let mut added: Vec<TarEntry> = Vec::new();
            let mut remove_after: Vec<(bool, Vec<u8>)> = Vec::new();
            let mut exit_rc = 0i32;

            for item in &opts.operands {
                let fs_path = match item.ch_dir {
                    Some(ref d) if !item.path.starts_with(b"/") => join_path(d, &item.path),
                    _ => item.path.clone(),
                };
                if let Err(errno) = collect_create_entries(
                    sys,
                    &opts,
                    &fs_path,
                    &item.path,
                    item.recursion,
                    &passwd_db,
                    &group_db,
                    &mut hardlinks,
                    &mut added,
                    &mut remove_after,
                    0,
                ) {
                    emit_stderr(sys, &format_error(program_name, Some(errno), &fs_path));
                    exit_rc = 2;
                }
            }

            let archive_goes_stdout = matches!(opts.archive.as_deref(), None | Some(b"-"));
            for ent in added {
                if opts.op == TarOp::Update {
                    let key = ent.name.strip_suffix(b"/").unwrap_or(&ent.name);
                    if existing_mtimes.get(key).is_some_and(|&prev| ent.mtime <= prev) {
                        continue;
                    }
                }
                if opts.verbose > 0 {
                    let mut line = ent.name.clone();
                    line.push(b'\n');
                    if archive_goes_stdout {
                        emit_stderr(sys, &line);
                    } else if let Err(rc) = write_stdout_checked(sys, program_name, &line, 2) {
                        return rc;
                    }
                }
                entries.push(ent);
            }

            let mut tar_buf = Vec::new();
            for ent in &entries {
                if let Err(msg) = encode_tar_entry(&mut tar_buf, ent, opts.format) {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            }
            tar_buf.resize(tar_buf.len() + 1024, 0);

            let final_bytes = match compress_archive_bytes(tar_buf, opts.compress, opts.archive.as_deref()) {
                Ok(b) => b,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };
            if let Err(rc) = write_archive_dest(&opts, program_name, &final_bytes, sys) {
                return rc;
            }
            if exit_rc == 0 && opts.remove_files {
                for (is_dir, p) in remove_after {
                    if is_dir {
                        let _ = sys.rmdir(&p);
                    } else {
                        let _ = sys.unlink(&p);
                    }
                }
            }
            exit_rc
        }

        TarOp::Delete => {
            let raw = match read_archive_source(&opts, program_name, sys) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let uncomp = match decompress_archive_bytes(raw, opts.compress, &mut budget) {
                Ok(v) => v,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };
            let entries = match decode_tar_stream(&uncomp, &mut budget) {
                Ok(e) => e,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };
            let mut tar_buf = Vec::new();
            for ent in &entries {
                if !opts.operands.is_empty() && matches_member_filter(&ent.name, &opts.operands) {
                    continue;
                }
                if let Err(msg) = encode_tar_entry(&mut tar_buf, ent, opts.format) {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            }
            tar_buf.resize(tar_buf.len() + 1024, 0);
            let final_bytes = match compress_archive_bytes(tar_buf, opts.compress, opts.archive.as_deref()) {
                Ok(b) => b,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };
            write_archive_dest(&opts, program_name, &final_bytes, sys).err().unwrap_or(0)
        }

        TarOp::List => {
            let raw = match read_archive_source(&opts, program_name, sys) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let uncomp = match decompress_archive_bytes(raw, opts.compress, &mut budget) {
                Ok(v) => v,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };
            let entries = match decode_tar_stream(&uncomp, &mut budget) {
                Ok(e) => e,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };
            let mut out = Vec::new();
            for ent in &entries {
                if is_excluded(&ent.name, &opts.excludes) || !matches_member_filter(&ent.name, &opts.operands) {
                    continue;
                }
                if opts.verbose > 0 {
                    out.extend_from_slice(&format_verbose_entry(ent, opts.numeric_owner));
                } else {
                    out.extend_from_slice(&ent.name);
                    out.push(b'\n');
                }
            }
            write_stdout_checked(sys, program_name, &out, 2).err().unwrap_or(0)
        }

        TarOp::Extract => {
            let raw = match read_archive_source(&opts, program_name, sys) {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let uncomp = match decompress_archive_bytes(raw, opts.compress, &mut budget) {
                Ok(v) => v,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };
            let entries = match decode_tar_stream(&uncomp, &mut budget) {
                Ok(e) => e,
                Err(msg) => {
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 2;
                }
            };

            let is_root = sys.geteuid() == 0;
            let preserve_perms = opts.preserve_perms.unwrap_or(is_root);
            let preserve_owner = opts.same_owner.unwrap_or(is_root);
            let mut umask = None;
            let passwd_db = if preserve_owner && !opts.numeric_owner {
                sys.read_file(b"/etc/passwd").unwrap_or_default()
            } else {
                Vec::new()
            };
            let group_db = if preserve_owner && !opts.numeric_owner {
                sys.read_file(b"/etc/group").unwrap_or_default()
            } else {
                Vec::new()
            };
            let base_dir = opts.cur_chdir.as_deref();

            let mut deferred_symlinks: Vec<(bool, Vec<Vec<u8>>, &TarEntry, Option<u32>, Option<u32>)> = Vec::new();
            let mut deferred_dirs = Vec::new();
            let mut exit_rc = 0i32;

            for ent in &entries {
                if is_excluded(&ent.name, &opts.excludes) || !matches_member_filter(&ent.name, &opts.operands) {
                    continue;
                }

                if opts.to_stdout {
                    if ent.typeflag == b'0' {
                        if opts.verbose > 0 {
                            let mut vl = ent.name.clone();
                            vl.push(b'\n');
                            emit_stderr(sys, &vl);
                        }
                        if let Err(rc) = write_stdout_checked(sys, program_name, &ent.data, 2) {
                            return rc;
                        }
                    }
                    continue;
                }

                let (is_abs, segs) = match prepare_extract_segments(
                    &ent.name,
                    opts.absolute_names,
                    opts.strip_components,
                    opts.one_top_level.as_deref(),
                ) {
                    Ok(Some(v)) => v,
                    Ok(None) => continue,
                    Err(msg) => {
                        emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                        exit_rc = 2;
                        continue;
                    }
                };

                if opts.verbose > 0 {
                    let mut vl = ent.name.clone();
                    vl.push(b'\n');
                    let _ = write_stdout_checked(sys, program_name, &vl, 2);
                }

                let eff_uid = preserve_owner.then(|| {
                    if !opts.numeric_owner && !ent.uname.is_empty() {
                        lookup_passwd_by_name(&passwd_db, &ent.uname).map_or(ent.uid, |r| r.uid)
                    } else {
                        ent.uid
                    }
                });
                let eff_gid = preserve_owner.then(|| {
                    if !opts.numeric_owner && !ent.gname.is_empty() {
                        lookup_group_by_name(&group_db, &ent.gname).unwrap_or(ent.gid)
                    } else {
                        ent.gid
                    }
                });
                let eff_mode = if preserve_perms {
                    ent.mode & 0o7777
                } else {
                    match *umask.get_or_insert_with(|| sys.get_umask_checked()) {
                        Ok(mask) => (ent.mode & 0o0777) & !mask,
                        Err(errno) => {
                            emit_stderr(sys, &format_error(program_name, Some(errno), b"cannot read file creation mask"));
                            return 2;
                        }
                    }
                };

                match ent.typeflag {
                    b'5' => {
                        let (p_dfd, p_owns, leaf) =
                            match open_extract_parent_nofollow(sys, base_dir, is_abs, &segs, true) {
                                Ok(v) => v,
                                Err(e) => {
                                    emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                    exit_rc = 2;
                                    continue;
                                }
                            };
                        match sys.mkdir_at(p_dfd, &leaf, 0o700 | (eff_mode & 0o0777)) {
                            Ok(()) | Err(17) => {
                                // Verify target is genuinely a directory (never a symlink!)
                                match sys.open_dir_at(p_dfd, &leaf, true) {
                                    Ok(dfd) => {
                                        let _ = sys.close_fd(dfd);
                                        deferred_dirs.push(DeferredDirectory {
                                            absolute: is_abs, parts: segs, entry: ent,
                                            mode: eff_mode, uid: eff_uid, gid: eff_gid,
                                        });
                                    }
                                    Err(e) => {
                                        emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                        exit_rc = 2;
                                    }
                                }
                            }
                            Err(e) => {
                                emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                exit_rc = 2;
                            }
                        }
                        close_owned_fd(sys, p_dfd, p_owns);
                    }

                    b'2' => {
                        deferred_symlinks.push((is_abs, segs, ent, eff_uid, eff_gid));
                    }

                    b'1' => {
                        let (t_abs, t_segs) = match prepare_extract_segments(
                            &ent.linkname,
                            opts.absolute_names,
                            opts.strip_components,
                            opts.one_top_level.as_deref(),
                        ) {
                            Ok(Some(v)) => v,
                            _ => {
                                emit_stderr(sys, &format_error(program_name, None, b"invalid hardlink target"));
                                exit_rc = 2;
                                continue;
                            }
                        };
                        let Ok((src_dfd, src_owns, src_leaf)) =
                            open_extract_parent_nofollow(sys, base_dir, t_abs, &t_segs, false)
                        else {
                            emit_stderr(sys, &format_error(program_name, Some(2), &ent.linkname));
                            exit_rc = 2;
                            continue;
                        };
                        let (dst_dfd, dst_owns, dst_leaf) =
                            match open_extract_parent_nofollow(sys, base_dir, is_abs, &segs, true) {
                                Ok(v) => v,
                                Err(e) => {
                                    close_owned_fd(sys, src_dfd, src_owns);
                                    emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                    exit_rc = 2;
                                    continue;
                                }
                            };
                        if !opts.keep_old && !opts.skip_old {
                            let _ = sys.unlink_at(dst_dfd, &dst_leaf, false);
                        }
                        if let Err(e) = sys.link_at(src_dfd, &src_leaf, dst_dfd, &dst_leaf, false) {
                            if !(opts.skip_old && e == 17) {
                                emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                exit_rc = 2;
                            }
                        }
                        close_owned_fd(sys, dst_dfd, dst_owns);
                        close_owned_fd(sys, src_dfd, src_owns);
                    }

                    b'6' => {
                        let (p_dfd, p_owns, leaf) =
                            match open_extract_parent_nofollow(sys, base_dir, is_abs, &segs, true) {
                                Ok(v) => v,
                                Err(e) => {
                                    emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                    exit_rc = 2;
                                    continue;
                                }
                            };
                        if !opts.keep_old && !opts.skip_old {
                            let _ = sys.unlink_at(p_dfd, &leaf, false);
                        }
                        if let Err(e) = sys.mkfifo_at(p_dfd, &leaf, eff_mode & 0o0777) {
                            if !(opts.skip_old && e == 17) {
                                emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                exit_rc = 2;
                            }
                        }
                        close_owned_fd(sys, p_dfd, p_owns);
                    }

                    b'3' | b'4' => {
                        let (p_dfd, p_owns, leaf) =
                            match open_extract_parent_nofollow(sys, base_dir, is_abs, &segs, true) {
                                Ok(v) => v,
                                Err(e) => {
                                    emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                    exit_rc = 2;
                                    continue;
                                }
                            };
                        if !opts.keep_old && !opts.skip_old {
                            let _ = sys.unlink_at(p_dfd, &leaf, false);
                        }
                        let kind_bits = if ent.typeflag == b'3' { 0o020000 } else { 0o060000 };
                        let rdev = (u64::from(ent.devminor & 0xff)) | (u64::from(ent.devmajor & 0xfff) << 8);
                        if let Err(e) = sys.mknod_at(p_dfd, &leaf, kind_bits | (eff_mode & 0o0777), rdev) {
                            if !(opts.skip_old && e == 17) {
                                emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                exit_rc = 2;
                            }
                        }
                        close_owned_fd(sys, p_dfd, p_owns);
                    }

                    _ => {
                        let (p_dfd, p_owns, leaf) =
                            match open_extract_parent_nofollow(sys, base_dir, is_abs, &segs, true) {
                                Ok(v) => v,
                                Err(e) => {
                                    emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                    exit_rc = 2;
                                    continue;
                                }
                            };
                        let exists = sys.fstat_at(p_dfd, &leaf, false).is_ok();
                        if exists {
                            if opts.skip_old {
                                close_owned_fd(sys, p_dfd, p_owns);
                                continue;
                            }
                            if opts.keep_old {
                                close_owned_fd(sys, p_dfd, p_owns);
                                emit_stderr(sys, &format_error(program_name, Some(17), &ent.name));
                                exit_rc = 2;
                                continue;
                            }
                            let _ = sys.unlink_at(p_dfd, &leaf, false);
                        } else if opts.unlink_first {
                            let _ = sys.unlink_at(p_dfd, &leaf, false);
                        }

                        let fd = match sys.open_create_at_nofollow(p_dfd, &leaf, 0o600, true, true) {
                            Ok(fd) => fd,
                            Err(e) => {
                                close_owned_fd(sys, p_dfd, p_owns);
                                emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                exit_rc = 2;
                                continue;
                            }
                        };
                        let mut write_err = None;
                        let mut off = 0usize;
                        while off < ent.data.len() {
                            match sys.write_fd_partial(fd, &ent.data[off..]) {
                                Ok(0) => {
                                    write_err = Some(5);
                                    break;
                                }
                                Ok(n) => off += n,
                                Err(e) => {
                                    write_err = Some(e);
                                    break;
                                }
                            }
                        }
                        if write_err.is_none() {
                            let mtime = (!opts.touch_mtime).then_some(ent.mtime);
                            if let Err(e) = restore_fd_metadata(sys, fd, eff_mode, eff_uid, eff_gid, mtime) {
                                emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                                exit_rc = 2;
                            }
                        }
                        let close_res = sys.close_fd(fd);
                        if let Some(e) = write_err.or_else(|| close_res.err()) {
                            let _ = sys.unlink_at(p_dfd, &leaf, false);
                            emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                            exit_rc = 2;
                        }
                        close_owned_fd(sys, p_dfd, p_owns);
                    }
                }
            }

            // Materialize symlinks only AFTER all directories and regular files are extracted
            for (is_abs, segs, ent, uid, gid) in deferred_symlinks {
                let (p_dfd, p_owns, leaf) =
                    match open_extract_parent_nofollow(sys, base_dir, is_abs, &segs, true) {
                        Ok(v) => v,
                        Err(e) => {
                            emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                            exit_rc = 2;
                            continue;
                        }
                    };
                if sys.fstat_at(p_dfd, &leaf, false).is_ok() {
                    if opts.skip_old {
                        close_owned_fd(sys, p_dfd, p_owns);
                        continue;
                    }
                    if opts.keep_old {
                        close_owned_fd(sys, p_dfd, p_owns);
                        exit_rc = 2;
                        continue;
                    }
                    let _ = sys.unlink_at(p_dfd, &leaf, false);
                }
                let result = sys.symlink_at(&ent.linkname, p_dfd, &leaf).and_then(|()| {
                    let owner = if uid.is_some() || gid.is_some() {
                        sys.fchown_at(p_dfd, &leaf, uid, gid, false)
                    } else { Ok(()) };
                    let time = if opts.touch_mtime { Ok(()) } else {
                        sys.utimensat_at(p_dfd, &leaf, Some([(ent.mtime, 0); 2]), true)
                    };
                    owner.and(time)
                });
                if let Err(e) = result {
                    emit_stderr(sys, &format_error(program_name, Some(e), &ent.name));
                    exit_rc = 2;
                }
                close_owned_fd(sys, p_dfd, p_owns);
            }

            // Retain the last header for each normalized directory. Applying an earlier
            // restrictive mode could make that same directory impossible to reopen.
            let mut order: Vec<usize> = (0..deferred_dirs.len()).rev().collect();
            let path_key = |i: usize| (deferred_dirs[i].absolute, &deferred_dirs[i].parts);
            rustbox_core::sort_indices_by_key(&mut order, path_key);
            order.dedup_by(|a, b| path_key(*a) == path_key(*b));
            rustbox_core::sort_indices_by_key(&mut order, |i| (core::cmp::Reverse(deferred_dirs[i].parts.len()), i));
            for i in order {
                let dir = &deferred_dirs[i];
                let result = open_extract_parent_nofollow(sys, base_dir, dir.absolute, &dir.parts, false)
                    .and_then(|(parent, owned, leaf)| {
                        let opened = sys.open_dir_at(parent, &leaf, true);
                        close_owned_fd(sys, parent, owned);
                        let fd = opened?;
                        let metadata = restore_fd_metadata(sys, fd, dir.mode, dir.uid, dir.gid,
                            (!opts.touch_mtime).then_some(dir.entry.mtime));
                        metadata.and(sys.close_fd(fd))
                    });
                if let Err(e) = result {
                    emit_stderr(sys, &format_error(program_name, Some(e), &dir.entry.name));
                    exit_rc = 2;
                }
            }

            exit_rc
        }
        TarOp::None => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn tar_formats_compression_strip_components_and_symlink_escape_defense() {
        for fmt in [b"--format=gnu".as_slice(), b"--format=ustar", b"--format=pax"] {
            let mut sys = MockSys::default();
            sys.dirs.push(b"pkg".to_vec());
            sys.dirs.push(b"pkg/sub".to_vec());
            sys.dirs.push(b"dst".to_vec());
            sys.files.insert(b"pkg/sub/hello.c".to_vec(), b"int main(void) { return 0; }\n".to_vec());
            sys.symlinks.insert(b"pkg/sub/latest.c".to_vec(), b"hello.c".to_vec());

            assert_eq!(
                run_tar_applet(b"tar", &[fmt, b"--sort=name", b"-czf", b"pkg.tgz", b"pkg"], &mut sys),
                0
            );
            assert_eq!(
                run_tar_applet(
                    b"tar",
                    &[b"-xf", b"pkg.tgz", b"--strip-components=1", b"-C", b"dst"],
                    &mut sys,
                ),
                0
            );
            assert_eq!(
                sys.files.get(b"dst/sub/hello.c".as_slice()).map(Vec::as_slice),
                Some(b"int main(void) { return 0; }\n".as_slice())
            );
            assert_eq!(
                sys.symlinks.get(b"dst/sub/latest.c".as_slice()).map(Vec::as_slice),
                Some(b"hello.c".as_slice())
            );
        }

        // Pre-existing symlink directory escape MUST be blocked (`O_NOFOLLOW`)
        let mut esc = MockSys::default();
        esc.dirs.push(b"src".to_vec());
        esc.dirs.push(b"src/sub".to_vec());
        esc.files.insert(b"src/sub/pwn.txt".to_vec(), b"evil".to_vec());
        assert_eq!(
            run_tar_applet(b"tar", &[b"-cf", b"arc.tar", b"-C", b"src", b"sub"], &mut esc),
            0
        );
        esc.dirs.push(b"outside".to_vec());
        esc.dirs.push(b"extract_root".to_vec());
        esc.symlinks.insert(b"extract_root/sub".to_vec(), b"../outside".to_vec());
        assert_ne!(
            run_tar_applet(b"tar", &[b"-xf", b"arc.tar", b"-C", b"extract_root"], &mut esc),
            0
        );
        assert!(!esc.files.contains_key(b"outside/pwn.txt".as_slice()));
    }
}
