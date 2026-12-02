// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::archive_net_awk::ustar_pad_blocks;
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{FileStat, Sys};

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};
use crate::wave28_catalog::{TAR_HELP_LEN, TAR_HELP_ZLIB, TAR_USAGE, TAR_VERSION};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TarOp {
    None,
    Create,
    List,
    Extract,
    TestLabel,
    Conflict,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TarFormat {
    Gnu,
    Ustar,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompressKind {
    None,
    Gzip,
    Xz,
    Zstd,
}

struct TarOpts<'a> {
    op: TarOp,
    verbose: bool,
    archive: Option<&'a [u8]>,
    ch_dir: Option<&'a [u8]>,
    format: TarFormat,
    sort_name: bool,
    owner: Option<u32>,
    group: Option<u32>,
    numeric_owner: bool,
    mtime: Option<i64>,
    compress: CompressKind,
    operands: Vec<(&'a [u8], Option<&'a [u8]>)>,
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let mut v = val;
    for i in (0..width).rev() {
        dst[i] = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    dst[width] = 0;
}

fn parse_octal(src: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in src {
        if b == 0 || b == b' ' {
            if v > 0 {
                break;
            }
            continue;
        }
        if matches!(b, b'0'..=b'7') {
            v = (v << 3) | (b - b'0') as u64;
        } else {
            break;
        }
    }
    v
}

fn cstr(src: &[u8]) -> &[u8] {
    let len = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    &src[..len]
}

fn lookup_name(etc_bytes: &[u8], id: u32) -> Option<Vec<u8>> {
    for line in etc_bytes.split(|&b| b == b'\n') {
        let mut fields = line.split(|&b| b == b':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let id_s = fields.next()?;
        if core::str::from_utf8(id_s).ok().and_then(|s| s.parse::<u32>().ok()) == Some(id) {
            return Some(name.to_vec());
        }
    }
    None
}

fn join_path(dir: &[u8], child: &[u8]) -> Vec<u8> {
    if dir.is_empty() || dir == b"." && child == b"." {
        return child.to_vec();
    }
    let mut out = dir.to_vec();
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(child);
    out
}

fn collect_tree(
    sys: &dyn Sys,
    fs_root: &[u8],
    arch_prefix: &[u8],
    sort_name: bool,
    out: &mut Vec<(Vec<u8>, Vec<u8>, FileStat)>,
) -> Result<(), i32> {
    let st = sys.stat(fs_root, false)?;
    let is_dir = (st.mode & 0o170000) == 0o040000;
    let mut aname = arch_prefix.to_vec();
    if is_dir && !aname.ends_with(b"/") {
        aname.push(b'/');
    }
    out.push((fs_root.to_vec(), aname, st));
    if is_dir {
        let mut entries = sys.read_dir(fs_root)?;
        if sort_name {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        for (child, _) in entries {
            let child_fs = join_path(fs_root, &child);
            let child_arch = if arch_prefix.ends_with(b"/") {
                let mut v = arch_prefix.to_vec();
                v.extend_from_slice(&child);
                v
            } else {
                join_path(arch_prefix, &child)
            };
            collect_tree(sys, &child_fs, &child_arch, sort_name, out)?;
        }
    }
    Ok(())
}

fn format_mode_chars(mode: u32, typeflag: u8) -> [u8; 10] {
    let mut m = [b'-'; 10];
    m[0] = match typeflag {
        b'1' => b'h',
        b'2' => b'l',
        b'3' => b'c',
        b'4' => b'b',
        b'5' => b'd',
        b'6' => b'p',
        _ => b'-',
    };
    let bits = [
        (0o400, b'r'),
        (0o200, b'w'),
        (0o100, b'x'),
        (0o040, b'r'),
        (0o020, b'w'),
        (0o010, b'x'),
        (0o004, b'r'),
        (0o002, b'w'),
        (0o001, b'x'),
    ];
    for (idx, &(mask, ch)) in bits.iter().enumerate() {
        if (mode & mask) != 0 {
            m[idx + 1] = ch;
        }
    }
    if (mode & 0o4000) != 0 {
        m[3] = if (mode & 0o100) != 0 { b's' } else { b'S' };
    }
    if (mode & 0o2000) != 0 {
        m[6] = if (mode & 0o010) != 0 { b's' } else { b'S' };
    }
    if (mode & 0o1000) != 0 {
        m[9] = if (mode & 0o001) != 0 { b't' } else { b'T' };
    }
    m
}

fn create_archive(sys: &mut dyn Sys, opts: &TarOpts<'_>) -> Result<Vec<u8>, (i32, Vec<u8>)> {
    let passwd = if opts.numeric_owner {
        Vec::new()
    } else {
        sys.read_file(b"/etc/passwd").unwrap_or_default()
    };
    let group_db = if opts.numeric_owner {
        Vec::new()
    } else {
        sys.read_file(b"/etc/group").unwrap_or_default()
    };

    let mut collected = Vec::new();
    for &(op, cwd_opt) in &opts.operands {
        let fs_path = match cwd_opt {
            Some(c) if !op.starts_with(b"/") => join_path(c, op),
            _ => op.to_vec(),
        };
        let arch_name = op.to_vec();
        if collect_tree(sys, &fs_path, &arch_name, opts.sort_name, &mut collected).is_err() {
            return Err((2, format_cannot_open(op)));
        }
    }

    let mut hardlinks: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
    let mut archive = Vec::new();

    for (fs_path, aname, st) in collected {
        let mut hdr = [0u8; 512];
        let fmt_kind = st.mode & 0o170000;
        let is_dir = fmt_kind == 0o040000;
        let is_sym = fmt_kind == 0o120000;

        let mut typeflag = if is_dir {
            b'5'
        } else if is_sym {
            b'2'
        } else {
            b'0'
        };
        let mut linkname = Vec::new();
        let mut file_data = Vec::new();

        if is_sym {
            linkname = sys.readlink(&fs_path).unwrap_or_default();
        } else if !is_dir {
            if st.nlink > 1 {
                if let Some(first) = hardlinks.get(&(st.dev, st.ino)) {
                    typeflag = b'1';
                    linkname = first.clone();
                } else {
                    hardlinks.insert((st.dev, st.ino), aname.clone());
                    file_data = sys.read_file(&fs_path).unwrap_or_default();
                }
            } else {
                file_data = sys.read_file(&fs_path).unwrap_or_default();
            }
        }

        let name_len = aname.len().min(100);
        hdr[..name_len].copy_from_slice(&aname[..name_len]);

        let perm = if is_sym { 0o777 } else { st.mode & 0o7777 };
        write_octal(&mut hdr[100..108], perm as u64);
        let uid = opts.owner.unwrap_or(st.uid);
        let gid = opts.group.unwrap_or(st.gid);
        write_octal(&mut hdr[108..116], uid as u64);
        write_octal(&mut hdr[116..124], gid as u64);
        write_octal(&mut hdr[124..136], file_data.len() as u64);
        let mtime = opts.mtime.unwrap_or(st.mtime_sec).max(0) as u64;
        write_octal(&mut hdr[136..148], mtime);

        hdr[156] = typeflag;
        let l_len = linkname.len().min(100);
        hdr[157..157 + l_len].copy_from_slice(&linkname[..l_len]);

        match opts.format {
            TarFormat::Ustar => {
                hdr[257..263].copy_from_slice(b"ustar\0");
                hdr[263..265].copy_from_slice(b"00");
            }
            TarFormat::Gnu => {
                hdr[257..265].copy_from_slice(b"ustar  \0");
            }
        }

        if !opts.numeric_owner {
            if let Some(un) = lookup_name(&passwd, uid) {
                let n = un.len().min(31);
                hdr[265..265 + n].copy_from_slice(&un[..n]);
            }
            if let Some(gn) = lookup_name(&group_db, gid) {
                let n = gn.len().min(31);
                hdr[297..297 + n].copy_from_slice(&gn[..n]);
            }
        }

        hdr[148..156].fill(b' ');
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());

        archive.extend_from_slice(&hdr);
        if !file_data.is_empty() {
            archive.extend_from_slice(&file_data);
            let padded = ustar_pad_blocks(file_data.len());
            if padded > file_data.len() {
                archive.resize(archive.len() + (padded - file_data.len()), 0);
            }
        }
    }

    archive.resize(archive.len() + 1024, 0);
    let rec_rem = archive.len() % 10240;
    if rec_rem != 0 {
        archive.resize(archive.len() + (10240 - rec_rem), 0);
    }
    Ok(archive)
}

fn format_cannot_open(path: &[u8]) -> Vec<u8> {
    path.to_vec()
}

fn maybe_decompress(_sys: &mut dyn Sys, raw: Vec<u8>) -> Result<Vec<u8>, i32> {
    if raw.starts_with(b"\x1f\x8b") {
        crate::gzip_cmd::gzip_decompress_bytes(&raw).map_err(|_| 2)
    } else if raw.starts_with(b"\xfd7zXZ\0") {
        crate::xz_cmd::xz_decompress_bytes(&raw).map_err(|_| 2)
    } else if raw.starts_with(b"\x28\xb5\x2f\xfd") {
        crate::zstd_cmd::zstd_decompress_bytes(&raw).map_err(|_| 2)
    } else {
        Ok(raw)
    }
}

fn read_archive_entries(data: &[u8]) -> Vec<(Vec<u8>, u32, u32, u32, u64, i64, u8, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut off = 0usize;
    let mut entries = Vec::new();
    let mut long_name: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;

    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        off += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = hdr[156];
        let mut name = cstr(&hdr[0..100]).to_vec();
        let pfx = cstr(&hdr[345..500]);
        if !pfx.is_empty() && typeflag != b'L' && typeflag != b'K' {
            let mut full = pfx.to_vec();
            full.push(b'/');
            full.extend_from_slice(&name);
            name = full;
        }
        let mode = parse_octal(&hdr[100..108]) as u32;
        let uid = parse_octal(&hdr[108..116]) as u32;
        let gid = parse_octal(&hdr[116..124]) as u32;
        let size = parse_octal(&hdr[124..136]);
        let mtime = parse_octal(&hdr[136..148]) as i64;
        let linkname = cstr(&hdr[157..257]).to_vec();
        let uname = cstr(&hdr[265..297]).to_vec();
        let gname = cstr(&hdr[297..329]).to_vec();

        let padded = ustar_pad_blocks(size as usize);
        let payload = if off + (size as usize) <= data.len() {
            data[off..off + (size as usize)].to_vec()
        } else {
            Vec::new()
        };
        off = off.saturating_add(padded);

        if typeflag == b'L' {
            long_name = Some(cstr(&payload).to_vec());
            continue;
        }
        if typeflag == b'K' {
            long_link = Some(cstr(&payload).to_vec());
            continue;
        }
        let final_name = long_name.take().unwrap_or(name);
        let final_link = long_link.take().unwrap_or(linkname);
        entries.push((final_name, mode, uid, gid, size, mtime, typeflag, final_link, uname, gname, payload));
    }
    entries
}

fn make_parent_dirs(sys: &mut dyn Sys, path: &[u8]) {
    let mut cur = Vec::new();
    for (idx, part) in path.split(|&b| b == b'/').enumerate() {
        if idx > 0 {
            cur.push(b'/');
        }
        cur.extend_from_slice(part);
        if !cur.is_empty() && cur != b"." {
            let _ = sys.mkdir(&cur, 0o755);
        }
    }
}

pub fn run_tar(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"tar");
    let mut opts = TarOpts {
        op: TarOp::None,
        verbose: false,
        archive: None,
        ch_dir: None,
        format: TarFormat::Gnu,
        sort_name: false,
        owner: None,
        group: None,
        numeric_owner: false,
        mtime: None,
        compress: CompressKind::None,
        operands: Vec::new(),
    };

    let set_op = |cur: &mut TarOp, new_op: TarOp| {
        if *cur != TarOp::None && *cur != new_op {
            *cur = TarOp::Conflict;
        } else {
            *cur = new_op;
        }
    };

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--help" {
            if let Ok(text) = zlib_decompress(TAR_HELP_ZLIB, TAR_HELP_LEN) {
                if let Err(c) = write_stdout_checked(sys, prog, &text, 2) {
                    return c;
                }
            }
            return finish_stdout(sys, prog, 0, 2);
        }
        if a == b"--usage" {
            if let Err(c) = write_stdout_checked(sys, prog, TAR_USAGE, 2) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 2);
        }
        if a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, TAR_VERSION, 2) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 2);
        }
        if a == b"--create" {
            set_op(&mut opts.op, TarOp::Create);
        } else if a == b"--list" {
            set_op(&mut opts.op, TarOp::List);
        } else if a == b"--extract" || a == b"--get" {
            set_op(&mut opts.op, TarOp::Extract);
        } else if a == b"--test-label" {
            set_op(&mut opts.op, TarOp::TestLabel);
        } else if a == b"--delete" {
            set_op(&mut opts.op, TarOp::Conflict);
        } else if a == b"--verbose" {
            opts.verbose = true;
        } else if a == b"--numeric-owner" {
            opts.numeric_owner = true;
        } else if a == b"--gzip" || a == b"--gunzip" || a == b"--ungzip" {
            opts.compress = CompressKind::Gzip;
        } else if a == b"--xz" {
            opts.compress = CompressKind::Xz;
        } else if a == b"--zstd" {
            opts.compress = CompressKind::Zstd;
        } else if let Some(rest) = a.strip_prefix(b"--format=") {
            if rest == b"ustar" {
                opts.format = TarFormat::Ustar;
            } else {
                opts.format = TarFormat::Gnu;
            }
        } else if let Some(rest) = a.strip_prefix(b"--sort=") {
            if rest == b"name" {
                opts.sort_name = true;
            }
        } else if let Some(rest) = a.strip_prefix(b"--owner=") {
            opts.owner = core::str::from_utf8(rest).ok().and_then(|s| s.parse().ok());
        } else if let Some(rest) = a.strip_prefix(b"--group=") {
            opts.group = core::str::from_utf8(rest).ok().and_then(|s| s.parse().ok());
        } else if let Some(rest) = a.strip_prefix(b"--mtime=@") {
            opts.mtime = core::str::from_utf8(rest).ok().and_then(|s| s.parse().ok());
        } else if let Some(rest) = a.strip_prefix(b"--file=") {
            opts.archive = Some(rest);
        } else if let Some(rest) = a.strip_prefix(b"--directory=") {
            opts.ch_dir = Some(rest);
        } else if a.starts_with(b"-") && a.len() > 1 && !a.starts_with(b"--") {
            let mut j = 1usize;
            while j < a.len() {
                match a[j] {
                    b'c' => set_op(&mut opts.op, TarOp::Create),
                    b't' => set_op(&mut opts.op, TarOp::List),
                    b'x' => set_op(&mut opts.op, TarOp::Extract),
                    b'A' | b'd' | b'r' | b'u' => set_op(&mut opts.op, TarOp::Conflict),
                    b'v' => opts.verbose = true,
                    b'z' => opts.compress = CompressKind::Gzip,
                    b'J' => opts.compress = CompressKind::Xz,
                    b'f' => {
                        if j + 1 < a.len() {
                            opts.archive = Some(&a[j + 1..]);
                        } else if i + 1 < args.len() {
                            i += 1;
                            opts.archive = Some(args[i]);
                        }
                        break;
                    }
                    b'C' => {
                        if j + 1 < a.len() {
                            opts.ch_dir = Some(&a[j + 1..]);
                        } else if i + 1 < args.len() {
                            i += 1;
                            opts.ch_dir = Some(args[i]);
                        }
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
        } else {
            opts.operands.push((a, opts.ch_dir));
        }
        i += 1;
    }

    if opts.op == TarOp::Conflict {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(
            b": You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' option\nTry '",
        );
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b" --help' or '");
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b" --usage' for more information.\n");
        emit_stderr(sys, &msg);
        return 2;
    }

    match opts.op {
        TarOp::Create => {
            let archive_bytes = match create_archive(sys, &opts) {
                Ok(b) => b,
                Err((code, path)) => {
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(&path);
                    msg.extend_from_slice(b": Cannot stat: No such file or directory\n");
                    emit_stderr(sys, &msg);
                    return code;
                }
            };
            let to_stdout = matches!(opts.archive, None | Some(b"-"));
            match opts.compress {
                CompressKind::None => {
                    if to_stdout {
                        if let Err(c) = write_stdout_checked(sys, prog, &archive_bytes, 2) {
                            return c;
                        }
                    } else if let Some(out_file) = opts.archive {
                        let Ok(fd) = sys.open_create_mode(out_file, 0o666, true, false) else {
                            return 2;
                        };
                        let mut off = 0usize;
                        while off < archive_bytes.len() {
                            let n = (archive_bytes.len() - off).min(65536);
                            let _ = sys.write_fd(fd, &archive_bytes[off..off + n]);
                            off += n;
                        }
                        let _ = sys.close_fd(fd);
                    }
                }
                kind => {
                    let compressed = match kind {
                        CompressKind::Gzip => crate::gzip_cmd::gzip_compress_bytes(&archive_bytes, 6),
                        CompressKind::Xz => match crate::xz_cmd::xz_compress_bytes(&archive_bytes, 6) {
                            Ok(b) => b,
                            Err(_) => return 2,
                        },
                        CompressKind::Zstd => match crate::zstd_cmd::zstd_compress_bytes(&archive_bytes, 3) {
                            Ok(b) => b,
                            Err(_) => return 2,
                        },
                        CompressKind::None => unreachable!(),
                    };
                    if to_stdout {
                        if sys.write_stdout(&compressed).is_err() {
                            return 2;
                        }
                    } else if let Some(out_file) = opts.archive {
                        let Ok(fd) = sys.open_truncate_target(out_file, false) else {
                            return 2;
                        };
                        let ok = sys.write_fd(fd, &compressed).is_ok();
                        let _ = sys.close_fd(fd);
                        if !ok {
                            return 2;
                        }
                    }
                }
            }
            finish_stdout(sys, prog, 0, 2)
        }
        TarOp::List | TarOp::Extract | TarOp::TestLabel => {
            let from_stdin = matches!(opts.archive, None | Some(b"-"));
            let raw = match opts.archive {
                None | Some(b"-") => match read_all_stdin(sys) {
                    Ok(d) => d,
                    Err(_) => return 2,
                },
                Some(path) => match sys.read_file(path) {
                    Ok(d) => d,
                    Err(_) => {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": ");
                        msg.extend_from_slice(path);
                        msg.extend_from_slice(b": Cannot open: No such file or directory\n");
                        msg.extend_from_slice(prog);
                        msg.extend_from_slice(b": Error is not recoverable: exiting now\n");
                        emit_stderr(sys, &msg);
                        return 2;
                    }
                },
            };
            if from_stdin && opts.compress == CompressKind::None {
                let opt_hint: Option<&[u8]> = if raw.starts_with(b"\x1f\x8b") {
                    Some(b"-z")
                } else if raw.starts_with(b"\xfd7zXZ\0") {
                    Some(b"-J")
                } else if raw.starts_with(b"\x28\xb5\x2f\xfd") {
                    Some(b"--zstd")
                } else {
                    None
                };
                if let Some(opt) = opt_hint {
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": Archive is compressed. Use ");
                    msg.extend_from_slice(opt);
                    msg.extend_from_slice(b" option\n");
                    msg.extend_from_slice(prog);
                    msg.extend_from_slice(b": Error is not recoverable: exiting now\n");
                    emit_stderr(sys, &msg);
                    return 2;
                }
            }
            let data = match maybe_decompress(sys, raw) {
                Ok(d) => d,
                Err(c) => return c,
            };
            let entries = read_archive_entries(&data);
            if opts.op == TarOp::TestLabel {
                for (name, _, _, _, _, _, tf, _, _, _, _) in &entries {
                    if *tf == b'V' {
                        let mut out = name.clone();
                        out.push(b'\n');
                        if let Err(c) = write_stdout_checked(sys, prog, &out, 2) {
                            return c;
                        }
                        if opts.operands.iter().any(|&(op, _)| op != name.as_slice()) {
                            return 1;
                        }
                    }
                }
                return finish_stdout(sys, prog, 0, 2);
            }
            if opts.op == TarOp::List {
                let mut out = Vec::new();
                for (name, mode, uid, gid, size, mtime, tf, linkname, uname, gname, _) in &entries {
                    if opts.verbose {
                        let perms = format_mode_chars(*mode, *tf);
                        let owner = if opts.numeric_owner || uname.is_empty() {
                            let gs = if gname.is_empty() || opts.numeric_owner {
                                format!("{gid}")
                            } else {
                                alloc::string::String::from_utf8_lossy(gname).into_owned()
                            };
                            format!("{uid}/{gs}")
                        } else {
                            let us = alloc::string::String::from_utf8_lossy(uname);
                            let gs = alloc::string::String::from_utf8_lossy(gname);
                            format!("{us}/{gs}")
                        };
                        let sz_str = format!("{size}");
                        let total_width = 19usize;
                        let pad = total_width.saturating_sub(owner.len() + sz_str.len()).max(1);
                        let (y, m, d, hh, mm, _) = unix_to_ymd_hms_utc(*mtime);
                        out.extend_from_slice(&perms);
                        out.push(b' ');
                        out.extend_from_slice(owner.as_bytes());
                        for _ in 0..pad {
                            out.push(b' ');
                        }
                        out.extend_from_slice(sz_str.as_bytes());
                        out.extend_from_slice(
                            format!(" {y:04}-{m:02}-{d:02} {hh:02}:{mm:02} ").as_bytes(),
                        );
                        out.extend_from_slice(name);
                        if *tf == b'2' {
                            out.extend_from_slice(b" -> ");
                            out.extend_from_slice(linkname);
                        } else if *tf == b'1' {
                            out.extend_from_slice(b" link to ");
                            out.extend_from_slice(linkname);
                        }
                        out.push(b'\n');
                    } else {
                        out.extend_from_slice(name);
                        out.push(b'\n');
                    }
                }
                if !out.is_empty() {
                    if let Err(c) = write_stdout_checked(sys, prog, &out, 2) {
                        return c;
                    }
                }
                return finish_stdout(sys, prog, 0, 2);
            }

            // Extract
            let dest_root = opts.ch_dir.unwrap_or(b".");
            let mut deferred_dirs: Vec<(Vec<u8>, u32, i64)> = Vec::new();
            for (name, mode, _uid, _gid, _size, mtime, tf, linkname, _, _, payload) in entries {
                let rel = name.trim_ascii_end();
                let clean_rel = rel.strip_prefix(b"./").unwrap_or(rel);
                if clean_rel == b"." || clean_rel.is_empty() {
                    deferred_dirs.push((dest_root.to_vec(), mode & 0o777, mtime));
                    continue;
                }
                let target = join_path(dest_root, clean_rel.strip_suffix(b"/").unwrap_or(clean_rel));
                if tf == b'5' {
                    make_parent_dirs(sys, &target);
                    deferred_dirs.push((target, mode & 0o777, mtime));
                } else if tf == b'2' {
                    if let Some(sl) = target.iter().rposition(|&b| b == b'/') {
                        make_parent_dirs(sys, &target[..sl]);
                    }
                    let _ = sys.unlink(&target);
                    let _ = sys.symlink(&linkname, &target);
                } else if tf == b'1' {
                    if let Some(sl) = target.iter().rposition(|&b| b == b'/') {
                        make_parent_dirs(sys, &target[..sl]);
                    }
                    let clean_link = linkname.strip_prefix(b"./").unwrap_or(&linkname);
                    let src_target = join_path(dest_root, clean_link);
                    let _ = sys.unlink(&target);
                    let _ = sys.linkat_follow(&src_target, &target, false);
                } else {
                    if let Some(sl) = target.iter().rposition(|&b| b == b'/') {
                        make_parent_dirs(sys, &target[..sl]);
                    }
                    let _ = sys.unlink(&target);
                    if let Ok(fd) = sys.open_create_mode(&target, mode & 0o777, true, false) {
                        let mut off = 0usize;
                        while off < payload.len() {
                            let n = (payload.len() - off).min(65536);
                            let _ = sys.write_fd(fd, &payload[off..off + n]);
                            off += n;
                        }
                        let _ = sys.fchmod_fd(fd, mode & 0o777);
                        let _ = sys.close_fd(fd);
                        let _ = sys.utimensat_path(
                            None,
                            Some(&target),
                            Some([(mtime, 0), (mtime, 0)]),
                            false,
                        );
                    }
                }
            }
            for (dpath, mode, mtime) in deferred_dirs.into_iter().rev() {
                let _ = sys.chmod_path(&dpath, mode);
                let _ = sys.utimensat_path(None, Some(&dpath), Some([(mtime, 0), (mtime, 0)]), false);
            }
            0
        }
        TarOp::None => 2,
        TarOp::Conflict => 2,
    }
}

fn read_stdin_line(sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut buf = [0u8; 1];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => {
                if line.is_empty() {
                    return None;
                }
                return Some(line);
            }
            Ok(_) => {
                if buf[0] == b'\n' {
                    return Some(line);
                }
                line.push(buf[0]);
            }
            Err(_) => return None,
        }
    }
}

pub fn run_rmt(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"rmt");
    const RMT_HELP: &[u8] = b"Usage: rmt [OPTION...]\nManipulate a tape drive, accepting commands from a remote process\n\n      --debug-file=FILE      set debug output file name\n  -d, --debug=NUMBER         set debug level\n  -?, --help                 give this help list\n      --usage                give a short usage message\n  -V, --version              print program version\n\nMandatory or optional arguments to long options are also mandatory or optional\nfor any corresponding short options.\n\nReport bugs to <bug-tar@gnu.org>.\n";
    const RMT_VERSION: &[u8] = b"rmt (GNU tar) 1.35\nCopyright (C) 2023 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Sergey Poznyakoff.\n";
    for &a in args.iter().skip(1) {
        if a == b"--" {
            break;
        }
        if a == b"--help" || a == b"-?" {
            if let Err(c) = write_stdout_checked(sys, prog, RMT_HELP, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"--version" || a == b"-V" {
            if let Err(c) = write_stdout_checked(sys, prog, RMT_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
    }
    let mut cur_fd: Option<i32> = None;
    while let Some(line) = read_stdin_line(sys) {
        if line.is_empty() {
            continue;
        }
        match line[0] {
            b'O' => {
                let dev = &line[1..];
                let _mode_line = read_stdin_line(sys);
                if let Some(fd) = cur_fd.take() {
                    let _ = sys.close_fd(fd);
                }
                match sys.open_file_read(dev) {
                    Ok(fd) => {
                        cur_fd = Some(fd);
                        let _ = write_stdout_checked(sys, prog, b"A0\n", 1);
                    }
                    Err(e) => {
                        let _ = write_stdout_checked(
                            sys,
                            prog,
                            format!("E{e}\nNo such file or directory\n").as_bytes(),
                            1,
                        );
                    }
                }
            }
            b'C' => {
                let _dev = &line[1..];
                if let Some(fd) = cur_fd.take() {
                    let _ = sys.close_fd(fd);
                }
                let _ = write_stdout_checked(sys, prog, b"A0\n", 1);
            }
            b'L' => {
                let whence: i32 = core::str::from_utf8(&line[1..]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                let off_line = read_stdin_line(sys).unwrap_or_default();
                let off: i64 = core::str::from_utf8(&off_line).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                if let Some(fd) = cur_fd {
                    match sys.lseek_whence(fd, off, whence) {
                        Ok(pos) => {
                            let _ = write_stdout_checked(sys, prog, format!("A{pos}\n").as_bytes(), 1);
                        }
                        Err(e) => {
                            let _ = write_stdout_checked(sys, prog, format!("E{e}\nInvalid argument\n").as_bytes(), 1);
                        }
                    }
                } else {
                    let _ = write_stdout_checked(sys, prog, b"E9\nBad file descriptor\n", 1);
                }
            }
            b'R' => {
                let count: usize = core::str::from_utf8(&line[1..]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                if let Some(fd) = cur_fd {
                    let mut buf = vec![0u8; count];
                    match sys.read_fd(fd, &mut buf) {
                        Ok(n) => {
                            let _ = write_stdout_checked(sys, prog, format!("A{n}\n").as_bytes(), 1);
                            let _ = write_stdout_checked(sys, prog, &buf[..n], 1);
                        }
                        Err(e) => {
                            let _ = write_stdout_checked(sys, prog, format!("E{e}\nInput/output error\n").as_bytes(), 1);
                        }
                    }
                } else {
                    let _ = write_stdout_checked(sys, prog, b"E9\nBad file descriptor\n", 1);
                }
            }
            b'S' => {
                if cur_fd.is_some() {
                    let mut st = [0u8; 48];
                    st[0..8].copy_from_slice(&0i64.to_ne_bytes());
                    let _ = write_stdout_checked(sys, prog, b"A48\n", 1);
                    let _ = write_stdout_checked(sys, prog, &st, 1);
                } else {
                    let _ = write_stdout_checked(sys, prog, b"E9\nBad file descriptor\n", 1);
                }
            }
            _ => {
                let _ = write_stdout_checked(sys, prog, b"E22\nGarbage command\n", 1);
                if let Some(fd) = cur_fd.take() {
                    let _ = sys.close_fd(fd);
                }
                return 1;
            }
        }
    }
    if let Some(fd) = cur_fd.take() {
        let _ = sys.close_fd(fd);
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_tar_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_tar(sys, &argv)
}

pub fn run_rmt_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_rmt(sys, &argv)
}
