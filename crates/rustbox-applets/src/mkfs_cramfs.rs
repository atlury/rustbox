// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::digest::crc32b_ieee;
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_u32_or_err,
};
use rustbox_core::zlib_cramfs::{
    CRAMFS_FLAG_FSID_VERSION_2, CRAMFS_FLAG_SHIFTED_ROOT_OFFSET, CRAMFS_FLAG_SORTED_DIRS,
    CRAMFS_MAGIC, CRAMFS_MAXPATHLEN, CRAMFS_SIGNATURE, CramfsInode, CramfsSuper, cramfs_align4,
    zlib_compress,
};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const MKFS_EX_OK: i32 = 0;
const MKFS_EX_ERROR: i32 = 8;
const MKFS_EX_USAGE: i32 = 16;

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] dirname outfile\n\nMake a compressed ROM file system.\n\n dirname        root of the filesystem to be compressed\n outfile        output file\n\nOptions:\n -v             be verbose\n -E             make all warnings errors (non-zero exit status)\n -b blksize     use this blocksize, must equal page size\n -e edition     set edition number (part of fsid)\n -N endian      set cramfs endianness (big|little|host), default host\n -i file        insert a file image into the filesystem\n -n name        set name of cramfs filesystem\n -p             pad by 512 bytes for boot code\n -z             make explicit holes\n -l[=<mode>]    use exclusive device lock (yes, no or nonblock)\n\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see mkfs.cramfs(8).\n"
    )
    .into_bytes()
}

struct FsEntry {
    name: Vec<u8>,
    mode: u16,
    uid: u16,
    gid: u8,
    size: u32,
    dev_or_data: Vec<u8>,
    children: Vec<FsEntry>,
}

fn read_file_bytes(sys: &mut dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    let fd = sys.open_file_read(path)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match sys.read_fd(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(4) => continue,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    let _ = sys.close_fd(fd);
    Ok(out)
}

fn scan_dir(
    sys: &mut dyn Sys,
    prog: &[u8],
    path: &[u8],
    name: Vec<u8>,
    n_files: &mut u32,
    strict_errors: bool,
) -> Result<FsEntry, i32> {
    let st = match sys.stat(path, false) {
        Ok(s) => s,
        Err(e) => {
            let mut m = b"stat of ".to_vec();
            m.extend_from_slice(path);
            m.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(prog, &m, e));
            return Err(MKFS_EX_USAGE);
        }
    };
    *n_files += 1;
    let ftype = st.mode & 0o170000;
    let mode16 = (st.mode & 0o177777) as u16;
    if strict_errors && (st.uid > u16::MAX as u32 || st.gid > u8::MAX as u32) {
        let mut m = b"uid/gid out of cramfs range: ".to_vec();
        m.extend_from_slice(path);
        emit_stderr(sys, &format_ul_warnx(prog, &m));
        return Err(MKFS_EX_ERROR);
    }
    let uid16 = st.uid as u16;
    let gid8 = st.gid as u8;

    match ftype {
        0o040000 => {
            let entries = match sys.read_dir(path) {
                Ok(v) => v,
                Err(e) => {
                    let mut m = b"cannot read directory ".to_vec();
                    m.extend_from_slice(path);
                    emit_stderr(sys, &format_ul_warn(prog, &m, e));
                    return Err(MKFS_EX_ERROR);
                }
            };
            let mut children = Vec::new();
            let mut names: Vec<Vec<u8>> = entries
                .into_iter()
                .map(|(n, _)| n)
                .filter(|n| n != b"." && n != b"..")
                .collect();
            names.sort();
            for cname in names {
                if cname.len() > CRAMFS_MAXPATHLEN {
                    if strict_errors {
                        let mut m = b"filename exceeds cramfs limit: ".to_vec();
                        m.extend_from_slice(&cname);
                        emit_stderr(sys, &format_ul_warnx(prog, &m));
                        return Err(MKFS_EX_ERROR);
                    }
                    continue;
                }
                let mut child_path = path.to_vec();
                if !child_path.ends_with(b"/") {
                    child_path.push(b'/');
                }
                child_path.extend_from_slice(&cname);
                children.push(scan_dir(sys, prog, &child_path, cname, n_files, strict_errors)?);
            }
            Ok(FsEntry {
                name,
                mode: mode16,
                uid: uid16,
                gid: gid8,
                size: 0,
                dev_or_data: Vec::new(),
                children,
            })
        }
        0o100000 => {
            let data = match read_file_bytes(sys, path) {
                Ok(d) => d,
                Err(e) => {
                    let mut m = b"cannot read ".to_vec();
                    m.extend_from_slice(path);
                    emit_stderr(sys, &format_ul_warn(prog, &m, e));
                    return Err(MKFS_EX_ERROR);
                }
            };
            if strict_errors && data.len() > 0x00ff_ffff {
                let mut m = b"file exceeds cramfs 16MiB size limit: ".to_vec();
                m.extend_from_slice(path);
                emit_stderr(sys, &format_ul_warnx(prog, &m));
                return Err(MKFS_EX_ERROR);
            }
            let sz = data.len().min(0x00ff_ffff) as u32;
            Ok(FsEntry {
                name,
                mode: mode16,
                uid: uid16,
                gid: gid8,
                size: sz,
                dev_or_data: data,
                children: Vec::new(),
            })
        }
        0o120000 => {
            let target = match sys.readlink(path) {
                Ok(t) => t,
                Err(e) => {
                    let mut m = b"readlink failed: ".to_vec();
                    m.extend_from_slice(path);
                    emit_stderr(sys, &format_ul_warn(prog, &m, e));
                    return Err(MKFS_EX_ERROR);
                }
            };
            if strict_errors && target.len() > 0x00ff_ffff {
                let mut m = b"symlink target exceeds cramfs size limit: ".to_vec();
                m.extend_from_slice(path);
                emit_stderr(sys, &format_ul_warnx(prog, &m));
                return Err(MKFS_EX_ERROR);
            }
            let sz = target.len().min(0x00ff_ffff) as u32;
            Ok(FsEntry {
                name,
                mode: mode16,
                uid: uid16,
                gid: gid8,
                size: sz,
                dev_or_data: target,
                children: Vec::new(),
            })
        }
        _ => Ok(FsEntry {
            name,
            mode: mode16,
            uid: uid16,
            gid: gid8,
            size: st.rdev as u32,
            dev_or_data: Vec::new(),
            children: Vec::new(),
        }),
    }
}

fn compute_dir_sizes(entry: &mut FsEntry) -> u32 {
    if (entry.mode as u32 & 0o170000) == 0o040000 {
        let mut total = 0u32;
        for c in &mut entry.children {
            let padded_name = cramfs_align4(c.name.len() as u32);
            total += 12 + padded_name;
            let _ = compute_dir_sizes(c);
        }
        entry.size = total;
    }
    entry.size
}

fn layout_dirs(entry: &FsEntry, img: &mut Vec<u8>) -> u32 {
    if (entry.mode as u32 & 0o170000) != 0o040000 || entry.children.is_empty() {
        return 0;
    }
    let dir_off = img.len() as u32;
    let slot_start = img.len();
    img.resize(slot_start + entry.size as usize, 0);

    let mut cur = slot_start;
    let mut child_offsets = Vec::with_capacity(entry.children.len());
    for c in &entry.children {
        let padded_name = cramfs_align4(c.name.len() as u32) as usize;
        child_offsets.push((cur, padded_name));
        cur += 12 + padded_name;
    }

    for (i, c) in entry.children.iter().enumerate() {
        let (inode_pos, padded_name) = child_offsets[i];
        let child_data_off = if (c.mode as u32 & 0o170000) == 0o040000 {
            layout_dirs(c, img)
        } else {
            0
        };
        let mut inode = CramfsInode {
            mode: c.mode,
            uid: c.uid,
            size: c.size,
            gid: c.gid,
            namelen: (padded_name / 4) as u8,
            offset: child_data_off / 4,
        };
        if (c.mode as u32 & 0o170000) != 0o040000 {
            inode.offset = 0;
        }
        img[inode_pos..inode_pos + 12].copy_from_slice(&inode.to_le_bytes());
        img[inode_pos + 12..inode_pos + 12 + c.name.len()].copy_from_slice(&c.name);
    }
    dir_off
}

fn write_file_data_recursive(
    entry: &FsEntry,
    dir_slot_pos: usize,
    img: &mut Vec<u8>,
    blksize: usize,
    holes: bool,
    blocks_count: &mut u32,
    dedup: &mut BTreeMap<(u32, usize), Vec<(u32, Vec<u8>)>>,
) {
    if (entry.mode as u32 & 0o170000) != 0o040000 || entry.children.is_empty() {
        return;
    }
    let mut pos = dir_slot_pos;
    let mut child_slots = Vec::with_capacity(entry.children.len());
    for c in &entry.children {
        let padded_name = cramfs_align4(c.name.len() as u32) as usize;
        child_slots.push(pos);
        pos += 12 + padded_name;
    }

    for (i, c) in entry.children.iter().enumerate() {
        let inode_pos = child_slots[i];
        let mut inode = CramfsInode::from_le_bytes(&img[inode_pos..inode_pos + 12]).unwrap();
        let ft = (c.mode as u32) & 0o170000;
        if ft == 0o040000 {
            if !c.children.is_empty() {
                let child_dir = (inode.offset as usize) * 4;
                write_file_data_recursive(
                    c,
                    child_dir,
                    img,
                    blksize,
                    holes,
                    blocks_count,
                    dedup,
                );
            }
        } else if (ft == 0o100000 || ft == 0o120000) && !c.dev_or_data.is_empty() {
            let key = (crc32b_ieee(&c.dev_or_data), c.dev_or_data.len());
            if let Some(bucket) = dedup.get(&key) {
                if let Some((existing_off, _)) =
                    bucket.iter().find(|(_, bytes)| bytes.as_slice() == c.dev_or_data.as_slice())
                {
                    inode.offset = *existing_off;
                    img[inode_pos..inode_pos + 12].copy_from_slice(&inode.to_le_bytes());
                    continue;
                }
            }
            while !img.len().is_multiple_of(4) {
                img.push(0);
            }
            let ptr_table_off = img.len();
            let nblocks = c.dev_or_data.len().div_ceil(blksize);
            *blocks_count += nblocks as u32;
            inode.offset = (ptr_table_off / 4) as u32;
            dedup
                .entry(key)
                .or_default()
                .push((inode.offset, c.dev_or_data.clone()));
            img[inode_pos..inode_pos + 12].copy_from_slice(&inode.to_le_bytes());
            img.resize(ptr_table_off + nblocks * 4, 0);

            for (bidx, chunk) in c.dev_or_data.chunks(blksize).enumerate() {
                if holes && chunk.iter().all(|&b| b == 0) {
                    let end_off = img.len() as u32;
                    img[ptr_table_off + bidx * 4..ptr_table_off + bidx * 4 + 4]
                        .copy_from_slice(&end_off.to_le_bytes());
                } else {
                    let comp = zlib_compress(chunk);
                    img.extend_from_slice(&comp);
                    let end_off = img.len() as u32;
                    img[ptr_table_off + bidx * 4..ptr_table_off + bidx * 4 + 4]
                        .copy_from_slice(&end_off.to_le_bytes());
                }
            }
            while !img.len().is_multiple_of(4) {
                img.push(0);
            }
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);

    if let Some(&first) = args.first() {
        if first == b"--help" {
            return emit_out(sys, prog, &format_help(prog));
        }
        if first == b"--version" {
            return emit_out(sys, prog, &format_ul_version(prog));
        }
    }

    let mut blksize = sys.page_size();
    let mut edition: u32 = 0;
    let mut fs_name = b"Compressed".to_vec();
    let mut pad_512 = false;
    let mut verbose = false;
    let mut holes = false;
    let mut strict_errors = false;
    let mut lock_mode = crate::common::DeviceLockMode::No;
    let mut image_insert: Option<&[u8]> = None;
    let mut positionals: Vec<&[u8]> = Vec::new();

    // POSIX getopt-style short option scan matching mkfs.cramfs.c ("hEb:e:N:i:n:psvzV")
    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        let a = args[i];
        if after_double_dash || !a.starts_with(b"-") || a == b"-" {
            positionals.push(a);
            i += 1;
            continue;
        }
        if a == b"--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        let mut j = 1;
        while j < a.len() {
            let opt = a[j];
            let takes_arg = matches!(opt, b'b' | b'e' | b'N' | b'i' | b'n');
            if takes_arg {
                let val = if j + 1 < a.len() {
                    &a[j + 1..]
                } else if i + 1 < args.len() {
                    i += 1;
                    args[i]
                } else {
                    let msg = format!(
                        "{}: option requires an argument -- '{}'\n",
                        String::from_utf8_lossy(prog),
                        opt as char
                    );
                    let mut m = msg.into_bytes();
                    m.extend_from_slice(&format_ul_try_help(prog));
                    emit_stderr(sys, &m);
                    return MKFS_EX_USAGE;
                };
                match opt {
                    b'b' => match parse_ul_u32_or_err(prog, val, b"invalid blocksize") {
                        Ok(b) if b > 0 => blksize = b as usize,
                        _ => {
                            emit_stderr(sys, &format_ul_warnx(prog, b"invalid blocksize"));
                            return MKFS_EX_USAGE;
                        }
                    },
                    b'e' => match parse_ul_u32_or_err(prog, val, b"invalid edition") {
                        Ok(e) => edition = e,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return MKFS_EX_USAGE;
                        }
                    },
                    b'N' => {
                        if val != b"little" && val != b"host" {
                            let msg = if val == b"big" {
                                format_ul_warnx(prog, b"big endian image creation not supported")
                            } else {
                                let mut t = b"invalid endianness given: ".to_vec();
                                t.extend_from_slice(val);
                                format_ul_warnx(prog, &t)
                            };
                            emit_stderr(sys, &msg);
                            return MKFS_EX_USAGE;
                        }
                    }
                    b'i' => image_insert = Some(val),
                    b'n' => fs_name = val.to_vec(),
                    _ => unreachable!(),
                }
                break;
            }
            match opt {
                b'h' => return emit_out(sys, prog, &format_help(prog)),
                b'V' => return emit_out(sys, prog, &format_ul_version(prog)),
                b'E' => strict_errors = true,
                b's' => {}
                b'p' => pad_512 = true,
                b'v' => verbose = true,
                b'z' => holes = true,
                b'l' => {
                    let lmode_arg = if j + 1 < a.len() && a[j + 1] == b'=' {
                        Some(&a[j + 2..])
                    } else {
                        None
                    };
                    match crate::common::parse_device_lock_mode(lmode_arg) {
                        Ok(m) => lock_mode = m,
                        Err(()) => {
                            emit_stderr(sys, &format_ul_warnx(prog, b"unsupported lock mode"));
                            return MKFS_EX_USAGE;
                        }
                    }
                    if lmode_arg.is_some() {
                        break;
                    }
                }
                _ => {
                    let msg = format!(
                        "{}: invalid option -- '{}'\n",
                        String::from_utf8_lossy(prog),
                        opt as char
                    );
                    let mut m = msg.into_bytes();
                    m.extend_from_slice(&format_ul_try_help(prog));
                    emit_stderr(sys, &m);
                    return MKFS_EX_USAGE;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if positionals.len() != 2 {
        let mut m = format_ul_warnx(prog, b"bad usage");
        m.extend_from_slice(&format_ul_try_help(prog));
        emit_stderr(sys, &m);
        return MKFS_EX_USAGE;
    }

    let dirname = positionals[0];
    let outfile = positionals[1];

    let mut total_files = 0u32;
    let mut root = match scan_dir(sys, prog, dirname, Vec::new(), &mut total_files, strict_errors) {
        Ok(r) => r,
        Err(rc) => return rc,
    };
    if (root.mode as u32 & 0o170000) != 0o040000 {
        emit_stderr(sys, &format_ul_warnx(prog, b"root must be a directory"));
        return MKFS_EX_USAGE;
    }
    compute_dir_sizes(&mut root);

    let pad_bytes = if pad_512 { 512usize } else { 0usize };
    let mut img = vec![0u8; pad_bytes + 76];
    let dir_start = layout_dirs(&root, &mut img);
    let mut inserted_len = 0usize;
    if let Some(ins) = image_insert {
        match read_file_bytes(sys, ins) {
            Ok(ins_bytes) => {
                inserted_len = ins_bytes.len();
                img.extend_from_slice(&ins_bytes);
                while !img.len().is_multiple_of(4) {
                    img.push(0);
                }
            }
            Err(e) => {
                let mut m = b"cannot read image ".to_vec();
                m.extend_from_slice(ins);
                emit_stderr(sys, &format_ul_warn(prog, &m, e));
                return MKFS_EX_ERROR;
            }
        }
    }
    let _ = inserted_len;

    let mut total_blocks = 0u32;
    let mut dedup = BTreeMap::new();
    if dir_start != 0 {
        write_file_data_recursive(
            &root,
            dir_start as usize,
            &mut img,
            blksize,
            holes,
            &mut total_blocks,
            &mut dedup,
        );
    }

    let aligned_size = ((img.len() - pad_bytes).div_ceil(blksize) * blksize).max(blksize);
    img.resize(pad_bytes + aligned_size, 0);

    let mut flags = CRAMFS_FLAG_FSID_VERSION_2 | CRAMFS_FLAG_SORTED_DIRS;
    if holes {
        flags |= 0x0000_0100;
    }
    if dir_start > pad_bytes as u32 + 76 && (dir_start - pad_bytes as u32) != 76 {
        flags |= CRAMFS_FLAG_SHIFTED_ROOT_OFFSET;
    }

    let mut name_arr = [0u8; 16];
    let ncopy = fs_name.len().min(16);
    name_arr[..ncopy].copy_from_slice(&fs_name[..ncopy]);

    let mut sb = CramfsSuper {
        magic: CRAMFS_MAGIC,
        size: aligned_size as u32,
        flags,
        future: 0,
        signature: *CRAMFS_SIGNATURE,
        crc: 0,
        edition,
        blocks: total_blocks,
        files: total_files,
        name: name_arr,
        root: CramfsInode {
            mode: root.mode,
            uid: root.uid,
            size: root.size,
            gid: root.gid,
            namelen: 0,
            offset: (dir_start.saturating_sub(pad_bytes as u32)) / 4,
        },
    };
    img[pad_bytes..pad_bytes + 76].copy_from_slice(&sb.to_le_bytes());
    let crc = crc32b_ieee(&img[pad_bytes..]);
    sb.crc = crc;
    img[pad_bytes..pad_bytes + 76].copy_from_slice(&sb.to_le_bytes());

    let umask = sys.get_umask();
    let fd = match sys.open_create_mode(outfile, 0o666 & !umask, true, false) {
        Ok(fd) => fd,
        Err(e) => {
            let mut m = b"cannot open ".to_vec();
            m.extend_from_slice(outfile);
            emit_stderr(sys, &format_ul_warn(prog, &m, e));
            return MKFS_EX_ERROR;
        }
    };
    if let Err(e) = crate::common::apply_device_lock(sys, fd, lock_mode) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(prog, b"failed to lock output file", e));
        return MKFS_EX_ERROR;
    }
    let mut off = 0;
    while off < img.len() {
        let end = (off + 8192).min(img.len());
        if let Err(e) = sys.write_fd(fd, &img[off..end]) {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warn(prog, b"write failed", e));
            return MKFS_EX_ERROR;
        }
        off = end;
    }
    if let Err(e) = sys.fsync_fd(fd, false) {
        if e != 22 && e != 38 {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warn(prog, b"fsync failed", e));
            return MKFS_EX_ERROR;
        }
    }
    if let Err(e) = sys.close_fd(fd) {
        emit_stderr(sys, &format_ul_warn(prog, b"write failed", e));
        return MKFS_EX_ERROR;
    }

    if verbose {
        let msg = format!(
            "Everything: {} kilobytes\nSuper block: 76 bytes\nCRC: {:x}\n",
            aligned_size / 1024,
            crc
        );
        let _ = emit_out(sys, prog, msg.as_bytes());
    }

    MKFS_EX_OK
}
