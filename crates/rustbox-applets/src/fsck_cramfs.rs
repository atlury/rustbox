// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::digest::crc32b_ieee;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_u32_or_err,
    xstrmode_bytes,
};
use rustbox_core::zlib_cramfs::{
    CRAMFS_BLK_FLAG_DIRECT_PTR, CRAMFS_BLK_FLAG_UNCOMPRESSED, CRAMFS_BLK_FLAGS,
    CRAMFS_FLAG_FSID_VERSION_2, CRAMFS_FLAG_SHIFTED_ROOT_OFFSET, CRAMFS_FLAG_SORTED_DIRS,
    CRAMFS_FLAG_WRONG_SIGNATURE, CRAMFS_MAGIC, CRAMFS_SIGNATURE, CRAMFS_SUPPORTED_FLAGS,
    CramfsInode, CramfsSuper, zlib_decompress,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const FSCK_OK: i32 = 0;
const FSCK_UNCORRECTED: i32 = 4;
const FSCK_ERROR: i32 = 8;
const FSCK_USAGE: i32 = 16;

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] <file>\n\nCheck and repair a compressed ROM filesystem.\n\nOptions:\n -a                       for compatibility only, ignored\n -v, --verbose            be more verbose\n -y                       for compatibility only, ignored\n -b, --blocksize <size>   use this blocksize, defaults to page size\n     --extract[=<dir>]    test uncompression, optionally extract into <dir>\n\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see fsck.cramfs(8).\n"
    )
    .into_bytes()
}

fn read_all_image(sys: &mut dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    let fd = sys.open_file_read(path)?;
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match sys.read_fd(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(4) => continue,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    let _ = sys.close_fd(fd);
    Ok(data)
}

fn write_file_bytes_at(
    sys: &mut dyn Sys,
    dirfd: Option<i32>,
    leaf: &[u8],
    path: &[u8],
    mode: u32,
    content: &[u8],
) -> Result<(), i32> {
    let safe_mode = mode & 0o0777;
    let fd = if let Some(dfd) = dirfd {
        sys.open_create_at_nofollow(dfd, leaf, 0o600, true, true)?
    } else {
        match sys.open_create_at_nofollow(rustbox_sys::AT_FDCWD, path, 0o600, true, true) {
            Ok(fd) => fd,
            Err(38) => {
                if sys.lstat_kind(path) == Ok(rustbox_sys::FileKind::Symlink) {
                    return Err(40);
                }
                sys.open_create_mode(path, 0o600, true, true)?
            }
            Err(e) => return Err(e),
        }
    };
    let mut off = 0;
    while off < content.len() {
        let end = (off + 8192).min(content.len());
        if let Err(e) = sys.write_fd(fd, &content[off..end]) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
        off = end;
    }
    if let Err(e) = sys.fchmod_fd(fd, safe_mode) {
        if e != 38 {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    }
    sys.close_fd(fd)
}

fn is_valid_cramfs_entry_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name != b"."
        && name != b".."
        && !name.iter().any(|&b| b == b'/' || b == 0)
}

fn join_path(base: &[u8], name: &[u8]) -> Vec<u8> {
    if base.is_empty() || base == b"." {
        return name.to_vec();
    }
    let mut out = base.to_vec();
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let specs = [
        OptSpec { long: "", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "blocksize", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
        OptSpec { long: "extract", short: Some(b'x'), arg_kind: OptArgKind::Optional, val: b'x' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return FSCK_USAGE;
        }
    };

    let mut verbose = false;
    let mut blksize = sys.page_size();
    let mut extract_dir: Option<&[u8]> = None;
    let positionals = parsed.operands;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, &format_help(prog)),
            OptEvent::Version => return emit_out(sys, prog, &format_ul_version(prog)),
            OptEvent::Option { val, arg } => match val as u8 {
                b'a' | b'y' => {}
                b'v' => verbose = true,
                b'b' => {
                    if let Some(v) = arg {
                        match parse_ul_u32_or_err(prog, v, b"invalid blocksize") {
                            Ok(n) if n > 0 => blksize = n as usize,
                            Ok(_) => {
                                emit_stderr(sys, &format_ul_warnx(prog, b"invalid blocksize"));
                                return FSCK_USAGE;
                            }
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return FSCK_USAGE;
                            }
                        }
                    }
                }
                b'x' => extract_dir = Some(arg.unwrap_or(b".")),
                b'h' => return emit_out(sys, prog, &format_help(prog)),
                b'V' => return emit_out(sys, prog, &format_ul_version(prog)),
                _ => {}
            },
        }
    }

    if positionals.is_empty() {
        let mut msg = format_ul_warnx(prog, b"bad usage");
        msg.extend_from_slice(&format_ul_try_help(prog));
        emit_stderr(sys, &msg);
        return FSCK_USAGE;
    }

    let image_path = positionals[0];
    let img = match read_all_image(sys, image_path) {
        Ok(d) => d,
        Err(e) => {
            let mut m = b"cannot open ".to_vec();
            m.extend_from_slice(image_path);
            emit_stderr(sys, &format_ul_warn(prog, &m, e));
            return FSCK_ERROR;
        }
    };

    if img.len() < 76 {
        emit_stderr(sys, &format_ul_warnx(prog, b"file length too short"));
        return FSCK_UNCORRECTED;
    }

    let (sb_off, sb) = if let Some(s0) = CramfsSuper::from_le_bytes(&img[0..76])
        && s0.magic == CRAMFS_MAGIC
    {
        (0usize, s0)
    } else if img.len() >= 512 + 76
        && let Some(s512) = CramfsSuper::from_le_bytes(&img[512..588])
        && s512.magic == CRAMFS_MAGIC
    {
        (512usize, s512)
    } else {
        emit_stderr(sys, &format_ul_warnx(prog, b"superblock magic not found"));
        return FSCK_UNCORRECTED;
    };

    if (sb.flags & !CRAMFS_SUPPORTED_FLAGS) != 0 {
        emit_stderr(sys, &format_ul_warnx(prog, b"unsupported filesystem features"));
        return FSCK_ERROR;
    }

    if sb.size as usize > img.len() - sb_off || (sb.size as usize) < 76 {
        emit_stderr(sys, &format_ul_warnx(prog, b"superblock size invalid"));
        return FSCK_UNCORRECTED;
    }

    if (sb.flags & CRAMFS_FLAG_WRONG_SIGNATURE) == 0 && &sb.signature != CRAMFS_SIGNATURE {
        emit_stderr(sys, &format_ul_warnx(prog, b"bad filesystem signature"));
        return FSCK_UNCORRECTED;
    }

    if (sb.flags & CRAMFS_FLAG_FSID_VERSION_2) != 0 {
        let mut crc_buf = img[sb_off..sb_off + sb.size as usize].to_vec();
        crc_buf[32..36].fill(0);
        if crc32b_ieee(&crc_buf) != sb.crc {
            emit_stderr(sys, &format_ul_warnx(prog, b"crc error"));
            return FSCK_UNCORRECTED;
        }
    }

    let fs_data = &img[sb_off..sb_off + sb.size as usize];
    if let Some(dir) = extract_dir {
        if dir != b"." {
            let _ = sys.mkdir(dir, 0o755);
        }
    }

    let mut out = Vec::new();
    let start_dir_off = (sb.root.offset as usize) * 4;
    if (sb.flags & CRAMFS_FLAG_SHIFTED_ROOT_OFFSET) != 0 {
        if start_dir_off >= fs_data.len() {
            emit_stderr(sys, &format_ul_warnx(prog, b"root inode offset out of range"));
            return FSCK_UNCORRECTED;
        }
    }

    let extract_root_dfd = if let Some(ed) = extract_dir {
        match sys.open_dir_at(rustbox_sys::AT_FDCWD, ed, false) {
            Ok(dfd) => Some(dfd),
            Err(38) => None,
            Err(e) => {
                emit_stderr(sys, &format_ul_warn(prog, ed, e));
                return FSCK_ERROR;
            }
        }
    } else {
        None
    };

    let res = walk_inode(
        sys,
        prog,
        fs_data,
        &sb.root,
        b"",
        b"",
        extract_dir,
        extract_root_dfd,
        blksize,
        (sb.flags & CRAMFS_FLAG_SORTED_DIRS) != 0,
        verbose,
        &mut out,
        0,
    );
    if let Some(dfd) = extract_root_dfd {
        let _ = sys.close_fd(dfd);
    }

    if let Err(code) = res {
        return code;
    }

    if !out.is_empty() {
        return emit_out(sys, prog, &out);
    }
    FSCK_OK
}

#[allow(clippy::too_many_arguments)]
fn walk_inode(
    sys: &mut dyn Sys,
    prog: &[u8],
    fs: &[u8],
    inode: &CramfsInode,
    rel_path: &[u8],
    leaf_name: &[u8],
    extract_root: Option<&[u8]>,
    parent_dfd: Option<i32>,
    blksize: usize,
    sorted_dirs: bool,
    verbose: bool,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), i32> {
    if depth > 512 {
        emit_stderr(sys, &format_ul_warnx(prog, b"directory nesting too deep"));
        return Err(FSCK_UNCORRECTED);
    }
    let ftype = inode.mode & 0o170000;
    if verbose {
        let mode_s = xstrmode_bytes(inode.mode as u32);
        let disp = if rel_path.is_empty() { b"/" as &[u8] } else { rel_path };
        let line = format!(
            "{} {:6} {}\n",
            String::from_utf8_lossy(&mode_s),
            inode.size,
            String::from_utf8_lossy(disp)
        );
        out.extend_from_slice(line.as_bytes());
    }

    match ftype {
        0o040000 => {
            let mut cur_dir_fd: Option<i32> = None;
            let mut owns_dir_fd = false;
            if let Some(root) = extract_root {
                if !rel_path.is_empty() {
                    if let Some(pfd) = parent_dfd {
                        if let Err(e) = sys.mkdir_at(pfd, leaf_name, 0o700) {
                            if e != 17 {
                                emit_stderr(sys, &format_ul_warn(prog, b"mkdir failed", e));
                                return Err(FSCK_ERROR);
                            }
                        }
                        match sys.open_dir_at(pfd, leaf_name, true) {
                            Ok(dfd) => {
                                cur_dir_fd = Some(dfd);
                                owns_dir_fd = true;
                            }
                            Err(e) => {
                                emit_stderr(sys, &format_ul_warn(prog, b"open dir failed", e));
                                return Err(FSCK_ERROR);
                            }
                        }
                    } else {
                        let target = join_path(root, rel_path);
                        if sys.lstat_kind(&target) == Ok(rustbox_sys::FileKind::Symlink) {
                            emit_stderr(sys, &format_ul_warnx(prog, b"refusing symlink directory"));
                            return Err(FSCK_ERROR);
                        }
                        let _ = sys.mkdir(&target, (inode.mode as u32) & 0o0777);
                    }
                } else {
                    cur_dir_fd = parent_dfd;
                }
            }
            let start = (inode.offset as usize) * 4;
            let end = start.saturating_add(inode.size as usize);
            if end > fs.len() {
                if owns_dir_fd {
                    if let Some(dfd) = cur_dir_fd {
                        let _ = sys.close_fd(dfd);
                    }
                }
                emit_stderr(sys, &format_ul_warnx(prog, b"directory data out of bounds"));
                return Err(FSCK_UNCORRECTED);
            }
            let mut pos = start;
            let mut prev_name: Option<Vec<u8>> = None;
            while pos < end {
                if pos + 12 > end {
                    if owns_dir_fd {
                        if let Some(dfd) = cur_dir_fd {
                            let _ = sys.close_fd(dfd);
                        }
                    }
                    emit_stderr(sys, &format_ul_warnx(prog, b"truncated child inode"));
                    return Err(FSCK_UNCORRECTED);
                }
                let child = CramfsInode::from_le_bytes(&fs[pos..pos + 12]).unwrap();
                pos += 12;
                let nlen = (child.namelen as usize) * 4;
                if pos + nlen > end || nlen == 0 {
                    if owns_dir_fd {
                        if let Some(dfd) = cur_dir_fd {
                            let _ = sys.close_fd(dfd);
                        }
                    }
                    emit_stderr(sys, &format_ul_warnx(prog, b"invalid filename length"));
                    return Err(FSCK_UNCORRECTED);
                }
                let raw_name = &fs[pos..pos + nlen];
                pos += nlen;
                let name = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| &raw_name[..p])
                    .unwrap_or(raw_name);
                if !is_valid_cramfs_entry_name(name) {
                    if owns_dir_fd {
                        if let Some(dfd) = cur_dir_fd {
                            let _ = sys.close_fd(dfd);
                        }
                    }
                    emit_stderr(sys, &format_ul_warnx(prog, b"invalid directory entry name"));
                    return Err(FSCK_UNCORRECTED);
                }
                if sorted_dirs {
                    if let Some(prev) = &prev_name {
                        if prev.as_slice() >= name {
                            if owns_dir_fd {
                                if let Some(dfd) = cur_dir_fd {
                                    let _ = sys.close_fd(dfd);
                                }
                            }
                            emit_stderr(sys, &format_ul_warnx(prog, b"unsorted directory entry"));
                            return Err(FSCK_UNCORRECTED);
                        }
                    }
                    prev_name = Some(name.to_vec());
                }
                let child_rel = join_path(rel_path, name);
                let child_res = walk_inode(
                    sys,
                    prog,
                    fs,
                    &child,
                    &child_rel,
                    name,
                    extract_root,
                    cur_dir_fd,
                    blksize,
                    sorted_dirs,
                    verbose,
                    out,
                    depth + 1,
                );
                if child_res.is_err() {
                    if owns_dir_fd {
                        if let Some(dfd) = cur_dir_fd {
                            let _ = sys.close_fd(dfd);
                        }
                    }
                    return child_res;
                }
            }
            if owns_dir_fd {
                if let Some(dfd) = cur_dir_fd {
                    let _ = sys.fchmod_fd(dfd, (inode.mode as u32) & 0o0777);
                    let _ = sys.close_fd(dfd);
                }
            }
        }
        0o100000 | 0o120000 => {
            let content = read_cramfs_file_data(prog, sys, fs, inode, blksize)?;
            if let Some(root) = extract_root {
                let target = join_path(root, rel_path);
                if ftype == 0o120000 {
                    let sr = if let Some(pfd) = parent_dfd {
                        sys.symlink_at(&content, pfd, leaf_name)
                    } else {
                        sys.symlink(&content, &target)
                    };
                    if let Err(e) = sr {
                        if e != 17 {
                            emit_stderr(sys, &format_ul_warn(prog, b"symlink failed", e));
                            return Err(FSCK_ERROR);
                        }
                    }
                } else if let Err(e) = write_file_bytes_at(
                    sys,
                    parent_dfd,
                    leaf_name,
                    &target,
                    (inode.mode as u32) & 0o0777,
                    &content,
                ) {
                    emit_stderr(sys, &format_ul_warn(prog, b"write file failed", e));
                    return Err(FSCK_ERROR);
                }
            }
        }
        0o010000 | 0o020000 | 0o060000 | 0o140000 => {
            if let Some(root) = extract_root {
                let target = join_path(root, rel_path);
                let safe_node_mode = (ftype as u32) | ((inode.mode as u32) & 0o0777);
                let mr = if let Some(pfd) = parent_dfd {
                    match sys.mknod_at(pfd, leaf_name, safe_node_mode, inode.size as u64) {
                        Err(38) => sys.mknod(&target, safe_node_mode, inode.size as u64),
                        other => other,
                    }
                } else {
                    sys.mknod(&target, safe_node_mode, inode.size as u64)
                };
                if let Err(e) = mr {
                    emit_stderr(sys, &format_ul_warn(prog, b"mknod failed", e));
                    return Err(FSCK_ERROR);
                }
            }
        }
        _ => {
            emit_stderr(sys, &format_ul_warnx(prog, b"bogus mode"));
            return Err(FSCK_UNCORRECTED);
        }
    }

    Ok(())
}

fn read_cramfs_file_data(
    prog: &[u8],
    sys: &mut dyn Sys,
    fs: &[u8],
    inode: &CramfsInode,
    blksize: usize,
) -> Result<Vec<u8>, i32> {
    if inode.size == 0 {
        return Ok(Vec::new());
    }
    let blocks = (inode.size as usize).div_ceil(blksize);
    let ptr_start = (inode.offset as usize) * 4;
    let ptr_end = ptr_start.saturating_add(blocks * 4);
    if ptr_end > fs.len() {
        emit_stderr(sys, &format_ul_warnx(prog, b"file block pointers out of bounds"));
        return Err(FSCK_UNCORRECTED);
    }
    let mut cur_off = ptr_end;
    let mut out = Vec::with_capacity(inode.size as usize);
    for bidx in 0..blocks {
        let po = ptr_start + bidx * 4;
        let word = u32::from_le_bytes([fs[po], fs[po + 1], fs[po + 2], fs[po + 3]]);
        let end_off = (word & !CRAMFS_BLK_FLAGS) as usize;
        let remaining = (inode.size as usize).saturating_sub(out.len());
        let expected_blk = remaining.min(blksize);
        if (word & CRAMFS_BLK_FLAG_DIRECT_PTR) != 0 {
            let blk_off = end_off * 4;
            if blk_off + expected_blk > fs.len() {
                emit_stderr(sys, &format_ul_warnx(prog, b"direct block out of range"));
                return Err(FSCK_UNCORRECTED);
            }
            out.extend_from_slice(&fs[blk_off..blk_off + expected_blk]);
            continue;
        }
        if end_off == cur_off {
            out.resize(out.len() + expected_blk, 0);
            continue;
        }
        if end_off < cur_off || end_off > fs.len() {
            emit_stderr(sys, &format_ul_warnx(prog, b"block offset out of range"));
            return Err(FSCK_UNCORRECTED);
        }
        let slice = &fs[cur_off..end_off];
        if (word & CRAMFS_BLK_FLAG_UNCOMPRESSED) != 0 {
            if slice.len() > blksize {
                emit_stderr(sys, &format_ul_warnx(prog, b"uncompressed block too large"));
                return Err(FSCK_UNCORRECTED);
            }
            out.extend_from_slice(slice);
        } else {
            match zlib_decompress(slice, blksize) {
                Ok(dec) => out.extend_from_slice(&dec),
                Err(()) => {
                    emit_stderr(sys, &format_ul_warnx(prog, b"decompression error"));
                    return Err(FSCK_UNCORRECTED);
                }
            }
        }
        cur_off = end_off;
    }
    out.truncate(inode.size as usize);
    Ok(out)
}
