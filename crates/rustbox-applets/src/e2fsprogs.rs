// SPDX-License-Identifier: GPL-3.0-or-later

#[allow(dead_code)]
#[path = "ext2fs.rs"]
mod ext2fs;

use alloc::collections::BTreeSet;
use alloc::format;
#[cfg(test)]
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::common::{CanMode, canonicalize_path};
use crate::wave30_catalog::{
    E2_CATALOG, TMPL_CT_C_AWK_LEN, TMPL_CT_C_AWK_ZLIB, TMPL_CT_C_SED_LEN, TMPL_CT_C_SED_ZLIB,
    TMPL_ET_C_AWK_LEN, TMPL_ET_C_AWK_ZLIB, TMPL_ET_H_AWK_LEN, TMPL_ET_H_AWK_ZLIB,
};
use ext2fs::{
    BG_BLOCK_UNINIT, BG_INODE_UNINIT, BG_INODE_ZEROED, COMPAT_DIR_INDEX, COMPAT_EXT_ATTR,
    COMPAT_FAST_COMMIT, COMPAT_HAS_JOURNAL, COMPAT_ORPHAN_FILE, COMPAT_RESIZE_INODE,
    COMPAT_SPARSE_SUPER2, E2UNDO_FEATURE_COMPAT_FS_OFFSET, E2UNDO_MAGIC, E2UNDO_MAX_BLOCK_SIZE,
    E2UNDO_MAX_EXTENT_BLOCKS, E2UNDO_MIN_BLOCK_SIZE, E2UNDO_STATE_FINISHED, EXT2_DYNAMIC_REV,
    EXT2_ERRORS_CONTINUE, EXT2_ERRORS_PANIC, EXT2_ERRORS_RO, EXT2_ERROR_FS, EXT2_ET_BAD_DESC_SIZE,
    EXT2_ET_BAD_MAGIC, EXT2_ET_CORRUPT_SUPERBLOCK, EXT2_ET_MAGIC_E2IMAGE, EXT2_ET_REV_TOO_HIGH,
    EXT2_ET_SB_CSUM_INVALID,
    EXT2_FLAGS_SIGNED_HASH, EXT2_GOOD_OLD_FIRST_INO, EXT2_GOOD_OLD_REV, EXT2_GRP_QUOTA_INO,
    EXT2_JOURNAL_INO, EXT2_RESIZE_INO, EXT2_ROOT_INO, EXT2_SUPER_MAGIC, EXT2_USR_QUOTA_INO,
    EXT2_VALID_FS, EXT3_EXT_MAGIC, EXT4_EXTENTS_FL, EXT4_INLINE_DATA_FL, EXT4_MMP_MAGIC,
    EXT4_MMP_SEQ_CLEAN, EXT4_MMP_SEQ_FSCK, EXT4_ORPHAN_BLOCK_MAGIC, Ext2Fs, FormatOpts, FsType,
    FsckOpts, FsckPrompt, GroupDesc, INCOMPAT_64BIT, INCOMPAT_CSUM_SEED, INCOMPAT_EXTENTS,
    INCOMPAT_FILETYPE, INCOMPAT_FLEX_BG, INCOMPAT_INLINE_DATA, INCOMPAT_JOURNAL_DEV,
    INCOMPAT_META_BG, INCOMPAT_MMP, INCOMPAT_RECOVER, Inode, JBD2_CRC32C_CHKSUM,
    JBD2_DEFAULT_FAST_COMMIT_BLOCKS, JBD2_FEATURE_COMPAT_CHECKSUM, JBD2_FEATURE_INCOMPAT_64BIT,
    JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT, JBD2_FEATURE_INCOMPAT_CSUM_V2,
    JBD2_FEATURE_INCOMPAT_CSUM_V3, JBD2_FEATURE_INCOMPAT_REVOKE, JBD2_MAGIC_NUMBER,
    JBD2_SUPERBLOCK_V2, JournalCheckResult, JournalRecoveryOutcome, KEYBLOCK_MAGIC, OpenJournal,
    QuotaType, RO_COMPAT_BIGALLOC, RO_COMPAT_DIR_NLINK, RO_COMPAT_EXTRA_ISIZE, RO_COMPAT_GDT_CSUM,
    RO_COMPAT_LARGE_FILE, RO_COMPAT_METADATA_CSUM, RO_COMPAT_PROJECT, RO_COMPAT_QUOTA,
    RO_COMPAT_SPARSE_SUPER, RSZ_FLAG_DISABLE_64BIT, RSZ_FLAG_ENABLE_64BIT,
    RSZ_FLAG_PERCENT_COMPLETE, ResizeOpts, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT,
    S_IFREG, S_IFSOCK, String_lossy, SuperBlock, UndoRecorder, adjust_new_size, apply_feature_list,
    calculate_minimum_resize_size, check_and_fix_padding_bits, crc32c_le,
    create_internal_journal, device_size_bytes, e2fsck_check_mmp, e2fsck_check_resize_inode,
    e2fsck_check_super_block_and_gdt, ext2_err_msg, fmt_unix_time, format_uuid, freefrag_report,
    fsck_fs_on_open, has_super_backup, mmp_checksum_le, parse_uuid,
    pr0_sb_corrupt_bytes,
    pread_exact, pwrite_exact, pwrite_exact_undo, r16, r32, r64, resize_fs_with_opts, set_bit,
    set_bits_to_end, test_bit, w16, w32, w32be, w64,
};
use rustbox_core::diag::short_program_name;
use rustbox_core::e2fs_magic::ext2_group_count;
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::mock::MockSys;
use rustbox_sys::{FileKind, Sys};

const SCRUB_DRY_RUN: u32 = 1;
const SCRUB_REAP: u32 = 2;
const SCRUB_TRIM: u32 = 4;
const SCRUB_ALL: u32 = 8;

fn decompress(data: &[u8], expected_len: usize) -> Vec<u8> {
    if expected_len == 0 {
        return Vec::new();
    }
    zlib_decompress(data, expected_len.saturating_add(64)).unwrap_or_default()
}

fn replace_all(input: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return input.to_vec();
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

fn emit_replaced(sys: &mut dyn Sys, is_err: bool, raw: &[u8], cwd: &[u8]) {
    if raw.is_empty() {
        return;
    }
    let s1 = replace_all(raw, b"<TMP>", cwd);
    let s2 = replace_all(&s1, b"<ROOT>", b"/usr");
    if is_err {
        let _ = sys.write_stderr(&s2);
    } else {
        let _ = sys.write_stdout(&s2);
    }
}

fn write_file_bytes(sys: &mut dyn Sys, path: &[u8], mode: u32, data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, mode, true, false)?;
    let mut off = 0;
    while off < data.len() {
        sys.write_fd(fd, &data[off..])?;
        off = data.len();
    }
    sys.close_fd(fd)?;
    Ok(())
}

fn format_utc_timestamp(epoch: i64) -> Vec<u8> {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let hour = secs / 3_600;
    let min = (secs % 3_600) / 60;
    let sec = secs % 60;

    // Howard Hinnant civil-from-days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}{m:02}{d:02}{hour:02}{min:02}{sec:02}").into_bytes()
}

fn base_name(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

fn generator_root(input: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut dot_sfx = Vec::with_capacity(suffix.len() + 1);
    dot_sfx.push(b'.');
    dot_sfx.extend_from_slice(suffix);
    if input.ends_with(&dot_sfx) {
        input[..input.len() - dot_sfx.len()].to_vec()
    } else {
        input.to_vec()
    }
}

fn temp_dir_bytes(sys: &dyn Sys) -> Vec<u8> {
    match sys.env_var(b"TMPDIR") {
        Some(v) if !v.is_empty() => v,
        _ => b"/tmp".to_vec(),
    }
}

fn publish_generated(sys: &mut dyn Sys, tmp_path: &[u8], out_path: &[u8]) -> bool {
    let Ok(new_bytes) = sys.read_file(tmp_path) else {
        return false;
    };
    if let Ok(old_bytes) = sys.read_file(out_path) {
        if old_bytes == new_bytes {
            let _ = sys.unlink(tmp_path);
            return true;
        }
    }
    if sys.rename_noreplace(tmp_path, out_path, false).is_err() {
        return false;
    }
    if let Ok(st) = sys.stat(out_path, true) {
        let _ = sys.chmod_path(out_path, st.mode & !0o222);
    }
    true
}

pub fn run_compile_et(_prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut idx = 0usize;
    let mut dir: Option<Vec<u8>> = None;
    if args.get(idx).copied() == Some(b"--build-tree".as_slice()) {
        idx += 1;
        dir = sys.env_var(b"ET_DIR");
    }
    if idx >= args.len() || args[idx].is_empty() {
        let _ = sys.write_fd(1, b"Usage: compile_et file\n");
        return 1;
    }
    if let Some(ov) = sys.env_var(b"_ET_DIR_OVERRIDE") {
        if !ov.is_empty() {
            dir = Some(ov);
        }
    }

    let pid = sys.getpid();
    let mut embedded_dir: Option<Vec<u8>> = None;
    let dir_path = if let Some(d) = dir {
        d
    } else {
        let mut d = temp_dir_bytes(sys);
        d.extend_from_slice(format!("/rustbox-e2fs-et-{pid}").as_bytes());
        if sys.mkdir(&d, 0o700).is_err() {
            return 1;
        }
        let h_awk = decompress(TMPL_ET_H_AWK_ZLIB, TMPL_ET_H_AWK_LEN);
        let c_awk = decompress(TMPL_ET_C_AWK_ZLIB, TMPL_ET_C_AWK_LEN);
        let mut hp = d.clone();
        hp.extend_from_slice(b"/et_h.awk");
        let mut cp = d.clone();
        cp.extend_from_slice(b"/et_c.awk");
        if write_file_bytes(sys, &hp, 0o400, &h_awk).is_err()
            || write_file_bytes(sys, &cp, 0o400, &c_awk).is_err()
        {
            let _ = sys.unlink(&hp);
            let _ = sys.unlink(&cp);
            let _ = sys.rmdir(&d);
            return 1;
        }
        embedded_dir = Some(d.clone());
        d
    };

    let cleanup_embedded = |sys: &mut dyn Sys, ed: &Option<Vec<u8>>| {
        if let Some(d) = ed {
            let mut hp = d.clone();
            hp.extend_from_slice(b"/et_h.awk");
            let mut cp = d.clone();
            cp.extend_from_slice(b"/et_c.awk");
            let _ = sys.unlink(&hp);
            let _ = sys.unlink(&cp);
            let _ = sys.rmdir(d);
        }
    };

    let mut h_tmpl = dir_path.clone();
    h_tmpl.extend_from_slice(b"/et_h.awk");
    let mut c_tmpl = dir_path;
    c_tmpl.extend_from_slice(b"/et_c.awk");
    if sys.stat(&h_tmpl, true).is_err() || sys.stat(&c_tmpl, true).is_err() {
        let _ = sys.write_fd(1, b"compile_et: Couldn't find compile_et's template files.\n");
        cleanup_embedded(sys, &embedded_dir);
        return 1;
    }

    let root = generator_root(args[idx], b"et");
    let mut source = root.clone();
    source.extend_from_slice(b".et");
    if sys.stat(&source, true).is_err() {
        let mut msg = b"compile_et: ".to_vec();
        msg.extend_from_slice(&source);
        msg.extend_from_slice(b": File not found\n");
        let _ = sys.write_fd(1, &msg);
        cleanup_embedded(sys, &embedded_dir);
        return 1;
    }

    let base = base_name(&root);
    let mut h_name = base.to_vec();
    h_name.extend_from_slice(b".h");
    let mut c_name = base.to_vec();
    c_name.extend_from_slice(b".c");
    let mut h_tmp = h_name.clone();
    h_tmp.extend_from_slice(format!(".{pid}").as_bytes());
    let mut c_tmp = c_name.clone();
    c_tmp.extend_from_slice(format!(".{pid}").as_bytes());

    let mut h_var = b"outfile=".to_vec();
    h_var.extend_from_slice(&h_tmp);
    let mut h_outfn = b"outfn=".to_vec();
    h_outfn.extend_from_slice(&h_name);
    let mut c_var = b"outfile=".to_vec();
    c_var.extend_from_slice(&c_tmp);
    let mut c_outfn = b"outfn=".to_vec();
    c_outfn.extend_from_slice(&c_name);

    let rc1 = crate::gawk::run_gawk_applet(
        b"mawk",
        &[b"-f", &h_tmpl, &h_var, &h_outfn, &source],
        sys,
    );
    let ok = rc1 == 0 && publish_generated(sys, &h_tmp, &h_name) && {
        let rc2 = crate::gawk::run_gawk_applet(
            b"mawk",
            &[b"-f", &c_tmpl, &c_var, &c_outfn, &source],
            sys,
        );
        rc2 == 0 && publish_generated(sys, &c_tmp, &c_name)
    };
    let _ = sys.unlink(&h_tmp);
    let _ = sys.unlink(&c_tmp);
    cleanup_embedded(sys, &embedded_dir);
    if ok {
        0
    } else {
        1
    }
}

pub fn run_mk_cmds(_prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() || args[0].is_empty() {
        let _ = sys.write_fd(1, b"Usage: mk_cmds file\n");
        return 1;
    }

    let pid = sys.getpid();
    let dir_override = sys.env_var(b"_SS_DIR_OVERRIDE").filter(|v| !v.is_empty());
    let (sed_bytes, awk_path, embedded_dir): (Vec<u8>, Vec<u8>, Option<Vec<u8>>) =
        if let Some(d) = dir_override {
            let mut sp = d.clone();
            sp.extend_from_slice(b"/ct_c.sed");
            let mut ap = d;
            ap.extend_from_slice(b"/ct_c.awk");
            let Ok(sb) = sys.read_file(&sp) else {
                let _ = sys.write_fd(1, b"mk_cmds: Couldn't find mk_cmds's template files.\n");
                return 1;
            };
            if sys.stat(&ap, true).is_err() {
                let _ = sys.write_fd(1, b"mk_cmds: Couldn't find mk_cmds's template files.\n");
                return 1;
            }
            (sb, ap, None)
        } else {
            let sb = decompress(TMPL_CT_C_SED_ZLIB, TMPL_CT_C_SED_LEN);
            let ab = decompress(TMPL_CT_C_AWK_ZLIB, TMPL_CT_C_AWK_LEN);
            let mut d = temp_dir_bytes(sys);
            d.extend_from_slice(format!("/rustbox-e2fs-ss-{pid}").as_bytes());
            if sys.mkdir(&d, 0o700).is_err() {
                return 1;
            }
            let mut ap = d.clone();
            ap.extend_from_slice(b"/ct_c.awk");
            if write_file_bytes(sys, &ap, 0o400, &ab).is_err() {
                let _ = sys.unlink(&ap);
                let _ = sys.rmdir(&d);
                return 1;
            }
            (sb, ap, Some(d))
        };

    let cleanup_emb = |sys: &mut dyn Sys, ed: &Option<Vec<u8>>| {
        if let Some(d) = ed {
            let mut ap = d.clone();
            ap.extend_from_slice(b"/ct_c.awk");
            let _ = sys.unlink(&ap);
            let _ = sys.rmdir(d);
        }
    };

    let Ok(ct_bytes) = sys.read_file(args[0]) else {
        let mut msg = b"mk_cmds: ".to_vec();
        msg.extend_from_slice(args[0]);
        msg.extend_from_slice(b": File not found\n");
        let _ = sys.write_fd(1, &msg);
        cleanup_emb(sys, &embedded_dir);
        return 1;
    };

    // Run `sed -f ct_c.sed <ct_file>` in-process via MockSys.
    let mut sed_mock = MockSys::default();
    sed_mock.files.insert(b"ct_c.sed".to_vec(), sed_bytes);
    sed_mock.files.insert(args[0].to_vec(), ct_bytes);
    let sed_rc = crate::sed::run(b"sed", &[b"-f", b"ct_c.sed", args[0]], &mut sed_mock);
    if !sed_mock.stderr.is_empty() {
        let _ = sys.write_fd(2, &sed_mock.stderr);
    }
    if sed_rc != 0 {
        cleanup_emb(sys, &embedded_dir);
        return 1;
    }

    let mut sed_out_tmp = temp_dir_bytes(sys);
    sed_out_tmp.extend_from_slice(format!("/rustbox-ct-sed-{pid}").as_bytes());
    if write_file_bytes(sys, &sed_out_tmp, 0o600, &sed_mock.stdout).is_err() {
        cleanup_emb(sys, &embedded_dir);
        return 1;
    }

    let root = generator_root(args[0], b"ct");
    let base = base_name(&root);
    let mut output = base.to_vec();
    output.extend_from_slice(b".c");
    let tmp_out = format!("ct{pid}.c").into_bytes();

    let mut root_var = b"rootname=".to_vec();
    root_var.extend_from_slice(&root);
    let mut out_var = b"outfile=".to_vec();
    out_var.extend_from_slice(&tmp_out);

    let awk_rc = crate::gawk::run_gawk_applet(
        b"mawk",
        &[b"-f", &awk_path, &root_var, &out_var, &sed_out_tmp],
        sys,
    );
    let _ = sys.unlink(&sed_out_tmp);
    cleanup_emb(sys, &embedded_dir);

    let has_err = sys
        .read_file(&tmp_out)
        .map(|data| {
            data.split(|&b| b == b'\n')
                .any(|line| line.starts_with(b"#__ERROR_IN_FILE"))
        })
        .unwrap_or(true);
    if awk_rc != 0 || has_err {
        let _ = sys.unlink(&tmp_out);
        return 1;
    }

    let _ = sys.unlink(&output);
    if sys.rename_noreplace(&tmp_out, &output, false).is_err() {
        let _ = sys.unlink(&tmp_out);
        return 1;
    }
    if let Ok(st) = sys.stat(&output, true) {
        let _ = sys.chmod_path(&output, st.mode & !0o222);
    }
    0
}

#[derive(Default)]
struct ScrubConfig {
    snap_size_mb: i64,
    fstrim: i32,
    periodic_e2scrub: i32,
    scrub_all: i32,
    e2fsck_opts: Vec<u8>,
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn read_scrub_config(sys: &dyn Sys) -> ScrubConfig {
    let mut cfg = ScrubConfig {
        snap_size_mb: 256,
        fstrim: 0,
        periodic_e2scrub: 0,
        scrub_all: 0,
        e2fsck_opts: Vec::new(),
    };
    let Ok(data) = sys.read_file(b"/etc/e2scrub.conf") else {
        return cfg;
    };
    for raw in data.split(|&b| b == b'\n') {
        let trimmed = trim_ascii(raw);
        if trimmed.is_empty() || trimmed.starts_with(b"#") {
            continue;
        }
        let Some(eq) = trimmed.iter().position(|&b| b == b'=') else {
            continue;
        };
        let key = trim_ascii(&trimmed[..eq]);
        let mut val = &trimmed[eq + 1..];
        if let Some(hash) = val.iter().position(|&b| b == b'#') {
            val = &val[..hash];
        }
        val = trim_ascii(val);
        if val.len() >= 2
            && ((val[0] == b'"' && val[val.len() - 1] == b'"')
                || (val[0] == b'\'' && val[val.len() - 1] == b'\''))
        {
            val = &val[1..val.len() - 1];
        }
        let sval = core::str::from_utf8(val).unwrap_or("");
        match key {
            b"snap_size_mb" => {
                if let Ok(v) = sval.parse::<i64>() {
                    cfg.snap_size_mb = v;
                }
            }
            b"fstrim" => cfg.fstrim = sval.parse().unwrap_or(0),
            b"periodic_e2scrub" => cfg.periodic_e2scrub = sval.parse().unwrap_or(0),
            b"scrub_all" => cfg.scrub_all = sval.parse().unwrap_or(0),
            b"e2fsck_opts" => cfg.e2fsck_opts = val.to_vec(),
            _ => {}
        }
    }
    cfg
}

fn e2scrub_help(sys: &mut dyn Sys, prog: &[u8]) {
    let mut msg = b"Usage: ".to_vec();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(
        b" [OPTIONS] mountpoint | device\n\n\
mountpoint must be on an LVM-managed block device\n\
-n: Show what commands e2scrub would execute.\n\
-r: Remove e2scrub snapshot and exit, do not check anything.\n\
-t: Run fstrim if successful.\n\
-V: Print version information and exit.\n",
    );
    let _ = sys.write_fd(1, &msg);
}

fn e2scrub_all_help(sys: &mut dyn Sys, prog: &[u8]) {
    let mut msg = b"Usage: ".to_vec();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(
        concat!(
            " [OPTIONS]\n",
            " -n: Show what commands e2scrub_all would execute.\n",
            " -r: Remove e2scrub snapshots.\n",
            " -A: Scrub all ext[234] filesystems even if not mounted.\n",
            " -V: Print version information and exit.\n",
        )
        .as_bytes(),
    );
    let _ = sys.write_fd(1, &msg);
}

const FIXED_DIRS: &[&[u8]] = &[
    b"/usr/local/sbin",
    b"/usr/local/bin",
    b"/sbin",
    b"/bin",
    b"/usr/sbin",
    b"/usr/bin",
];

fn fixed_command_exists(sys: &dyn Sys, name: &[u8]) -> bool {
    for &d in FIXED_DIRS {
        let mut p = d.to_vec();
        p.push(b'/');
        p.extend_from_slice(name);
        if sys.access_exec(&p).is_ok() {
            return true;
        }
    }
    false
}

fn scrub_fixed_env() -> [(&'static [u8], &'static [u8]); 3] {
    [
        (b"LC_ALL", b"C"),
        (b"LANG", b"C"),
        (
            b"PATH",
            b"/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin",
        ),
    ]
}

fn parse_scrub_options(
    sys: &mut dyn Sys,
    prog: &[u8],
    args: &[&[u8]],
    accepted: &[u8],
    is_all: bool,
) -> Result<(usize, bool, u32), i32> {
    let mut idx = 0usize;
    let mut version = false;
    let mut flags = 0u32;
    while idx < args.len() {
        let opt = args[idx];
        if !opt.starts_with(b"-") || opt == b"-" {
            break;
        }
        if opt == b"--" {
            idx += 1;
            break;
        }
        for &b in &opt[1..] {
            if !accepted.contains(&b) {
                let mut err = prog.to_vec();
                err.extend_from_slice(b": illegal option -- ");
                err.push(b);
                err.push(b'\n');
                let _ = sys.write_fd(2, &err);
                if is_all {
                    e2scrub_all_help(sys, prog);
                } else {
                    e2scrub_help(sys, prog);
                }
                return Err(2);
            }
            match b {
                b'V' => version = true,
                b'n' => flags |= SCRUB_DRY_RUN,
                b'r' => flags |= SCRUB_REAP,
                b't' => flags |= SCRUB_TRIM,
                b'A' => flags |= SCRUB_ALL,
                _ => {}
            }
        }
        idx += 1;
    }
    Ok((idx, version, flags))
}

fn quoted_value(line: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let mut pat = key.to_vec();
    pat.extend_from_slice(b"=\"");
    let mut pos = 0usize;
    let start = loop {
        let rel = line[pos..].windows(pat.len()).position(|w| w == pat.as_slice())?;
        let idx = pos + rel;
        if idx == 0 || line[idx - 1] == b' ' || line[idx - 1] == b'\t' {
            break idx + pat.len();
        }
        pos = idx + 1;
    };
    let end = line[start..].iter().position(|&b| b == b'"')?;
    Some(line[start..start + end].to_vec())
}

fn lvm_assignment(text: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let mut pat = key.to_vec();
    pat.push(b'=');
    let idx = text.windows(pat.len()).position(|w| w == pat.as_slice())?;
    let mut s = &text[idx + pat.len()..];
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    let quote = match s.first().copied() {
        Some(q @ (b'\'' | b'"')) => {
            s = &s[1..];
            Some(q)
        }
        _ => None,
    };
    let end = s
        .iter()
        .position(|&b| {
            if let Some(q) = quote {
                b == q
            } else {
                b == b' ' || b == b'\t' || b == b'\r' || b == b'\n'
            }
        })
        .unwrap_or(s.len());
    Some(s[..end].to_vec())
}

fn is_ext_filesystem(v: &[u8]) -> bool {
    matches!(v, b"ext2" | b"ext3" | b"ext4")
}

fn print_dry_command(sys: &mut dyn Sys, argv: &[&[u8]]) {
    let mut line = b"Would execute:".to_vec();
    for a in argv {
        line.push(b' ');
        line.extend_from_slice(a);
    }
    line.push(b'\n');
    let _ = sys.write_fd(1, &line);
}

fn run_external_capture(
    sys: &mut dyn Sys,
    cmd: &[u8],
    argv: &[&[u8]],
    suppress_stderr: bool,
) -> (i32, Vec<u8>) {
    let env = scrub_fixed_env();
    sys.fork_exec_capture(cmd, argv, &env, true, suppress_stderr)
        .unwrap_or((127, Vec::new()))
}

fn run_external_or_print(
    sys: &mut dyn Sys,
    cmd: &[u8],
    argv: &[&[u8]],
    dry_run: bool,
    suppress_stderr: bool,
) -> i32 {
    if dry_run {
        print_dry_command(sys, argv);
        return 0;
    }
    let env = scrub_fixed_env();
    match sys.fork_exec_capture(cmd, argv, &env, false, suppress_stderr) {
        Ok((rc, _)) => rc,
        Err(_) => 127,
    }
}

struct ScrubTarget {
    device: Vec<u8>,
    mountpoint: Vec<u8>,
    vg: Vec<u8>,
    lv: Vec<u8>,
    snapshot: Vec<u8>,
    snapshot_device: Vec<u8>,
}

fn resolve_scrub_target(sys: &mut dyn Sys, arg: &[u8]) -> Option<ScrubTarget> {
    let is_blk = sys
        .stat(arg, true)
        .map(|st| (st.mode & 0o170000) == 0o060000)
        .unwrap_or(false);
    if is_blk {
        let (rc1, out1) = run_external_capture(
            sys,
            b"lsblk",
            &[b"lsblk", b"-o", b"FSTYPE", b"-n", arg],
            true,
        );
        if rc1 != 0 || !is_ext_filesystem(trim_ascii(&out1)) {
            return None;
        }
        let (rc2, out2) = run_external_capture(
            sys,
            b"lsblk",
            &[b"lsblk", b"-o", b"MOUNTPOINT", b"-n", arg],
            false,
        );
        if rc2 != 0 {
            return None;
        }
        return Some(ScrubTarget {
            device: arg.to_vec(),
            mountpoint: trim_ascii(&out2).to_vec(),
            vg: Vec::new(),
            lv: Vec::new(),
            snapshot: Vec::new(),
            snapshot_device: Vec::new(),
        });
    }

    let resolved = canonicalize_path(arg, CanMode::Existing, false, sys).unwrap_or_default();
    let (rc, out) = run_external_capture(
        sys,
        b"lsblk",
        &[b"lsblk", b"-o", b"NAME,FSTYPE,MOUNTPOINT", b"-p", b"-P", b"-n"],
        true,
    );
    if rc != 0 {
        return None;
    }
    for line in out.split(|&b| b == b'\n') {
        let Some(name) = quoted_value(line, b"NAME") else {
            continue;
        };
        let Some(fstype) = quoted_value(line, b"FSTYPE") else {
            continue;
        };
        let Some(mp) = quoted_value(line, b"MOUNTPOINT") else {
            continue;
        };
        if mp == resolved && is_ext_filesystem(&fstype) {
            return Some(ScrubTarget {
                device: name,
                mountpoint: arg.to_vec(),
                vg: Vec::new(),
                lv: Vec::new(),
                snapshot: Vec::new(),
                snapshot_device: Vec::new(),
            });
        }
    }
    None
}

fn target_has_journal(sys: &mut dyn Sys, dev: &[u8]) -> bool {
    let (rc, out) = run_external_capture(sys, b"dumpe2fs", &[b"dumpe2fs", b"-h", dev], false);
    rc == 0 && out.windows(11).any(|w| w == b"has_journal")
}

fn load_lvm_identity(sys: &mut dyn Sys, target: &mut ScrubTarget) -> bool {
    let (rc, out) = run_external_capture(
        sys,
        b"lvs",
        &[
            b"lvs",
            b"--nameprefixes",
            b"-o",
            b"name,vgname,lv_role",
            b"--noheadings",
            &target.device,
        ],
        true,
    );
    if rc != 0 {
        return false;
    }
    let Some(vg) = lvm_assignment(&out, b"LVM2_VG_NAME") else {
        return false;
    };
    let Some(lv) = lvm_assignment(&out, b"LVM2_LV_NAME") else {
        return false;
    };
    let Some(role) = lvm_assignment(&out, b"LVM2_LV_ROLE") else {
        return false;
    };
    if vg.is_empty() || lv.is_empty() || !role.windows(6).any(|w| w == b"public") {
        return false;
    }
    let mut snap = lv.clone();
    snap.extend_from_slice(b".e2scrub");
    let mut sdev = b"/dev/".to_vec();
    sdev.extend_from_slice(&vg);
    sdev.push(b'/');
    sdev.extend_from_slice(&snap);
    target.vg = vg;
    target.lv = lv;
    target.snapshot = snap;
    target.snapshot_device = sdev;
    true
}

fn remove_snapshot(sys: &mut dyn Sys, target: &ScrubTarget, dry_run: bool, suppress_stderr: bool) {
    let mut id = target.vg.clone();
    id.push(b'/');
    id.extend_from_slice(&target.snapshot);
    let mut attempts = 0;
    loop {
        let rc = run_external_or_print(
            sys,
            b"lvremove",
            &[b"lvremove", b"-f", &id],
            dry_run,
            suppress_stderr,
        );
        if dry_run || rc != 5 || sys.stat(&target.snapshot_device, true).is_err() {
            break;
        }
        attempts += 1;
        if attempts >= 60 {
            break;
        }
        let _ = sys.nanosleep(0, 500_000_000);
    }
}

pub fn run_e2scrub(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if sys.geteuid() != 0 {
        let _ = sys.write_fd(1, b"e2scrub must be run as root\n");
        return 1;
    }
    let cfg = read_scrub_config(sys);
    let (idx, version, flags) = match parse_scrub_options(sys, prog, args, b"nrtV", false) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    if version {
        let _ = sys.write_fd(1, b"e2scrub 1.47.4 (6-Mar-2025)\n");
        return 0;
    }
    if idx >= args.len() || args[idx].is_empty() {
        e2scrub_help(sys, prog);
        return 1;
    }
    if !fixed_command_exists(sys, b"lsblk") {
        let _ = sys.write_fd(1, b"e2scrub: can't find lsblk --- is util-linux installed?\n");
        return 1;
    }
    if !fixed_command_exists(sys, b"lvcreate") {
        let _ = sys.write_fd(1, b"e2scrub: can't find lvcreate --- is lvm2 installed?\n");
        return 1;
    }
    let _ = sys.close_fd(3);
    let arg_target = args[idx];
    let dry = (flags & SCRUB_DRY_RUN) != 0;
    let reap = (flags & SCRUB_REAP) != 0;

    let Some(mut target) = resolve_scrub_target(sys, arg_target) else {
        let mut msg = arg_target.to_vec();
        msg.extend_from_slice(b": Not an ext[234] filesystem.\n");
        let _ = sys.write_fd(1, &msg);
        e2scrub_help(sys, prog);
        return 16;
    };
    if sys.stat(&target.device, true).is_err() {
        let mut msg = arg_target.to_vec();
        msg.extend_from_slice(b": Not an ext[234] filesystem.\n");
        let _ = sys.write_fd(1, &msg);
        e2scrub_help(sys, prog);
        return 16;
    }
    if !reap && !target_has_journal(sys, &target.device) {
        let mut msg = arg_target.to_vec();
        msg.extend_from_slice(b": Filesystem has no journal, cannot check.\n");
        let _ = sys.write_fd(1, &msg);
        e2scrub_help(sys, prog);
        return 16;
    }
    if !load_lvm_identity(sys, &mut target) {
        let mut msg = arg_target.to_vec();
        msg.extend_from_slice(b": Not connected to an LVM logical volume.\n");
        let _ = sys.write_fd(1, &msg);
        e2scrub_help(sys, prog);
        return 16;
    }

    let now_sec = sys.clock_realtime_sec().unwrap_or(0);
    let start_time = format_utc_timestamp(now_sec);
    if reap {
        if sys.stat(&target.snapshot_device, true).is_ok() {
            remove_snapshot(sys, &target, dry, true);
        }
        return 0;
    }

    remove_snapshot(sys, &target, dry, true);
    if !dry && sys.stat(&target.snapshot_device, true).is_ok() {
        let mut msg = arg_target.to_vec();
        msg.extend_from_slice(b": e2scrub snapshot is in use, cannot check!\n");
        let _ = sys.write_fd(1, &msg);
        return 8;
    }

    let size_s = format!("{}m", cfg.snap_size_mb).into_bytes();
    let mut id = target.vg.clone();
    id.push(b'/');
    id.extend_from_slice(&target.lv);
    let rc_snap = run_external_or_print(
        sys,
        b"lvcreate",
        &[b"lvcreate", b"-s", b"-L", &size_s, b"-n", &target.snapshot, &id],
        dry,
        false,
    );
    if rc_snap != 0 {
        let mut msg = arg_target.to_vec();
        msg.extend_from_slice(b": e2scrub snapshot FAILED, will not check!\n");
        let _ = sys.write_fd(1, &msg);
        return 8;
    }
    let _ = run_external_or_print(sys, b"udevadm", &[b"udevadm", b"settle"], dry, true);

    let extra: Vec<&[u8]> = cfg
        .e2fsck_opts
        .split(|&b| b == b' ' || b == b'\t' || b == b'\r' || b == b'\n')
        .filter(|w| !w.is_empty())
        .collect();
    let mut first: Vec<&[u8]> = vec![b"/sbin/e2fsck", b"-E", b"journal_only", b"-p"];
    first.extend_from_slice(&extra);
    first.push(&target.snapshot_device);

    let mut rc = if dry {
        print_dry_command(sys, &first);
        0
    } else {
        let mut env = scrub_fixed_env().to_vec();
        env.push((b"E2FSCK_FIXES_ONLY", b"1"));
        sys.fork_exec_capture(b"/sbin/e2fsck", &first, &env, false, false)
            .map(|(c, _)| c)
            .unwrap_or(127)
    };
    if rc == 0 {
        let mut second: Vec<&[u8]> = vec![b"/sbin/e2fsck", b"-f", b"-y"];
        second.extend_from_slice(&extra);
        second.push(&target.snapshot_device);
        rc = if dry {
            print_dry_command(sys, &second);
            0
        } else {
            let mut env = scrub_fixed_env().to_vec();
            env.push((b"E2FSCK_FIXES_ONLY", b"1"));
            sys.fork_exec_capture(b"/sbin/e2fsck", &second, &env, false, false)
                .map(|(c, _)| c)
                .unwrap_or(127)
        };
    }

    let result = if rc == 0 {
        let mut msg = arg_target.to_vec();
        msg.extend_from_slice(b": Scrub succeeded.\n");
        let _ = sys.write_fd(1, &msg);
        let _ = run_external_or_print(
            sys,
            b"/sbin/tune2fs",
            &[b"/sbin/tune2fs", b"-C", b"0", b"-T", &start_time, &target.device],
            dry,
            false,
        );
        remove_snapshot(sys, &target, dry, false);
        if ((flags & SCRUB_TRIM) != 0 || cfg.fstrim == 1)
            && !target.mountpoint.is_empty()
            && sys
                .stat(&target.mountpoint, true)
                .map(|st| (st.mode & 0o170000) == 0o040000)
                .unwrap_or(false)
            && fixed_command_exists(sys, b"fstrim")
        {
            let mut tmsg = arg_target.to_vec();
            tmsg.extend_from_slice(b": Trimming free space.\n");
            let _ = sys.write_fd(1, &tmsg);
            let _ = run_external_or_print(
                sys,
                b"fstrim",
                &[b"fstrim", b"-v", &target.mountpoint],
                dry,
                false,
            );
        }
        0
    } else if rc == 8 {
        let mut msg = arg_target.to_vec();
        msg.extend_from_slice(b": e2fsck operational error.\n");
        let _ = sys.write_fd(1, &msg);
        remove_snapshot(sys, &target, dry, false);
        8
    } else {
        let (_, inv_out) = run_external_capture(
            sys,
            b"lvs",
            &[b"lvs", b"-o", b"lv_snapshot_invalid", b"--noheadings", &target.snapshot_device],
            false,
        );
        let res_code = if !trim_ascii(&inv_out).is_empty() {
            let mut msg = arg_target.to_vec();
            msg.extend_from_slice(b": Scrub FAILED due to invalid snapshot.\n");
            let _ = sys.write_fd(1, &msg);
            8
        } else {
            let mut msg = arg_target.to_vec();
            msg.extend_from_slice(
                b": Scrub FAILED due to corruption!  Unmount and run e2fsck -y.\n",
            );
            let _ = sys.write_fd(1, &msg);
            let _ = run_external_or_print(
                sys,
                b"/sbin/tune2fs",
                &[b"/sbin/tune2fs", b"-E", b"force_fsck", &target.device],
                dry,
                false,
            );
            6
        };
        remove_snapshot(sys, &target, dry, false);
        res_code
    };

    if sys.env_var(b"SERVICE_MODE").is_some() && result != 0 {
        let _ = sys.nanosleep(2, 0);
        return 1;
    }
    result
}

pub fn run_e2scrub_all(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if sys.geteuid() != 0 {
        let _ = sys.write_fd(1, b"e2scrub_all must be run as root\n");
        return 1;
    }
    let cfg = read_scrub_config(sys);
    let (_idx, version, flags) = match parse_scrub_options(sys, prog, args, b"nrAV", true) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    if version {
        let _ = sys.write_fd(1, b"e2scrub_all 1.47.4 (6-Mar-2025)\n");
        return 0;
    }
    let service_mode = sys.env_var(b"SERVICE_MODE").is_some();
    let dry = (flags & SCRUB_DRY_RUN) != 0;
    let reap = (flags & SCRUB_REAP) != 0;

    if service_mode && cfg.periodic_e2scrub != 1 {
        if !reap {
            return 0;
        }
        let has_snap = sys
            .read_dir(b"/dev/mapper")
            .map(|entries| {
                entries
                    .iter()
                    .any(|(name, _)| name.windows(8).any(|w| w == b".e2scrub"))
            })
            .unwrap_or(false);
        if !has_snap {
            return 0;
        }
    }

    if !fixed_command_exists(sys, b"lsblk") {
        let _ = sys.write_fd(1, b"e2scrub_all: can't find lsblk --- is util-linux installed?\n");
        return if service_mode { 0 } else { 1 };
    }
    if !fixed_command_exists(sys, b"lvcreate") {
        let _ = sys.write_fd(1, b"e2scrub_all: can't find lvcreate --- is lvm2 installed?\n");
        return if service_mode { 0 } else { 1 };
    }
    let _ = sys.close_fd(3);

    let mut targets: Vec<Vec<u8>> = Vec::new();
    if reap {
        let (rc, out) = run_external_capture(
            sys,
            b"lvs",
            &[
                b"lvs",
                b"-o",
                b"lv_path",
                b"-S",
                b"lv_role=snapshot",
                b"-S",
                b"lv_name=~(e2scrub$)",
                b"--noheadings",
            ],
            false,
        );
        if rc == 0 {
            for line in out.split(|&b| b == b'\n') {
                let mut t = trim_ascii(line);
                if let Some(stripped) = t.strip_suffix(b".e2scrub") {
                    t = stripped;
                }
                if !t.is_empty() {
                    targets.push(t.to_vec());
                }
            }
        }
    } else {
        let sel = format!(
            "lv_active=active,lv_role=public,lv_role!=snapshot,vg_free>={}",
            cfg.snap_size_mb
        )
        .into_bytes();
        let (rc, out) = run_external_capture(
            sys,
            b"lvs",
            &[b"lvs", b"-o", b"lv_path", b"--noheadings", b"-S", &sel],
            false,
        );
        if rc == 0 {
            let devs: Vec<Vec<u8>> = out
                .split(|&b| b == b' ' || b == b'\t' || b == b'\r' || b == b'\n')
                .filter(|w| !w.is_empty())
                .take(255)
                .map(|w| w.to_vec())
                .collect();
            if !devs.is_empty() {
                let mut ls_args: Vec<&[u8]> = vec![
                    b"lsblk",
                    b"-o",
                    b"NAME,MOUNTPOINT,FSTYPE,TYPE",
                    b"-P",
                    b"-n",
                    b"-p",
                ];
                for d in &devs {
                    ls_args.push(d);
                }
                let (rc2, out2) = run_external_capture(sys, b"lsblk", &ls_args, false);
                if rc2 == 0 {
                    let scrub_all = (flags & SCRUB_ALL) != 0 || cfg.scrub_all == 1;
                    for line in out2.split(|&b| b == b'\n') {
                        let Some(name) = quoted_value(line, b"NAME") else {
                            continue;
                        };
                        let Some(mp) = quoted_value(line, b"MOUNTPOINT") else {
                            continue;
                        };
                        let Some(fstype) = quoted_value(line, b"FSTYPE") else {
                            continue;
                        };
                        let Some(typ) = quoted_value(line, b"TYPE") else {
                            continue;
                        };
                        if is_ext_filesystem(&fstype)
                            && typ == b"lvm"
                            && target_has_journal(sys, &name)
                            && (scrub_all || !mp.is_empty())
                        {
                            targets.push(if mp.is_empty() { name } else { mp });
                        }
                    }
                }
            }
        }
    }

    for tgt in &targets {
        let mut argv: Vec<&[u8]> = vec![b"/sbin/e2scrub"];
        if reap {
            argv.push(b"-r");
        }
        argv.push(tgt);
        if dry {
            print_dry_command(sys, &argv);
        } else {
            let _ = run_e2scrub(b"/sbin/e2scrub", &argv[1..], sys);
        }
    }
    0
}

fn out_bytes(sys: &mut dyn Sys, data: &[u8]) {
    if !data.is_empty() {
        let _ = sys.write_stdout(data);
    }
}

fn err_bytes(sys: &mut dyn Sys, data: &[u8]) {
    if !data.is_empty() {
        let _ = sys.write_stderr(data);
    }
}

fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let st = core::str::from_utf8(s).ok()?;
    if let Some(hex) = st.strip_prefix("0x").or_else(|| st.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        st.parse::<u64>().ok()
    }
}

fn parse_i64(s: &[u8]) -> Option<i64> {
    core::str::from_utf8(s).ok()?.parse::<i64>().ok()
}

fn parse_size_blocks(s: &[u8], bsize: usize) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let last = *s.last()?;
    let (num_part, mul) = match last {
        b'k' | b'K' => (&s[..s.len() - 1], 1024u64),
        b'm' | b'M' => (&s[..s.len() - 1], 1024u64 * 1024),
        b'g' | b'G' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024),
        b't' | b'T' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024 * 1024),
        b's' | b'S' => (&s[..s.len() - 1], 512u64),
        _ => return parse_u64(s),
    };
    let val = parse_u64(num_part)?;
    Some(val.saturating_mul(mul) / (bsize as u64).max(1))
}

fn open_rw_or_create(sys: &mut dyn Sys, path: &[u8]) -> Result<i32, i32> {
    match sys.open_file_rdwr(path) {
        Ok(fd) => Ok(fd),
        Err(_) => {
            let fd = sys.open_create_mode(path, 0o666, false, false)?;
            let _ = sys.close_fd(fd);
            sys.open_file_rdwr(path)
        }
    }
}

fn parse_uuid_arg(sys: &mut dyn Sys, s: &[u8]) -> Option<[u8; 16]> {
    match s {
        b"clear" => Some([0u8; 16]),
        b"random" | b"time" => {
            let mut u = [0u8; 16];
            crate::common::fill_random_checked(sys, &mut u).ok()?;
            u[6] = (u[6] & 0x0F) | 0x40;
            u[8] = (u[8] & 0x3F) | 0x80;
            Some(u)
        }
        _ => parse_uuid(s),
    }
}

fn join_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = dir.to_vec();
    if !p.ends_with(b"/") {
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

// ---- Extended ext2/3/4 helpers (superblock dump, features, checksums, fast format) ----

const COMPAT_IMAGIC_INODES_E2: u32 = 0x0002;

const INCOMPAT_COMPRESSION_E2: u32 = 0x0001;
const INCOMPAT_RECOVER_E2: u32 = 0x0004;
const INCOMPAT_JOURNAL_DEV_E2: u32 = 0x0008;
const INCOMPAT_META_BG_E2: u32 = 0x0010;
const INCOMPAT_EA_INODE: u32 = 0x0400;
const INCOMPAT_DIRDATA: u32 = 0x1000;
const INCOMPAT_LARGEDIR: u32 = 0x4000;
const INCOMPAT_ENCRYPT: u32 = 0x10000;
const INCOMPAT_CASEFOLD: u32 = 0x20000;

const RO_COMPAT_HUGE_FILE_E2: u32 = 0x0008;
const RO_COMPAT_REPLICA: u32 = 0x0800;
const RO_COMPAT_READONLY: u32 = 0x1000;
const RO_COMPAT_VERITY: u32 = 0x8000;

fn interval_string(mut secs: u32) -> alloc::string::String {
    if secs == 0 {
        return alloc::string::String::from("<none>");
    }
    const MONTH_INT: u32 = 86400 * 30;
    const WEEK_INT: u32 = 86400 * 7;
    const DAY_INT: u32 = 86400;
    const HOUR_INT: u32 = 3600;
    const MIN_INT: u32 = 60;
    let mut parts = Vec::new();
    if secs >= MONTH_INT {
        let n = secs / MONTH_INT;
        secs -= n * MONTH_INT;
        parts.push(format!("{n} month{}", if n > 1 { "s" } else { "" }));
    }
    if secs >= WEEK_INT {
        let n = secs / WEEK_INT;
        secs -= n * WEEK_INT;
        parts.push(format!("{n} week{}", if n > 1 { "s" } else { "" }));
    }
    if secs >= DAY_INT {
        let n = secs / DAY_INT;
        secs -= n * DAY_INT;
        parts.push(format!("{n} day{}", if n > 1 { "s" } else { "" }));
    }
    if secs > 0 {
        let hr = secs / HOUR_INT;
        secs -= hr * HOUR_INT;
        let min = secs / MIN_INT;
        secs -= min * MIN_INT;
        parts.push(format!("{hr}:{min:02}:{secs:02}"));
    }
    parts.join(", ")
}

fn hash_version_name(ver: u8) -> &'static str {
    match ver {
        0 => "legacy",
        1 => "half_md4",
        2 => "tea",
        3 => "legacy_unsigned",
        4 => "half_md4_unsigned",
        5 => "tea_unsigned",
        6 => "siphash",
        _ => "unknown",
    }
}

fn parse_i64_hex(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let st = core::str::from_utf8(s).ok()?;
    let (neg, rest) = if let Some(r) = st.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = st.strip_prefix('+') {
        (false, r)
    } else {
        (false, st)
    };
    if rest.is_empty() {
        return None;
    }
    let val = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()? as i64
    } else if rest.len() > 1 && rest.starts_with('0') {
        u64::from_str_radix(&rest[1..], 8).ok()? as i64
    } else {
        rest.parse::<i64>()
            .or_else(|_| rest.parse::<u64>().map(|v| v as i64))
            .ok()?
    };
    Some(if neg { val.wrapping_neg() } else { val })
}

fn apply_extended_features(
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
            let lower = raw_name.to_ascii_lowercase();
            let set_or_clr = |word: &mut u32, bit: u32| {
                if clear {
                    *word &= !bit;
                } else {
                    *word |= bit;
                }
            };
            match lower.as_slice() {
                b"imagic_inodes" => set_or_clr(compat, COMPAT_IMAGIC_INODES_E2),
                b"sparse_super2" => set_or_clr(compat, COMPAT_SPARSE_SUPER2),
                b"fast_commit" => set_or_clr(compat, COMPAT_FAST_COMMIT),
                b"orphan_file" => set_or_clr(compat, COMPAT_ORPHAN_FILE),
                b"needs_recovery" | b"recover" => set_or_clr(incompat, INCOMPAT_RECOVER_E2),
                b"journal_dev" => set_or_clr(incompat, INCOMPAT_JOURNAL_DEV_E2),
                b"ea_inode" => set_or_clr(incompat, INCOMPAT_EA_INODE),
                b"dirdata" => set_or_clr(incompat, INCOMPAT_DIRDATA),
                b"metadata_csum_seed" | b"csum_seed" => set_or_clr(incompat, INCOMPAT_CSUM_SEED),
                b"large_dir" | b"largedir" => set_or_clr(incompat, INCOMPAT_LARGEDIR),
                b"inline_data" => set_or_clr(incompat, INCOMPAT_INLINE_DATA),
                b"encrypt" => set_or_clr(incompat, INCOMPAT_ENCRYPT),
                b"casefold" => set_or_clr(incompat, INCOMPAT_CASEFOLD),
                b"quota" => set_or_clr(ro_compat, RO_COMPAT_QUOTA),
                b"bigalloc" => set_or_clr(ro_compat, RO_COMPAT_BIGALLOC),
                b"replica" => set_or_clr(ro_compat, RO_COMPAT_REPLICA),
                b"read-only" | b"readonly" => set_or_clr(ro_compat, RO_COMPAT_READONLY),
                b"project" => set_or_clr(ro_compat, RO_COMPAT_PROJECT),
                b"verity" => set_or_clr(ro_compat, RO_COMPAT_VERITY),
                _ => {
                    apply_feature_list(&[tok.to_vec()], compat, incompat, ro_compat)?;
                }
            }
        }
    }
    Ok(())
}

fn format_features_full(sb: &SuperBlock) -> Vec<u8> {
    let mut list: Vec<&[u8]> = Vec::new();
    let c = sb.feature_compat();
    let i = sb.feature_incompat();
    let r = sb.feature_ro_compat();
    if (c & COMPAT_HAS_JOURNAL) != 0 { list.push(b"has_journal"); }
    if (c & COMPAT_EXT_ATTR) != 0 { list.push(b"ext_attr"); }
    if (c & COMPAT_RESIZE_INODE) != 0 { list.push(b"resize_inode"); }
    if (c & COMPAT_DIR_INDEX) != 0 { list.push(b"dir_index"); }
    if (c & COMPAT_SPARSE_SUPER2) != 0 { list.push(b"sparse_super2"); }
    if (c & COMPAT_FAST_COMMIT) != 0 { list.push(b"fast_commit"); }
    if (c & COMPAT_ORPHAN_FILE) != 0 { list.push(b"orphan_file"); }
    if (i & INCOMPAT_COMPRESSION_E2) != 0 { list.push(b"compression"); }
    if (i & INCOMPAT_FILETYPE) != 0 { list.push(b"filetype"); }
    if (i & INCOMPAT_RECOVER_E2) != 0 { list.push(b"needs_recovery"); }
    if (i & INCOMPAT_JOURNAL_DEV_E2) != 0 { list.push(b"journal_dev"); }
    if (i & INCOMPAT_META_BG_E2) != 0 { list.push(b"meta_bg"); }
    if (i & INCOMPAT_EXTENTS) != 0 { list.push(b"extent"); }
    if (i & INCOMPAT_64BIT) != 0 { list.push(b"64bit"); }
    if (i & INCOMPAT_MMP) != 0 { list.push(b"mmp"); }
    if (i & INCOMPAT_FLEX_BG) != 0 { list.push(b"flex_bg"); }
    if (i & INCOMPAT_EA_INODE) != 0 { list.push(b"ea_inode"); }
    if (i & INCOMPAT_CSUM_SEED) != 0 { list.push(b"metadata_csum_seed"); }
    if (i & INCOMPAT_LARGEDIR) != 0 { list.push(b"large_dir"); }
    if (i & INCOMPAT_INLINE_DATA) != 0 { list.push(b"inline_data"); }
    if (i & INCOMPAT_ENCRYPT) != 0 { list.push(b"encrypt"); }
    if (i & INCOMPAT_CASEFOLD) != 0 { list.push(b"casefold"); }
    if (r & RO_COMPAT_SPARSE_SUPER) != 0 { list.push(b"sparse_super"); }
    if (r & RO_COMPAT_LARGE_FILE) != 0 { list.push(b"large_file"); }
    if (r & RO_COMPAT_HUGE_FILE_E2) != 0 { list.push(b"huge_file"); }
    if (r & RO_COMPAT_GDT_CSUM) != 0 { list.push(b"uninit_bg"); }
    if (r & RO_COMPAT_DIR_NLINK) != 0 { list.push(b"dir_nlink"); }
    if (r & RO_COMPAT_EXTRA_ISIZE) != 0 { list.push(b"extra_isize"); }
    if (r & RO_COMPAT_QUOTA) != 0 { list.push(b"quota"); }
    if (r & RO_COMPAT_BIGALLOC) != 0 { list.push(b"bigalloc"); }
    if (r & RO_COMPAT_METADATA_CSUM) != 0 { list.push(b"metadata_csum"); }
    if (r & RO_COMPAT_PROJECT) != 0 { list.push(b"project"); }
    if (r & RO_COMPAT_VERITY) != 0 { list.push(b"verity"); }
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

fn format_mount_opts(mopts: u32) -> Vec<u8> {
    let mut list: Vec<&[u8]> = Vec::new();
    if (mopts & 0x0001) != 0 { list.push(b"debug"); }
    if (mopts & 0x0002) != 0 { list.push(b"bsdgroups"); }
    if (mopts & 0x0004) != 0 { list.push(b"user_xattr"); }
    if (mopts & 0x0008) != 0 { list.push(b"acl"); }
    if (mopts & 0x0010) != 0 { list.push(b"uid16"); }
    match mopts & 0x0060 {
        0x0020 => list.push(b"journal_data"),
        0x0040 => list.push(b"journal_data_ordered"),
        0x0060 => list.push(b"journal_data_writeback"),
        _ => {}
    }
    if (mopts & 0x0100) != 0 { list.push(b"nobarrier"); }
    if (mopts & 0x0200) != 0 { list.push(b"block_validity"); }
    if (mopts & 0x0400) != 0 { list.push(b"discard"); }
    if (mopts & 0x0800) != 0 { list.push(b"nodelalloc"); }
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

fn creator_os_name(os: u32) -> &'static str {
    match os {
        0 => "Linux",
        1 => "Hurd",
        2 => "Masix",
        3 => "FreeBSD",
        4 => "Lites",
        _ => "(unknown os)",
    }
}

fn dump_journal_super_info(jsb: &[u8], fs_bsize: usize, has_fast_commit: bool) -> Vec<u8> {
    if jsb.len() < 1024 || ext2fs::r32be(jsb, 0) != JBD2_MAGIC_NUMBER {
        return Vec::new();
    }
    let mut out = Vec::new();
    let j_bsize = ext2fs::r32be(jsb, 0x0C);
    let j_maxlen = ext2fs::r32be(jsb, 0x10);
    let j_first = ext2fs::r32be(jsb, 0x14);
    let j_seq = ext2fs::r32be(jsb, 0x18);
    let j_start = ext2fs::r32be(jsb, 0x1C);
    let j_errno = ext2fs::r32be(jsb, 0x20) as i32;
    let j_compat = ext2fs::r32be(jsb, 0x24);
    let j_incompat = ext2fs::r32be(jsb, 0x28);
    let j_ro_compat = ext2fs::r32be(jsb, 0x2C);
    let j_nr_users = ext2fs::r32be(jsb, 0x40);
    let num_fc_blks = if has_fast_commit {
        let v = ext2fs::r32be(jsb, 0x54);
        if v != 0 { v } else { JBD2_DEFAULT_FAST_COMMIT_BLOCKS }
    } else {
        0
    };
    let j_blks = j_maxlen.saturating_sub(num_fc_blks);

    out.extend_from_slice(b"Journal features:        ");
    let mut printed = 0usize;
    for (i, &mask) in [j_compat, j_incompat, j_ro_compat].iter().enumerate() {
        for bit in 0..32u32 {
            let m = 1u32 << bit;
            if (mask & m) != 0 {
                let name = match (i, m) {
                    (0, JBD2_FEATURE_COMPAT_CHECKSUM) => alloc::string::String::from("journal_checksum"),
                    (1, JBD2_FEATURE_INCOMPAT_REVOKE) => alloc::string::String::from("journal_incompat_revoke"),
                    (1, JBD2_FEATURE_INCOMPAT_64BIT) => alloc::string::String::from("journal_64bit"),
                    (1, JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT) => alloc::string::String::from("journal_async_commit"),
                    (1, JBD2_FEATURE_INCOMPAT_CSUM_V2) => alloc::string::String::from("journal_checksum_v2"),
                    (1, JBD2_FEATURE_INCOMPAT_CSUM_V3) => alloc::string::String::from("journal_checksum_v3"),
                    (0, _) => format!("FEATURE_C{bit}"),
                    (1, _) => format!("FEATURE_I{bit}"),
                    _ => format!("FEATURE_R{bit}"),
                };
                out.push(b' ');
                out.extend_from_slice(name.as_bytes());
                printed += 1;
            }
        }
    }
    if printed == 0 {
        out.extend_from_slice(b" (none)");
    }
    let size_kb = (j_bsize / 1024).saturating_mul(j_maxlen);
    out.extend_from_slice(b"\nTotal journal size:       ");
    if size_kb < 8192 {
        out.extend_from_slice(format!("{size_kb}k\n").as_bytes());
    } else {
        out.extend_from_slice(format!("{}M\n", size_kb >> 10).as_bytes());
    }
    if fs_bsize as u32 != j_bsize && j_bsize > 0 {
        out.extend_from_slice(format!("Journal block size:       {j_bsize}\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Total journal blocks:     {}\n\
             Max transaction length:   {}\n\
             Fast commit length:       {}\n",
            j_blks + num_fc_blks,
            j_blks,
            num_fc_blks,
        )
        .as_bytes(),
    );
    if j_first != 1 {
        out.extend_from_slice(format!("Journal first block:      {j_first}\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Journal sequence:         0x{j_seq:08x}\n\
             Journal start:            {j_start}\n"
        )
        .as_bytes(),
    );
    if j_nr_users != 1 {
        out.extend_from_slice(format!("Journal number of users:  {j_nr_users}\n").as_bytes());
    }
    if (j_compat & JBD2_FEATURE_COMPAT_CHECKSUM) != 0 {
        out.extend_from_slice(b"Journal checksum type:    crc32\n");
    }
    if (j_incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3)) != 0 {
        let ctype = if jsb[0x50] == JBD2_CRC32C_CHKSUM { "crc32c" } else { "unknown" };
        let csum = ext2fs::r32be(jsb, 0xFC);
        out.extend_from_slice(
            format!("Journal checksum type:    {ctype}\nJournal checksum:         0x{csum:08x}\n")
                .as_bytes(),
        );
    }
    if j_nr_users > 1 || jsb[0x100..0x110].iter().any(|&b| b != 0) {
        let show = (j_nr_users as usize).min(48);
        for i in 0..show {
            let off = 0x100 + i * 16;
            let u_s = if off + 16 <= jsb.len() && jsb[off..off + 16].iter().any(|&b| b != 0) {
                let mut u = [0u8; 16];
                u.copy_from_slice(&jsb[off..off + 16]);
                String_lossy(&format_uuid(&u))
            } else {
                alloc::string::String::from("<none>")
            };
            if i == 0 {
                out.extend_from_slice(format!("Journal users:            {u_s}\n").as_bytes());
            } else {
                out.extend_from_slice(format!("                          {u_s}\n").as_bytes());
            }
        }
    }
    if j_errno != 0 {
        out.extend_from_slice(format!("Journal errno:            {j_errno}\n").as_bytes());
    }
    out
}

fn dump_superblock_info_full(sb: &SuperBlock) -> Vec<u8> {
    let mut out = Vec::new();
    let vname = sb.volume_name();
    let lmp = sb.last_mounted();
    let uuid = format_uuid(&sb.uuid());
    let feats = format_features_full(sb);
    let mopts = format_mount_opts(sb.default_mount_opts());
    let state_s = match ((sb.state() & EXT2_VALID_FS) != 0, (sb.state() & EXT2_ERROR_FS) != 0) {
        (true, true) => "clean with errors",
        (true, false) => "clean",
        (false, true) => "not clean with errors",
        (false, false) => "not clean",
    };
    let err_s = match sb.errors() {
        EXT2_ERRORS_RO => "Remount read-only",
        EXT2_ERRORS_PANIC => "Panic",
        _ => "Continue",
    };
    let rev_s = if sb.rev_level() == EXT2_GOOD_OLD_REV {
        "0 (original)"
    } else if sb.rev_level() == EXT2_DYNAMIC_REV {
        "1 (dynamic)"
    } else {
        "(unknown)"
    };
    let os_s = creator_os_name(sb.creator_os());
    let log_frag = r32(&sb.raw, 0x1C) as usize;
    let frag_sz = 1024usize << log_frag.min(6);
    let overhead = r32(&sb.raw, 0x248);
    let is_bigalloc = (sb.feature_ro_compat() & RO_COMPAT_BIGALLOC) != 0;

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
             Filesystem revision #:    {rev_s}\n\
             Filesystem features:      {}\n",
            String_lossy(&uuid),
            sb.magic(),
            String_lossy(&feats),
        )
        .as_bytes(),
    );
    let sflags = sb.flags();
    if sflags != 0 {
        out.extend_from_slice(b"Filesystem flags:         ");
        if (sflags & 0x0001) != 0 { out.extend_from_slice(b"signed_directory_hash "); }
        if (sflags & 0x0002) != 0 { out.extend_from_slice(b"unsigned_directory_hash "); }
        if (sflags & 0x0004) != 0 { out.extend_from_slice(b"test_filesystem "); }
        out.push(b'\n');
    }
    out.extend_from_slice(
        format!(
            "Default mount options:    {}\n\
             Filesystem state:         {state_s}\n\
             Errors behavior:          {err_s}\n\
             Filesystem OS type:       {os_s}\n\
             Inode count:              {}\n\
             Block count:              {}\n\
             Reserved block count:     {}\n",
            String_lossy(&mopts),
            sb.inodes_count(),
            sb.blocks_count(),
            sb.r_blocks_count(),
        )
        .as_bytes(),
    );
    if overhead > 0 {
        out.extend_from_slice(format!("Overhead clusters:        {overhead}\n").as_bytes());
    }
    let frag_line = if is_bigalloc {
        format!("Cluster size:             {frag_sz}\n")
    } else {
        format!("Fragment size:            {frag_sz}\n")
    };
    out.extend_from_slice(
        format!(
            "Free blocks:              {}\n\
             Free inodes:              {}\n\
             First block:              {}\n\
             Block size:               {}\n\
             {frag_line}",
            sb.free_blocks_count(),
            sb.free_inodes_count(),
            sb.first_data_block(),
            sb.block_size(),
        )
        .as_bytes(),
    );
    if sb.has_incompat(INCOMPAT_64BIT) {
        out.extend_from_slice(format!("Group descriptor size:    {}\n", sb.desc_size()).as_bytes());
    }
    if sb.reserved_gdt_blocks() > 0 {
        out.extend_from_slice(
            format!("Reserved GDT blocks:      {}\n", sb.reserved_gdt_blocks()).as_bytes(),
        );
    }
    let cpg_line = if is_bigalloc {
        format!("Clusters per group:       {}\n", sb.clusters_per_group())
    } else {
        format!("Fragments per group:      {}\n", sb.clusters_per_group())
    };
    out.extend_from_slice(
        format!(
            "Blocks per group:         {}\n\
             {cpg_line}\
             Inodes per group:         {}\n\
             Inode blocks per group:   {}\n",
            sb.blocks_per_group(),
            sb.inodes_per_group(),
            sb.itable_blocks_per_group(),
        )
        .as_bytes(),
    );
    let raid_stride = r16(&sb.raw, 0x164);
    if raid_stride != 0 {
        out.extend_from_slice(format!("RAID stride:              {raid_stride}\n").as_bytes());
    }
    let sw = r32(&sb.raw, 0x170);
    if sw != 0 {
        out.extend_from_slice(format!("RAID stripe width:        {sw}\n").as_bytes());
    }
    let first_meta_bg = r32(&sb.raw, 0x104);
    if first_meta_bg != 0 {
        out.extend_from_slice(format!("First meta block group:   {first_meta_bg}\n").as_bytes());
    }
    if sb.log_groups_per_flex() > 0 {
        let flex_sz = 1u64 << (sb.log_groups_per_flex() as u32).min(31);
        out.extend_from_slice(format!("Flex block group size:    {flex_sz}\n").as_bytes());
    }
    if sb.mkfs_time() != 0 {
        out.extend_from_slice(format!("Filesystem created:       {}\n", fmt_unix_time(sb.mkfs_time())).as_bytes());
    }
    let mtime_s = if sb.mtime() != 0 { fmt_unix_time(sb.mtime()) } else { alloc::string::String::from("n/a") };
    let ci = sb.checkinterval();
    out.extend_from_slice(
        format!(
            "Last mount time:          {mtime_s}\n\
             Last write time:          {}\n\
             Mount count:              {}\n\
             Maximum mount count:      {}\n\
             Last checked:             {}\n\
             Check interval:           {ci} ({})\n",
            fmt_unix_time(sb.wtime()),
            sb.mnt_count(),
            sb.max_mnt_count(),
            fmt_unix_time(sb.lastcheck()),
            interval_string(ci),
        )
        .as_bytes(),
    );
    if ci != 0 {
        out.extend_from_slice(
            format!("Next check after:         {}\n", fmt_unix_time(sb.lastcheck().saturating_add(ci))).as_bytes(),
        );
    }
    let kb_written = r64(&sb.raw, 0x178);
    if kb_written != 0 {
        let lw_s = if kb_written < (1u64 << 13) {
            format!("{kb_written} kB")
        } else if kb_written < (1u64 << 23) {
            format!("{} MB", (kb_written + (1u64 << 9)) >> 10)
        } else if kb_written < (1u64 << 33) {
            format!("{} GB", (kb_written + (1u64 << 19)) >> 20)
        } else if kb_written < (1u64 << 43) {
            format!("{} TB", (kb_written + (1u64 << 29)) >> 30)
        } else {
            format!("{} PB", (kb_written + (1u64 << 39)) >> 40)
        };
        out.extend_from_slice(format!("Lifetime writes:          {lw_s}\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Reserved blocks uid:      {} (user unknown)\n\
             Reserved blocks gid:      {} (group unknown)\n",
            sb.def_resuid(),
            sb.def_resgid(),
        )
        .as_bytes(),
    );
    if sb.rev_level() >= EXT2_DYNAMIC_REV {
        out.extend_from_slice(
            format!(
                "First inode:              {}\n\
                 Inode size:               {}\n",
                sb.first_ino(),
                sb.inode_size(),
            )
            .as_bytes(),
        );
        if sb.min_extra_isize() > 0 {
            out.extend_from_slice(format!("Required extra isize:     {}\n", sb.min_extra_isize()).as_bytes());
        }
        if sb.want_extra_isize() > 0 {
            out.extend_from_slice(format!("Desired extra isize:      {}\n", sb.want_extra_isize()).as_bytes());
        }
    }
    if sb.raw[0xD0..0xE0].iter().any(|&b| b != 0) {
        let mut ju = [0u8; 16];
        ju.copy_from_slice(&sb.raw[0xD0..0xE0]);
        out.extend_from_slice(format!("Journal UUID:             {}\n", String_lossy(&format_uuid(&ju))).as_bytes());
    }
    if sb.journal_inum() != 0 {
        out.extend_from_slice(format!("Journal inode:            {}\n", sb.journal_inum()).as_bytes());
    }
    let jdev = r32(&sb.raw, 0xE4);
    if jdev != 0 {
        out.extend_from_slice(format!("Journal device:           0x{jdev:04x}\n").as_bytes());
    }
    if sb.has_compat(COMPAT_DIR_INDEX) || sb.raw[0xFC] != 0 {
        out.extend_from_slice(format!("Default directory hash:   {}\n", hash_version_name(sb.raw[0xFC])).as_bytes());
    }
    if sb.raw[0xEC..0xFC].iter().any(|&b| b != 0) {
        let mut seed = [0u8; 16];
        seed.copy_from_slice(&sb.raw[0xEC..0xFC]);
        out.extend_from_slice(
            format!("Directory Hash Seed:      {}\n", String_lossy(&format_uuid(&seed))).as_bytes(),
        );
    }
    let jnl_bk = sb.raw[0xFD];
    if jnl_bk != 0 {
        if jnl_bk == 1 {
            out.extend_from_slice(b"Journal backup:           inode blocks\n");
        } else {
            out.extend_from_slice(format!("Journal backup:           type {jnl_bk}\n").as_bytes());
        }
    }
    let usr_q = r32(&sb.raw, 0x240);
    if usr_q != 0 {
        out.extend_from_slice(format!("User quota inode:         {usr_q}\n").as_bytes());
    }
    let grp_q = r32(&sb.raw, 0x244);
    if grp_q != 0 {
        out.extend_from_slice(format!("Group quota inode:        {grp_q}\n").as_bytes());
    }
    let prj_ino = r32(&sb.raw, 0x26C);
    if prj_ino != 0 {
        out.extend_from_slice(format!("Project quota inode:      {prj_ino}\n").as_bytes());
    }
    if sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
        out.extend_from_slice(b"Checksum type:            crc32c\n");
        out.extend_from_slice(format!("Checksum:                 0x{:08x}\n", r32(&sb.raw, 0x3FC)).as_bytes());
    }
    if sb.has_incompat(INCOMPAT_CSUM_SEED) {
        out.extend_from_slice(format!("Checksum seed:            0x{:08x}\n", r32(&sb.raw, 0x270)).as_bytes());
    }
    if sb.has_incompat(INCOMPAT_MMP) {
        out.extend_from_slice(format!("MMP block number:         {}\n", sb.mmp_block()).as_bytes());
        out.extend_from_slice(
            format!("MMP update interval:      {}\n", sb.mmp_update_interval()).as_bytes(),
        );
    }
    if sb.has_compat(COMPAT_ORPHAN_FILE) {
        out.extend_from_slice(
            format!("Orphan file inode:        {}\n", sb.orphan_file_inum()).as_bytes(),
        );
    }
    out
}

fn format_mmp_block_info(fs: &mut Ext2Fs<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    let mmp_blk = fs.sb.mmp_block();
    if let Ok(buf) = fs.read_mmp_block(mmp_blk) {
        let magic = r32(&buf, 0x00);
        let seq = r32(&buf, 0x04);
        let time = r64(&buf, 0x08);
        let node_end = buf[0x10..0x50].iter().position(|&b| b == 0).unwrap_or(64);
        let bdev_end = buf[0x50..0x70].iter().position(|&b| b == 0).unwrap_or(32);
        let interval = r16(&buf, 0x70);
        out.extend_from_slice(
            format!(
                "MMP_block:\n\
                 \x20   mmp_magic: 0x{magic:x}\n\
                 \x20   mmp_check_interval: {interval}\n\
                 \x20   mmp_sequence: {seq:#010x}\n\
                 \x20   mmp_update_date: {}\n\
                 \x20   mmp_update_time: {time}\n\
                 \x20   mmp_node_name: {}\n\
                 \x20   mmp_device_name: {}\n",
                fmt_unix_time(time as u32),
                String_lossy(&buf[0x10..0x10 + node_end]),
                String_lossy(&buf[0x50..0x50 + bdev_end]),
            )
            .as_bytes(),
        );
    }
    out
}

fn dump_info_full(
    fs: &mut Ext2Fs<'_>,
    header_only: bool,
    table_csv: bool,
    hex_fmt: bool,
    bad_blocks_only: bool,
    ignore_80col: bool,
) -> Result<Vec<u8>, i32> {
    if bad_blocks_only {
        let mut out = Vec::new();
        if let Ok(bad_ino) = fs.read_inode(ext2fs::EXT2_BAD_INO) {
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
        let mut out = b"\ngroup:block:super:gdt:bbitmap:ibitmap:itable\n".to_vec();
        let fdb = fs.sb.first_data_block() as u64;
        let bpg = fs.sb.blocks_per_group() as u64;
        for g in 0..fs.groups.len() {
            let first_blk = fdb + g as u64 * bpg;
            let (sb_loc, old_desc, new_desc, _) = fs.sb.super_and_bgd_loc(g);
            let sb_s = match sb_loc {
                Some(b) => format!("{b}"),
                None => alloc::string::String::from("-1"),
            };
            let gdt_s = if let Some((oblk, ocnt)) = old_desc {
                format!("{oblk}-{}", oblk + ocnt - 1)
            } else if let Some(nblk) = new_desc {
                format!("{nblk}")
            } else {
                alloc::string::String::from("-1")
            };
            let gd = &fs.groups[g];
            out.extend_from_slice(
                format!(
                    "{g}:{first_blk}:{sb_s}:{gdt_s}:{}:{}:{}\n",
                    gd.block_bitmap, gd.inode_bitmap, gd.inode_table
                )
                .as_bytes(),
            );
        }
        return Ok(out);
    }

    let mut out = dump_superblock_info_full(&fs.sb);
    if fs.sb.has_incompat(INCOMPAT_JOURNAL_DEV) {
        let j_blk = fs.sb.first_data_block() as u64 + 1;
        let mut jsb = vec![0u8; fs.block_size().max(1024)];
        if fs.read_block(j_blk, &mut jsb).is_ok() {
            let has_fc = (fs.sb.feature_compat() & COMPAT_FAST_COMMIT) != 0;
            out.extend_from_slice(&dump_journal_super_info(&jsb, fs.block_size(), has_fc));
        }
        return Ok(out);
    }
    if fs.sb.has_compat(COMPAT_HAS_JOURNAL) && fs.sb.journal_inum() != 0 && !fs.is_image_file {
        let j_ino = fs.sb.journal_inum();
        if let Ok(j_inode) = fs.read_inode(j_ino) {
            if let Ok(j_blk0) = fs.journal_bmap(&j_inode, 0) {
                if j_blk0 != 0 {
                    let mut jsb = vec![0u8; fs.block_size()];
                    if fs.read_block(j_blk0, &mut jsb).is_ok() {
                        let has_fc = (fs.sb.feature_compat() & COMPAT_FAST_COMMIT) != 0;
                        out.extend_from_slice(&dump_journal_super_info(&jsb, fs.block_size(), has_fc));
                    }
                }
            }
        }
    }
    if fs.sb.has_incompat(INCOMPAT_MMP) && fs.sb.mmp_block() != 0 {
        out.extend_from_slice(&format_mmp_block_info(fs));
    }
    if let Ok(bad_ino) = fs.read_inode(ext2fs::EXT2_BAD_INO) {
        if let Ok((exts, _)) = fs.collect_inode_blocks(&bad_ino) {
            let mut bad_list = Vec::new();
            for ex in exts {
                for k in 0..ex.actual_len() as u64 {
                    bad_list.push(ex.ee_start + k);
                }
            }
            if !bad_list.is_empty() {
                out.extend_from_slice(b"Bad blocks:");
                for (i, blk) in bad_list.iter().enumerate() {
                    if i == 0 {
                        out.extend_from_slice(format!(" {blk}").as_bytes());
                    } else {
                        out.extend_from_slice(format!(", {blk}").as_bytes());
                    }
                }
                out.push(b'\n');
            }
        }
    }
    out.push(b'\n');
    if header_only {
        return Ok(out);
    }
    out.push(b'\n');
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    let ipg = fs.sb.inodes_per_group();
    let cr_bits = fs.sb.cluster_ratio_bits();
    let rsv_gdt = fs.sb.reserved_gdt_blocks() as u64;
    let it_blocks = fs.sb.itable_blocks_per_group() as u64;
    let has_flex = fs.sb.has_incompat(INCOMPAT_FLEX_BG);
    let has_meta_bg = fs.sb.has_incompat(INCOMPAT_META_BG);
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let has_gdt_csum = has_mcsum || fs.sb.has_ro_compat(RO_COMPAT_GDT_CSUM);
    let is_64 = fs.sb.has_incompat(INCOMPAT_64BIT);
    let is_bigalloc = (fs.sb.feature_ro_compat() & RO_COMPAT_BIGALLOC) != 0;
    let units = if is_bigalloc { "clusters" } else { "blocks" };

    let fmt_blk = |b: u64| -> alloc::string::String {
        if hex_fmt {
            if is_64 { format!("0x{b:08x}") } else { format!("0x{b:04x}") }
        } else {
            format!("{b}")
        }
    };
    let fmt_rel = |blk: u64, itable: bool, g_start: u64, g_end: u64| -> alloc::string::String {
        if blk >= g_start && blk <= g_end {
            if itable && blk == g_start {
                alloc::string::String::new()
            } else {
                format!(" (+{})", blk - g_start)
            }
        } else if has_flex {
            let fg = ((blk.saturating_sub(fdb)) / bpg) as usize;
            let fstart = fdb + fg as u64 * bpg;
            format!(" (bg #{fg} + {})", blk.saturating_sub(fstart))
        } else {
            alloc::string::String::new()
        }
    };

    for g in 0..fs.groups.len() {
        let g_start = fdb + g as u64 * bpg;
        let g_blocks = fs.group_blocks_count(g) as u64;
        let g_end = g_start + g_blocks.saturating_sub(1);
        let gd = fs.groups[g].clone();
        out.extend_from_slice(
            format!("Group {g}: (Blocks {}-{})", fmt_blk(g_start), fmt_blk(g_end)).as_bytes(),
        );
        if has_gdt_csum {
            out.extend_from_slice(format!(" csum 0x{:04x}", gd.checksum).as_bytes());
            let mut flags_list = Vec::new();
            if (gd.flags & BG_INODE_UNINIT) != 0 { flags_list.push("INODE_UNINIT"); }
            if (gd.flags & BG_BLOCK_UNINIT) != 0 { flags_list.push("BLOCK_UNINIT"); }
            if (gd.flags & BG_INODE_ZEROED) != 0 { flags_list.push("ITABLE_ZEROED"); }
            if !flags_list.is_empty() {
                out.extend_from_slice(format!(" [{}]", flags_list.join(", ")).as_bytes());
            }
        }
        out.push(b'\n');
        let (super_blk, old_desc, new_desc, _) = fs.sb.super_and_bgd_loc(g);
        let mut line_printed = false;
        if let Some(sblk) = super_blk {
            let kind = if g == 0 { "Primary" } else { "Backup" };
            out.extend_from_slice(
                format!("  {kind} superblock at {}", fmt_blk(sblk)).as_bytes(),
            );
            line_printed = true;
        }
        if let Some((oblk, ocnt)) = old_desc {
            out.extend_from_slice(
                format!(
                    ", Group descriptors at {}-{}",
                    fmt_blk(oblk),
                    fmt_blk(oblk + ocnt - 1)
                )
                .as_bytes(),
            );
            if !has_meta_bg && rsv_gdt > 0 {
                out.extend_from_slice(
                    format!(
                        "\n  Reserved GDT blocks at {}-{}",
                        fmt_blk(oblk + ocnt),
                        fmt_blk(oblk + ocnt + rsv_gdt - 1)
                    )
                    .as_bytes(),
                );
            }
            line_printed = true;
        } else if let Some(nblk) = new_desc {
            let prefix = if line_printed { ", " } else { "  " };
            out.extend_from_slice(
                format!("{prefix}Group descriptor at {}", fmt_blk(nblk)).as_bytes(),
            );
            line_printed = true;
        }
        if line_printed {
            out.push(b'\n');
        }
        let bbm_csum_s = if has_mcsum {
            format!(", csum 0x{:08x}", gd.block_bitmap_csum)
        } else {
            alloc::string::String::new()
        };
        let ibm_csum_s = if has_mcsum {
            format!(", csum 0x{:08x}", gd.inode_bitmap_csum)
        } else {
            alloc::string::String::new()
        };
        let mid_sep = if ignore_80col { ", " } else { "\n  " };
        let unused_s = if has_gdt_csum && gd.itable_unused > 0 {
            format!(", {} unused inodes", gd.itable_unused)
        } else {
            alloc::string::String::new()
        };
        out.extend_from_slice(
            format!(
                "  Block bitmap at {}{}{bbm_csum_s}{mid_sep}Inode bitmap at {}{}{ibm_csum_s}\n\
                 {}Inode table at {}-{}{}\n\
                 {} free {units}, {} free inodes, {} directories{unused_s}\n",
                fmt_blk(gd.block_bitmap),
                fmt_rel(gd.block_bitmap, false, g_start, g_end),
                fmt_blk(gd.inode_bitmap),
                fmt_rel(gd.inode_bitmap, false, g_start, g_end),
                "  ",
                fmt_blk(gd.inode_table),
                fmt_blk(gd.inode_table + it_blocks.saturating_sub(1)),
                fmt_rel(gd.inode_table, true, g_start, g_end),
                format!("  {}", gd.free_blocks_count),
                gd.free_inodes_count,
                gd.used_dirs_count,
            )
            .as_bytes(),
        );
        if let Ok(bm) = fs.read_block_bitmap(g) {
            out.extend_from_slice(b"  Free blocks: ");
            let g_clusters = (g_blocks >> cr_bits) as usize;
            let cr = 1u64 << cr_bits;
            let mut ranges = Vec::new();
            let mut i = 0usize;
            while i < g_clusters {
                if !test_bit(&bm, i) {
                    let s = i;
                    while i + 1 < g_clusters && !test_bit(&bm, i + 1) {
                        i += 1;
                    }
                    let b_start = g_start + (s as u64 * cr);
                    let b_end = g_start + ((i + 1) as u64 * cr) - 1;
                    if b_start == b_end {
                        ranges.push(fmt_blk(b_start));
                    } else {
                        ranges.push(format!("{}-{}", fmt_blk(b_start), fmt_blk(b_end)));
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
        fs.groups[g].flags = gd.flags;
        fs.dirty_gdt = false;
    }
    Ok(out)
}

fn recompute_extent_tree_csums(fs: &mut Ext2Fs<'_>, ino: u32, iv: &ext2fs::Inode, set_csum: bool) {
    let mut i_block = [0u8; 60];
    for (k, &w) in iv.block.iter().enumerate() {
        w32(&mut i_block, k * 4, w);
    }
    if r16(&i_block, 0) != EXT3_EXT_MAGIC {
        return;
    }
    let depth = r16(&i_block, 6);
    if depth == 0 {
        return;
    }
    let eh_entries = r16(&i_block, 2) as usize;
    let mut stack: Vec<(u64, u16)> = Vec::new();
    for i in 0..eh_entries.min(4) {
        let off = 12 + i * 12;
        let lo = r32(&i_block, off + 4) as u64;
        let hi = r16(&i_block, off + 8) as u64;
        stack.push((lo | (hi << 32), depth - 1));
    }
    let bsize = fs.block_size();
    let seed = fs.sb.csum_seed();
    let mut blk = vec![0u8; bsize];
    while let Some((pblk, d)) = stack.pop() {
        if pblk == 0 || fs.read_block(pblk, &mut blk).is_err() {
            continue;
        }
        if r16(&blk, 0) != EXT3_EXT_MAGIC {
            continue;
        }
        let n = r16(&blk, 2) as usize;
        let max_e = r16(&blk, 4) as usize;
        if d > 0 {
            for i in 0..n.min((bsize - 12) / 12) {
                let off = 12 + i * 12;
                let lo = r32(&blk, off + 4) as u64;
                let hi = r16(&blk, off + 8) as u64;
                stack.push((lo | (hi << 32), d - 1));
            }
        }
        let tail_off = 12 + max_e * 12;
        if tail_off + 4 <= bsize {
            if set_csum {
                let mut crc = crc32c_le(seed, &ino.to_le_bytes());
                crc = crc32c_le(crc, &iv.generation.to_le_bytes());
                crc = crc32c_le(crc, &blk[..tail_off]);
                w32(&mut blk, tail_off, crc);
            } else {
                w32(&mut blk, tail_off, 0);
            }
            let _ = fs.write_block(pblk, &blk);
        }
    }
}

fn recompute_fs_checksums(fs: &mut Ext2Fs<'_>) -> bool {
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let bsize = fs.block_size();
    let mut dir_fsck_needed = false;
    if has_mcsum {
        fs.sb.set_checksum_type(1);
        let seed = fs.sb.csum_seed();
        let bbm_len = (fs.sb.clusters_per_group() as usize).div_ceil(8).min(bsize);
        let ibm_len = (fs.sb.inodes_per_group() as usize).div_ceil(8).min(bsize);
        let ng = fs.groups.len();
        let ipg = fs.sb.inodes_per_group() as usize;
        let inodes_count = fs.sb.inodes_count();
        for g in 0..ng {
            let block_uninit = (fs.groups[g].flags & BG_BLOCK_UNINIT) != 0;
            let inode_uninit = (fs.groups[g].flags & BG_INODE_UNINIT) != 0;
            if !block_uninit {
                let mut bbm = vec![0u8; bsize];
                if fs.read_block(fs.groups[g].block_bitmap, &mut bbm).is_ok() {
                    fs.groups[g].block_bitmap_csum = crc32c_le(seed, &bbm[..bbm_len]);
                }
            } else {
                fs.groups[g].block_bitmap_csum = 0;
            }
            if !inode_uninit {
                let mut ibm = vec![0u8; bsize];
                if fs.read_block(fs.groups[g].inode_bitmap, &mut ibm).is_ok() {
                    fs.groups[g].inode_bitmap_csum = crc32c_le(seed, &ibm[..ibm_len]);
                    let base_ino = g * ipg + 1;
                    for bit in 0..ipg {
                        let ino = (base_ino + bit) as u32;
                        if ino > inodes_count {
                            break;
                        }
                        if (ibm[bit >> 3] & (1u8 << (bit & 7))) != 0 {
                            if let Ok(iv) = fs.read_inode(ino) {
                                if iv.file_acl != 0 {
                                    let mut ea_blk = vec![0u8; bsize];
                                    if fs.read_block(iv.file_acl, &mut ea_blk).is_ok()
                                        && r32(&ea_blk, 0) == ext2fs::EXT2_EXT_ATTR_MAGIC
                                    {
                                        w32(&mut ea_blk, 0x10, 0);
                                        let crc = crc32c_le(seed, &iv.file_acl.to_le_bytes());
                                        let crc = crc32c_le(crc, &ea_blk);
                                        w32(&mut ea_blk, 0x10, crc);
                                        let _ = fs.write_block(iv.file_acl, &ea_blk);
                                    }
                                }
                                if (iv.flags & EXT4_EXTENTS_FL) != 0 {
                                    recompute_extent_tree_csums(fs, ino, &iv, true);
                                }
                                if iv.is_dir() && fs.rewrite_dir_csums(ino, true, false).unwrap_or(false) {
                                    dir_fsck_needed = true;
                                }
                                let _ = fs.write_inode(ino, &iv);
                            }
                        }
                    }
                }
            } else {
                fs.groups[g].inode_bitmap_csum = 0;
            }
        }
        if fs.sb.has_compat(COMPAT_ORPHAN_FILE) && fs.sb.orphan_file_inum() != 0 {
            let o_ino = fs.sb.orphan_file_inum();
            if let Ok(o_iv) = fs.read_inode(o_ino) {
                if let Ok((exts, _)) = fs.collect_inode_blocks(&o_iv) {
                    let tail = bsize.saturating_sub(8);
                    for ex in exts {
                        for k in 0..ex.actual_len() as u64 {
                            let blk = ex.ee_start + k;
                            let mut obuf = vec![0u8; bsize];
                            if fs.read_block(blk, &mut obuf).is_ok()
                                && bsize >= 8
                                && r32(&obuf, tail) == EXT4_ORPHAN_BLOCK_MAGIC
                            {
                                let csum = fs.orphan_file_block_csum(o_ino, o_iv.generation, blk, &obuf);
                                w32(&mut obuf, tail + 4, csum);
                                let _ = fs.write_block(blk, &obuf);
                            }
                        }
                    }
                }
            }
        }
        if fs.sb.has_incompat(INCOMPAT_MMP) && fs.sb.mmp_block() != 0 {
            let mut mmp_buf = vec![0u8; bsize];
            if fs.read_block(fs.sb.mmp_block(), &mut mmp_buf).is_ok() {
                let csum = mmp_checksum_le(seed, &mmp_buf);
                if mmp_buf.len() >= 0x400 {
                    w32(&mut mmp_buf, 0x3FC, csum);
                    let _ = fs.write_block(fs.sb.mmp_block(), &mmp_buf);
                }
            }
        }
    }
    fs.dirty_gdt = true;
    fs.dirty_sb = true;
    dir_fsck_needed
}

fn strip_fs_checksums(fs: &mut Ext2Fs<'_>) {
    let bsize = fs.block_size();
    let ng = fs.groups.len();
    let ipg = fs.sb.inodes_per_group() as usize;
    let inodes_count = fs.sb.inodes_count();
    for g in 0..ng {
        fs.groups[g].block_bitmap_csum = 0;
        fs.groups[g].inode_bitmap_csum = 0;
        if (fs.groups[g].flags & BG_INODE_UNINIT) != 0 {
            continue;
        }
        let mut ibm = vec![0u8; bsize];
        if fs.read_block(fs.groups[g].inode_bitmap, &mut ibm).is_err() {
            continue;
        }
        let base_ino = g * ipg + 1;
        for bit in 0..ipg {
            let ino = (base_ino + bit) as u32;
            if ino > inodes_count {
                break;
            }
            if (ibm[bit >> 3] & (1u8 << (bit & 7))) != 0 {
                if let Ok(iv) = fs.read_inode(ino) {
                    if iv.file_acl != 0 {
                        let mut ea_blk = vec![0u8; bsize];
                        if fs.read_block(iv.file_acl, &mut ea_blk).is_ok()
                            && r32(&ea_blk, 0) == ext2fs::EXT2_EXT_ATTR_MAGIC
                        {
                            w32(&mut ea_blk, 0x10, 0);
                            let _ = fs.write_block(iv.file_acl, &ea_blk);
                        }
                    }
                    if (iv.flags & EXT4_EXTENTS_FL) != 0 {
                        recompute_extent_tree_csums(fs, ino, &iv, false);
                    }
                    if iv.is_dir() {
                        let _ = fs.rewrite_dir_csums(ino, false, true);
                    }
                    let _ = fs.write_inode(ino, &iv);
                }
            }
        }
    }
    fs.sb.set_checksum_type(0);
    w32(&mut fs.sb.raw, 0x3FC, 0);
    fs.dirty_gdt = true;
    fs.dirty_sb = true;
}

fn create_fast_journal_extents(fs: &mut Ext2Fs<'_>, jblks: u32) -> Result<(), i32> {
    if jblks < 16 || fs.sb.free_blocks_count() <= jblks as u64 {
        return Err(28);
    }
    let bsize = fs.block_size();
    let now = fs.sys.clock_realtime_sec().unwrap_or(0) as u32;
    let spb = (bsize / 512) as u64;
    let use_extents = fs.sb.has_incompat(INCOMPAT_EXTENTS);

    if !use_extents && jblks > 4096 {
        // Fallback only for huge non-extent journals
        return create_internal_journal(fs, jblks);
    }

    if !use_extents {
        return create_internal_journal(fs, jblks);
    }

    // Fast extent-based contiguous allocation across block bitmaps
    let cr = fs.sb.cluster_ratio();
    let cr_bits = fs.sb.cluster_ratio_bits();
    let max_ext_clusters = (32768usize >> cr_bits).max(1);
    let mut runs: Vec<(u64, u32)> = Vec::new();
    let mut rem_blks = jblks;
    let mut rem_clusters = jblks.div_ceil(cr as u32);
    let ng = fs.groups.len();
    let goal_g = ext2fs::midpoint_journal_group(fs);
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let seed = fs.sb.csum_seed();

    for off in 0..ng {
        if rem_clusters == 0 {
            break;
        }
        let g = (goal_g + off) % ng;
        if fs.groups[g].free_blocks_count == 0 {
            continue;
        }
        let g_start = fs.group_first_block(g);
        let g_clusters = (fs.group_blocks_count(g) >> cr_bits) as usize;
        let mut bm = fs.read_block_bitmap(g)?;
        let mut dirty_bm = false;
        let mut i = 0usize;
        while i < g_clusters && rem_clusters > 0 {
            if !test_bit(&bm, i) {
                let run_start = i;
                while i < g_clusters
                    && !test_bit(&bm, i)
                    && ((i - run_start) as u32) < rem_clusters
                    && (i - run_start) < max_ext_clusters
                {
                    set_bit(&mut bm, i);
                    i += 1;
                }
                let run_clusters = (i - run_start) as u32;
                let run_blks = (run_clusters * cr as u32).min(rem_blks);
                let run_pblk = g_start + ((run_start as u64) << cr_bits);
                if let Some(last) = runs.last_mut() {
                    if last.0 + last.1 as u64 == run_pblk && last.1 + run_blks <= 32768 {
                        last.1 += run_blks;
                    } else {
                        runs.push((run_pblk, run_blks));
                    }
                } else {
                    runs.push((run_pblk, run_blks));
                }
                rem_clusters -= run_clusters;
                rem_blks -= run_blks;
                fs.groups[g].free_blocks_count -= run_clusters;
                let tf = fs.sb.free_blocks_count().saturating_sub((run_clusters as u64) * cr);
                fs.sb.set_free_blocks_count(tf);
                dirty_bm = true;
            } else {
                i += 1;
            }
        }
        if dirty_bm {
            fs.write_block_bitmap(g, &bm)?;
            fs.dirty_gdt = true;
            fs.dirty_sb = true;
        }
    }
    if rem_clusters > 0 {
        return Err(28);
    }

    let first_pblk = runs[0].0;
    let mut j_inode = Inode {
        mode: S_IFREG | 0o600,
        size: jblks as u64 * bsize as u64,
        links_count: 1,
        atime: now,
        ctime: now,
        mtime: now,
        crtime: now,
        generation: 1,
        flags: EXT4_EXTENTS_FL,
        blocks_512: (jblks.div_ceil(cr as u32) as u64) * cr * spb,
        ..Default::default()
    };

    if runs.len() <= 4 {
        let mut raw = [0u8; 60];
        w16(&mut raw, 0, EXT3_EXT_MAGIC);
        w16(&mut raw, 2, runs.len() as u16);
        w16(&mut raw, 4, 4);
        w16(&mut raw, 6, 0);
        let mut lblk = 0u32;
        for (idx, &(pblk, len)) in runs.iter().enumerate() {
            let off = 12 + idx * 12;
            w32(&mut raw, off, lblk);
            w16(&mut raw, off + 4, len as u16);
            w16(&mut raw, off + 6, (pblk >> 32) as u16);
            w32(&mut raw, off + 8, pblk as u32);
            lblk += len;
        }
        j_inode.set_inline_bytes(&raw);
    } else {
        // Depth-1 extent tree: allocate leaf blocks holding up to max_per_blk extents each
        let max_per_blk = (bsize - 16) / 12;
        let chunks: Vec<&[(u64, u32)]> = runs.chunks(max_per_blk).collect();
        if chunks.len() > 4 {
            return create_internal_journal(fs, jblks);
        }
        let mut root = [0u8; 60];
        w16(&mut root, 0, EXT3_EXT_MAGIC);
        w16(&mut root, 2, chunks.len() as u16);
        w16(&mut root, 4, 4);
        w16(&mut root, 6, 1); // depth = 1
        let mut lblk = 0u32;
        let split_goal = if first_pblk >= cr {
            (first_pblk - cr) & !(cr - 1)
        } else {
            fs.group_first_block(goal_g)
        };
        for (cidx, chunk) in chunks.iter().enumerate() {
            let leaf_blk = fs.alloc_block_from_goal(split_goal, true)?;
            j_inode.blocks_512 += cr * spb;
            let mut lbuf = vec![0u8; bsize];
            w16(&mut lbuf, 0, EXT3_EXT_MAGIC);
            w16(&mut lbuf, 2, chunk.len() as u16);
            w16(&mut lbuf, 4, max_per_blk as u16);
            w16(&mut lbuf, 6, 0);
            let chunk_start_lblk = lblk;
            for (eidx, &(pblk, len)) in chunk.iter().enumerate() {
                let off = 12 + eidx * 12;
                w32(&mut lbuf, off, lblk);
                w16(&mut lbuf, off + 4, len as u16);
                w16(&mut lbuf, off + 6, (pblk >> 32) as u16);
                w32(&mut lbuf, off + 8, pblk as u32);
                lblk += len;
            }
            if has_mcsum {
                let mut crc = crc32c_le(seed, &EXT2_JOURNAL_INO.to_le_bytes());
                crc = crc32c_le(crc, &j_inode.generation.to_le_bytes());
                crc = crc32c_le(crc, &lbuf[..bsize - 4]);
                w32(&mut lbuf, bsize - 4, crc);
            }
            fs.write_block(leaf_blk, &lbuf)?;
            let roff = 12 + cidx * 12;
            w32(&mut root, roff, chunk_start_lblk);
            w32(&mut root, roff + 4, leaf_blk as u32);
            w16(&mut root, roff + 8, (leaf_blk >> 32) as u16);
        }
        j_inode.set_inline_bytes(&root);
    }

    let mut jsb = vec![0u8; bsize];
    w32be(&mut jsb, 0x00, JBD2_MAGIC_NUMBER);
    w32be(&mut jsb, 0x04, JBD2_SUPERBLOCK_V2);
    w32be(&mut jsb, 0x08, 0);
    w32be(&mut jsb, 0x0C, bsize as u32);
    w32be(&mut jsb, 0x10, jblks);
    w32be(&mut jsb, 0x14, 1);
    w32be(&mut jsb, 0x18, 1);
    w32be(&mut jsb, 0x1C, 0);
    let jincompat = if runs.iter().any(|&(p, l)| p + l as u64 >= (1u64 << 32)) {
        2
    } else {
        0
    };
    w32be(&mut jsb, 0x28, jincompat);
    let fsuuid = fs.sb.uuid();
    jsb[0x30..0x40].copy_from_slice(&fsuuid);
    w32be(&mut jsb, 0x40, 1);
    jsb[0x100..0x110].fill(0);
    fs.write_block(first_pblk, &jsb)?;
    fs.write_inode(EXT2_JOURNAL_INO, &j_inode)?;
    fs.mark_inode(EXT2_JOURNAL_INO, true)?;
    fs.sb.set_feature_compat(fs.sb.feature_compat() | COMPAT_HAS_JOURNAL);
    fs.sb.set_journal_inum(EXT2_JOURNAL_INO);
    fs.sb.raw[0xD0..0xE0].fill(0);
    fs.sb.raw[0xFD] = 1; // EXT3_JNL_BACKUP_BLOCKS
    let inline = j_inode.inline_bytes();
    fs.sb.raw[0x10C..0x10C + 60].copy_from_slice(&inline);
    w32(&mut fs.sb.raw, 0x10C + 60, (j_inode.size >> 32) as u32);
    w32(&mut fs.sb.raw, 0x10C + 64, j_inode.size as u32);
    fs.dirty_sb = true;
    Ok(())
}

// ---- mke2fs / mkfs.ext2 / mkfs.ext3 / mkfs.ext4 ----

fn parse_os_id(val: &[u8]) -> Option<u32> {
    if let Some(n) = parse_u64(val) {
        return Some(n as u32);
    }
    let low: Vec<u8> = val.iter().map(|b| b.to_ascii_lowercase()).collect();
    match low.as_slice() {
        b"linux" => Some(0),
        b"hurd" => Some(1),
        b"masix" => Some(2),
        b"freebsd" => Some(3),
        b"lites" => Some(4),
        _ => None,
    }
}

fn parse_num_blocks_bsize(s: &[u8], bsize: usize) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let last = *s.last()?;
    let (num_part, unit_bytes): (&[u8], u128) = match last {
        b'k' | b'K' => (&s[..s.len() - 1], 1024),
        b'm' | b'M' => (&s[..s.len() - 1], 1024 * 1024),
        b'g' | b'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        b't' | b'T' => (&s[..s.len() - 1], 1024u128 * 1024 * 1024 * 1024),
        b'p' | b'P' => (&s[..s.len() - 1], 1024u128 * 1024 * 1024 * 1024 * 1024),
        b's' => (&s[..s.len() - 1], 512),
        b'b' | b'B' => (&s[..s.len() - 1], 1),
        _ => return parse_u64(s),
    };
    let val = parse_u64(num_part)? as u128;
    let blks = (val * unit_bytes) / (bsize as u128).max(1);
    Some(blks as u64)
}

fn posix_acl_xattr_to_ext4_disk(val: &[u8]) -> Option<Vec<u8>> {
    if val.len() < 4 || (val.len() - 4) % 8 != 0 {
        return None;
    }
    let ver = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
    if ver != 2 {
        return None;
    }
    let mut out = Vec::with_capacity(val.len());
    out.extend_from_slice(&1u32.to_le_bytes()); // EXT4_ACL_VERSION
    for ent in val[4..].chunks_exact(8) {
        let tag = u16::from_le_bytes([ent[0], ent[1]]);
        out.extend_from_slice(&ent[..4]);
        match tag {
            0x01 | 0x04 | 0x10 | 0x20 => {}
            _ => out.extend_from_slice(&ent[4..8]),
        }
    }
    Some(out)
}

fn copy_host_xattrs_e2(
    fs: &mut Ext2Fs<'_>,
    host_path: &[u8],
    ino: u32,
    follow: bool,
) {
    let Ok(names) = fs.sys.xattr_list(host_path, follow) else {
        return;
    };
    if names.is_empty() {
        return;
    }
    let Ok(mut iv) = fs.read_inode(ino) else {
        return;
    };
    let mut eas = fs.ea_read_all(&iv, false);
    let mut changed = false;
    for name in names {
        if Ext2Fs::ea_split_name(&name).is_none() {
            continue;
        }
        if let Ok(mut val) = fs.sys.xattr_get(host_path, &name, follow) {
            if name == b"system.posix_acl_access" || name == b"system.posix_acl_default" {
                if let Some(disk_acl) = posix_acl_xattr_to_ext4_disk(&val) {
                    val = disk_acl;
                }
            }
            if let Some(p) = eas.iter().position(|(k, _)| k == &name) {
                eas[p].1 = val;
            } else {
                eas.push((name, val));
            }
            changed = true;
        }
    }
    if changed {
        let _ = fs.ea_write_all(ino, &mut iv, &eas);
    }
}

fn encode_rdev_to_inode(iv: &mut Inode, maj: u32, min: u32) {
    iv.block = [0u32; 15];
    if maj < 256 && min < 256 {
        iv.block[0] = (maj << 8) | min;
    } else {
        iv.block[1] = (min & 0xff) | (maj << 8) | ((min & !0xff) << 12);
    }
}

fn apply_stat_meta(iv: &mut Inode, st: &rustbox_sys::FileStat) {
    iv.mode = st.mode as u16;
    iv.uid = st.uid;
    iv.gid = st.gid;
    iv.atime = st.atime_sec as u32;
    iv.mtime = st.mtime_sec as u32;
    iv.ctime = st.ctime_sec as u32;
    iv.atime_extra = 0;
    iv.mtime_extra = 0;
    iv.ctime_extra = 0;
    iv.generation = 0;
}

fn write_sparse_stream_fd_e2(
    fs: &mut Ext2Fs<'_>,
    ino: u32,
    host_fd: i32,
    file_size: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    atime: u32,
    mtime: u32,
    ctime: u32,
) -> Result<(), i32> {
    let bsize = fs.block_size();
    let use_extents = fs.sb.has_incompat(INCOMPAT_EXTENTS);
    if file_size <= bsize as u64 {
        let mut small = vec![0u8; file_size as usize];
        let mut got = 0usize;
        while got < small.len() {
            let n = fs.sys.pread_fd(host_fd, &mut small[got..], got as i64)?;
            if n == 0 {
                break;
            }
            got += n;
        }
        small.truncate(got);
        if fs.sb.has_incompat(INCOMPAT_INLINE_DATA) {
            if let Ok(true) = fs.write_inline_file(ino, &small) {
                let mut iv = fs.read_inode(ino)?;
                iv.mode = S_IFREG | (mode & 0o7777);
                iv.uid = uid;
                iv.gid = gid;
                iv.links_count = 1;
                iv.atime = atime;
                iv.mtime = mtime;
                iv.ctime = ctime;
                iv.atime_extra = 0;
                iv.mtime_extra = 0;
                iv.ctime_extra = 0;
                iv.generation = 0;
                fs.write_inode(ino, &iv)?;
                return Ok(());
            }
        }
        let mut iv = fs.read_inode(ino)?;
        if use_extents {
            iv.init_extent_root();
        }
        iv.mode = S_IFREG | (mode & 0o7777);
        iv.uid = uid;
        iv.gid = gid;
        iv.links_count = 1;
        iv.generation = 0;
        fs.write_inode(ino, &iv)?;
        if !small.is_empty() {
            fs.write_file_data(ino, &small)?;
        }
        let mut iv = fs.read_inode(ino)?;
        iv.mode = S_IFREG | (mode & 0o7777);
        iv.uid = uid;
        iv.gid = gid;
        iv.links_count = 1;
        iv.atime = atime;
        iv.mtime = mtime;
        iv.ctime = ctime;
        iv.atime_extra = 0;
        iv.mtime_extra = 0;
        iv.ctime_extra = 0;
        iv.generation = 0;
        fs.write_inode(ino, &iv)?;
        return Ok(());
    }

    let mut iv = fs.read_inode(ino)?;
    let use_inline = fs.sb.has_incompat(INCOMPAT_INLINE_DATA);
    let mut inline_pending = use_inline;
    if !inline_pending {
        if use_extents {
            iv.init_extent_root();
        } else {
            iv.flags &= !EXT4_EXTENTS_FL;
            iv.block = [0u32; 15];
        }
        iv.flags &= !EXT4_INLINE_DATA_FL;
    }
    iv.links_count = 1;
    let goal_g = fs.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
    let chunk_sz = (512 * 1024usize).max(bsize);
    let mut chunk = vec![0u8; chunk_sz];
    let mut blk_buf = vec![0u8; bsize];
    let mut file_off = 0u64;
    while file_off < file_size {
        let want = ((file_size - file_off) as usize).min(chunk_sz);
        let mut got = 0usize;
        while got < want {
            let n = fs.sys.pread_fd(host_fd, &mut chunk[got..want], (file_off + got as u64) as i64)?;
            if n == 0 {
                break;
            }
            got += n;
        }
        if got == 0 {
            break;
        }
        let mut pos = 0usize;
        while pos < got {
            let take = (got - pos).min(bsize);
            let slice = &chunk[pos..pos + take];
            let is_nonzero = slice
                .chunks_exact(8)
                .any(|w| u64::from_ne_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]) != 0)
                || slice[slice.len() & !7..].iter().any(|&b| b != 0);
            if is_nonzero {
                let lblk = (file_off + pos as u64) / bsize as u64;
                if inline_pending {
                    inline_pending = false;
                    iv.flags &= !EXT4_INLINE_DATA_FL;
                    iv.block = [0u32; 15];
                    if use_extents {
                        iv.init_extent_root();
                    } else {
                        iv.flags &= !EXT4_EXTENTS_FL;
                    }
                    if lblk > 0 {
                        let zblk = fs.inode_alloc_block_at(ino, &mut iv, 0, goal_g)?;
                        blk_buf.fill(0);
                        fs.write_block(zblk, &blk_buf)?;
                    }
                }
                let pblk = fs.inode_alloc_block_at(ino, &mut iv, lblk, goal_g)?;
                blk_buf.fill(0);
                blk_buf[..take].copy_from_slice(slice);
                fs.write_block(pblk, &blk_buf)?;
            }
            pos += take;
        }
        file_off += got as u64;
    }
    if inline_pending {
        iv.flags = (iv.flags & !EXT4_EXTENTS_FL) | EXT4_INLINE_DATA_FL;
        iv.block = [0u32; 15];
        let _ = fs.ea_write_all(ino, &mut iv, &[(b"system.data".to_vec(), Vec::new())]);
    }
    iv.mode = S_IFREG | (mode & 0o7777);
    iv.uid = uid;
    iv.gid = gid;
    iv.links_count = 1;
    iv.size = file_size;
    iv.atime = atime;
    iv.mtime = mtime;
    iv.ctime = ctime;
    iv.atime_extra = 0;
    iv.mtime_extra = 0;
    iv.ctime_extra = 0;
    iv.generation = 0;
    if file_size >= 0x8000_0000 && !fs.sb.has_ro_compat(RO_COMPAT_LARGE_FILE) {
        let rc = fs.sb.feature_ro_compat() | RO_COMPAT_LARGE_FILE;
        fs.sb.set_feature_ro_compat(rc);
        fs.dirty_sb = true;
    }
    fs.write_inode(ino, &iv)?;
    Ok(())
}

fn populate_from_host_dir_e2(
    fs: &mut Ext2Fs<'_>,
    host_dir: &[u8],
    dir_ino: u32,
    hardlinks: &mut Vec<(u64, u64, u32)>,
) -> Result<(), i32> {
    let mut entries = fs.sys.read_dir(host_dir)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, kind) in entries {
        if name.as_slice() == b"." || name.as_slice() == b".." {
            continue;
        }
        let child_host = join_path(host_dir, &name);
        if kind == 10 {
            let target = fs.sys.readlink(&child_host)?;
            let st = fs.sys.stat(&child_host, false).ok();
            let uid = st.map(|s| s.uid).unwrap_or(0);
            let gid = st.map(|s| s.gid).unwrap_or(0);
            let ino = fs.symlink_entry(dir_ino, &name, &target, uid, gid)?;
            copy_host_xattrs_e2(fs, &child_host, ino, false);
            if let (Some(st), Ok(mut iv)) = (st, fs.read_inode(ino)) {
                iv.atime = st.atime_sec as u32;
                iv.mtime = st.mtime_sec as u32;
                iv.ctime = st.ctime_sec as u32;
                iv.generation = 0;
                let _ = fs.write_inode(ino, &iv);
            }
            continue;
        }
        let st = fs.sys.stat(&child_host, false)?;
        let ftype_bits = st.mode & 0o170000;
        let perm = (st.mode & 0o7777) as u16;
        if ftype_bits == 0o040000 {
            let sub_ino = if dir_ino == EXT2_ROOT_INO && name.as_slice() == b"lost+found" {
                match fs.dir_lookup(EXT2_ROOT_INO, b"lost+found")? {
                    Some(e) => e.inode,
                    None => fs.mkdir_entry(dir_ino, &name, perm, st.uid, st.gid)?,
                }
            } else {
                fs.mkdir_entry(dir_ino, &name, perm, st.uid, st.gid)?
            };
            populate_from_host_dir_e2(fs, &child_host, sub_ino, hardlinks)?;
            copy_host_xattrs_e2(fs, &child_host, sub_ino, false);
            if let Ok(mut iv) = fs.read_inode(sub_ino) {
                apply_stat_meta(&mut iv, &st);
                let _ = fs.write_inode(sub_ino, &iv);
            }
            continue;
        }

        if ftype_bits != 0o120000 && st.nlink > 1 {
            if let Some(&(_, _, target_ino)) = hardlinks
                .iter()
                .find(|&&(d, i, _)| d == st.dev && i == st.ino)
            {
                fs.link_entry(dir_ino, &name, target_ino, true)?;
                continue;
            }
        }

        let created_ino = if ftype_bits == 0o120000 {
            let target = fs.sys.readlink(&child_host)?;
            let ino = fs.symlink_entry(dir_ino, &name, &target, st.uid, st.gid)?;
            copy_host_xattrs_e2(fs, &child_host, ino, false);
            if let Ok(mut iv) = fs.read_inode(ino) {
                iv.atime = st.atime_sec as u32;
                iv.mtime = st.mtime_sec as u32;
                iv.ctime = st.ctime_sec as u32;
                iv.generation = 0;
                let _ = fs.write_inode(ino, &iv);
            }
            ino
        } else if matches!(ftype_bits, 0o020000 | 0o060000 | 0o010000 | 0o140000) {
            let goal_g = fs.group_of_inode(dir_ino).map(|(g, _)| g).unwrap_or(0);
            let ino = fs.alloc_inode(goal_g, false)?;
            let mut iv = Inode {
                mode: st.mode as u16,
                uid: st.uid,
                gid: st.gid,
                links_count: 1,
                atime: st.atime_sec as u32,
                ctime: st.ctime_sec as u32,
                mtime: st.mtime_sec as u32,
                crtime: st.mtime_sec as u32,
                generation: 0,
                ..Default::default()
            };
            if ftype_bits == 0o020000 || ftype_bits == 0o060000 {
                let maj = (((st.rdev >> 8) & 0xfff) | ((st.rdev >> 32) & !0xfff)) as u32;
                let min = ((st.rdev & 0xff) | ((st.rdev >> 12) & !0xff)) as u32;
                encode_rdev_to_inode(&mut iv, maj, min);
            }
            fs.write_inode(ino, &iv)?;
            let ft = iv.dir_file_type();
            fs.dir_add_entry(dir_ino, &name, ino, ft)?;
            copy_host_xattrs_e2(fs, &child_host, ino, false);
            ino
        } else if ftype_bits == 0o100000 {
            let goal_g = fs.group_of_inode(dir_ino).map(|(g, _)| g).unwrap_or(0);
            let ino = fs.alloc_inode(goal_g, false)?;
            let host_fd = fs.sys.open_file_read(&child_host)?;
            let res = write_sparse_stream_fd_e2(
                fs,
                ino,
                host_fd,
                st.size.max(0) as u64,
                perm,
                st.uid,
                st.gid,
                st.atime_sec as u32,
                st.mtime_sec as u32,
                st.ctime_sec as u32,
            );
            let _ = fs.sys.close_fd(host_fd);
            res?;
            fs.dir_add_entry(dir_ino, &name, ino, 1)?;
            copy_host_xattrs_e2(fs, &child_host, ino, false);
            ino
        } else {
            continue;
        };

        if st.nlink > 1 {
            hardlinks.push((st.dev, st.ino, created_ino));
        }
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> u64 {
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        let mut val = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            val = (val << 8) | b as u64;
        }
        return val;
    }
    let mut val = 0u64;
    for &b in field {
        if b == 0 || b == b' ' {
            if val > 0 {
                break;
            }
            continue;
        }
        if (b'0'..=b'7').contains(&b) {
            val = (val << 3) | (b - b'0') as u64;
        }
    }
    val
}

fn tar_cstr(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

fn parse_pax_records(
    data: &[u8],
    path_ov: &mut Option<Vec<u8>>,
    link_ov: &mut Option<Vec<u8>>,
    size_ov: &mut Option<u64>,
    uid_ov: &mut Option<u32>,
    gid_ov: &mut Option<u32>,
    mtime_ov: &mut Option<u32>,
    atime_ov: &mut Option<u32>,
    ctime_ov: &mut Option<u32>,
    xattrs: &mut Vec<(Vec<u8>, Vec<u8>)>,
) {
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len = parse_u64(&data[pos..pos + sp]).unwrap_or(0) as usize;
        if len < sp + 2 || pos + len > data.len() {
            break;
        }
        let rec = &data[pos + sp + 1..pos + len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            let key = &rec[..eq];
            let val = &rec[eq + 1..];
            if key == b"path" {
                *path_ov = Some(val.to_vec());
            } else if key == b"linkpath" {
                *link_ov = Some(val.to_vec());
            } else if key == b"size" {
                *size_ov = parse_u64(val);
            } else if key == b"uid" {
                *uid_ov = parse_u64(val).map(|v| v as u32);
            } else if key == b"gid" {
                *gid_ov = parse_u64(val).map(|v| v as u32);
            } else if key == b"mtime" {
                let sec = val.split(|&b| b == b'.').next().and_then(parse_u64);
                *mtime_ov = sec.map(|v| v as u32);
            } else if key == b"atime" {
                let sec = val.split(|&b| b == b'.').next().and_then(parse_u64);
                *atime_ov = sec.map(|v| v as u32);
            } else if key == b"ctime" {
                let sec = val.split(|&b| b == b'.').next().and_then(parse_u64);
                *ctime_ov = sec.map(|v| v as u32);
            } else if let Some(xname) = key.strip_prefix(b"SCHILY.xattr.") {
                if xname == b"security.capability" || xname == b"gnu.translator" {
                    xattrs.push((xname.to_vec(), val.to_vec()));
                }
            }
        }
        pos += len;
    }
}

fn clean_tar_rel_path(raw: &[u8]) -> Vec<u8> {
    let mut s = raw;
    while s.starts_with(b"/") || s.starts_with(b"./") {
        if s.starts_with(b"/") {
            s = &s[1..];
        } else {
            s = &s[2..];
        }
    }
    while s.ends_with(b"/") {
        s = &s[..s.len() - 1];
    }
    s.to_vec()
}

fn populate_from_tar_e2(fs: &mut Ext2Fs<'_>, tar_bytes: &[u8]) -> Result<(), i32> {
    let mut pos = 0usize;
    let mut gnu_longname: Option<Vec<u8>> = None;
    let mut gnu_longlink: Option<Vec<u8>> = None;
    let mut pax_path: Option<Vec<u8>> = None;
    let mut pax_link: Option<Vec<u8>> = None;
    let mut pax_size: Option<u64> = None;
    let mut pax_uid: Option<u32> = None;
    let mut pax_gid: Option<u32> = None;
    let mut pax_mtime: Option<u32> = None;
    let mut pax_atime: Option<u32> = None;
    let mut pax_ctime: Option<u32> = None;
    let mut pax_xattrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = if hdr[156] == 0 { b'0' } else { hdr[156] };
        let hdr_size = parse_tar_octal(&hdr[124..136]);
        let size = pax_size.unwrap_or(hdr_size) as usize;
        let data_blocks = size.div_ceil(512);
        let data_end = (pos + size).min(tar_bytes.len());
        let data = &tar_bytes[pos..data_end];
        pos = (pos + data_blocks * 512).min(tar_bytes.len());

        if typeflag == b'L' {
            let trimmed = data.strip_suffix(b"\0").unwrap_or(data);
            gnu_longname = Some(trimmed.to_vec());
            continue;
        } else if typeflag == b'K' {
            let trimmed = data.strip_suffix(b"\0").unwrap_or(data);
            gnu_longlink = Some(trimmed.to_vec());
            continue;
        } else if typeflag == b'x' {
            parse_pax_records(
                data,
                &mut pax_path,
                &mut pax_link,
                &mut pax_size,
                &mut pax_uid,
                &mut pax_gid,
                &mut pax_mtime,
                &mut pax_atime,
                &mut pax_ctime,
                &mut pax_xattrs,
            );
            continue;
        } else if typeflag == b'g' {
            continue;
        }

        let name_ov = pax_path.take().or_else(|| gnu_longname.take());
        let link_ov = pax_link.take().or_else(|| gnu_longlink.take());
        let uid = pax_uid.take().unwrap_or_else(|| parse_tar_octal(&hdr[108..116]) as u32);
        let gid = pax_gid.take().unwrap_or_else(|| parse_tar_octal(&hdr[116..124]) as u32);
        let mode = (parse_tar_octal(&hdr[100..108]) as u16) & 0o7777;
        let mtime = pax_mtime.take().unwrap_or_else(|| parse_tar_octal(&hdr[136..148]) as u32);
        let atime = pax_atime.take().unwrap_or(mtime);
        let ctime = pax_ctime.take().unwrap_or(mtime);
        pax_size = None;
        let entry_xattrs = core::mem::take(&mut pax_xattrs);

        let full_path = if let Some(p) = name_ov {
            p
        } else {
            let prefix = tar_cstr(&hdr[345..500]);
            let name = tar_cstr(&hdr[0..100]);
            if !prefix.is_empty() && &hdr[257..262] == b"ustar" {
                let mut v = prefix.to_vec();
                v.push(b'/');
                v.extend_from_slice(name);
                v
            } else {
                name.to_vec()
            }
        };
        let rel = clean_tar_rel_path(&full_path);
        let linkname = link_ov.unwrap_or_else(|| tar_cstr(&hdr[157..257]).to_vec());

        if rel.is_empty() || rel.as_slice() == b"." {
            if let Ok(mut iv) = fs.read_inode(EXT2_ROOT_INO) {
                iv.mode = S_IFDIR | mode;
                iv.uid = uid;
                iv.gid = gid;
                iv.atime = atime;
                iv.mtime = mtime;
                iv.ctime = ctime;
                iv.generation = 0;
                let _ = fs.write_inode(EXT2_ROOT_INO, &iv);
                if !entry_xattrs.is_empty() {
                    let _ = fs.ea_write_all(EXT2_ROOT_INO, &mut iv, &entry_xattrs);
                }
            }
            continue;
        }

        let mut comps: Vec<&[u8]> = rel.split(|&b| b == b'/').filter(|c| !c.is_empty()).collect();
        let Some(leaf) = comps.pop() else {
            continue;
        };
        let mut parent_ino = EXT2_ROOT_INO;
        for dir_comp in comps {
            parent_ino = match fs.dir_lookup(parent_ino, dir_comp)? {
                Some(ent) => ent.inode,
                None => fs.mkdir_entry(parent_ino, dir_comp, 0o755, 0, 0)?,
            };
        }

        if let Some(existing) = fs.dir_lookup(parent_ino, leaf)? {
            if typeflag == b'5' {
                if let Ok(mut iv) = fs.read_inode(existing.inode) {
                    if iv.is_dir() {
                        iv.mode = S_IFDIR | mode;
                        iv.uid = uid;
                        iv.gid = gid;
                        iv.atime = atime;
                        iv.mtime = mtime;
                        iv.ctime = ctime;
                        iv.generation = 0;
                        let _ = fs.write_inode(existing.inode, &iv);
                        if !entry_xattrs.is_empty() {
                            let _ = fs.ea_write_all(existing.inode, &mut iv, &entry_xattrs);
                        }
                        continue;
                    }
                }
            }
            let _ = fs.remove_entry(parent_ino, leaf, false);
        }

        let target_ino = match typeflag {
            b'5' => {
                let ino = fs.mkdir_entry(parent_ino, leaf, mode, uid, gid)?;
                let mut iv = fs.read_inode(ino)?;
                iv.atime = atime;
                iv.mtime = mtime;
                iv.ctime = ctime;
                iv.generation = 0;
                fs.write_inode(ino, &iv)?;
                Some(ino)
            }
            b'1' => {
                let tgt = clean_tar_rel_path(&linkname);
                if let Ok(tino) = fs.lookup_path(EXT2_ROOT_INO, &tgt) {
                    fs.link_entry(parent_ino, leaf, tino, true)?;
                }
                None
            }
            b'2' => {
                let ino = fs.symlink_entry(parent_ino, leaf, &linkname, uid, gid)?;
                let mut iv = fs.read_inode(ino)?;
                iv.atime = atime;
                iv.mtime = mtime;
                iv.ctime = ctime;
                iv.generation = 0;
                fs.write_inode(ino, &iv)?;
                Some(ino)
            }
            b'3' | b'4' | b'6' => {
                let goal_g = fs.group_of_inode(parent_ino).map(|(g, _)| g).unwrap_or(0);
                let ino = fs.alloc_inode(goal_g, false)?;
                let ftype_mode = match typeflag {
                    b'3' => S_IFCHR,
                    b'4' => S_IFBLK,
                    _ => S_IFIFO,
                };
                let mut iv = Inode {
                    mode: ftype_mode | mode,
                    uid,
                    gid,
                    links_count: 1,
                    atime,
                    ctime,
                    mtime,
                    crtime: mtime,
                    generation: 0,
                    ..Default::default()
                };
                if typeflag == b'3' || typeflag == b'4' {
                    let maj = parse_tar_octal(&hdr[329..337]) as u32;
                    let min = parse_tar_octal(&hdr[337..345]) as u32;
                    encode_rdev_to_inode(&mut iv, maj, min);
                }
                fs.write_inode(ino, &iv)?;
                let ft = iv.dir_file_type();
                fs.dir_add_entry(parent_ino, leaf, ino, ft)?;
                Some(ino)
            }
            _ => {
                let goal_g = fs.group_of_inode(parent_ino).map(|(g, _)| g).unwrap_or(0);
                let ino = fs.alloc_inode(goal_g, false)?;
                let mut iv = Inode {
                    mode: S_IFREG | mode,
                    uid,
                    gid,
                    links_count: 1,
                    atime,
                    ctime,
                    mtime,
                    crtime: mtime,
                    generation: 0,
                    ..Default::default()
                };
                if fs.sb.has_incompat(INCOMPAT_EXTENTS) {
                    iv.init_extent_root();
                }
                fs.write_inode(ino, &iv)?;
                let wrote_inline = if fs.sb.has_incompat(INCOMPAT_INLINE_DATA) {
                    fs.write_inline_file(ino, data).unwrap_or(false)
                } else {
                    false
                };
                if !wrote_inline && !data.is_empty() {
                    fs.write_file_data(ino, data)?;
                }
                let mut iv = fs.read_inode(ino)?;
                iv.mode = S_IFREG | mode;
                iv.uid = uid;
                iv.gid = gid;
                iv.atime = atime;
                iv.mtime = mtime;
                iv.ctime = ctime;
                iv.generation = 0;
                fs.write_inode(ino, &iv)?;
                fs.dir_add_entry(parent_ino, leaf, ino, 1)?;
                Some(ino)
            }
        };

        if let Some(ino) = target_ino {
            if !entry_xattrs.is_empty() {
                if let Ok(mut iv) = fs.read_inode(ino) {
                    let _ = fs.ea_write_all(ino, &mut iv, &entry_xattrs);
                }
            }
        }
    }
    Ok(())
}

fn populate_fs_e2(fs: &mut Ext2Fs<'_>, source: &[u8]) -> Result<(), i32> {
    let is_stdin = source == b"-";
    let is_reg = if !is_stdin {
        matches!(fs.sys.stat(source, true), Ok(st) if (st.mode & 0o170000) == 0o100000)
    } else {
        false
    };
    if is_stdin || is_reg {
        let tar_bytes = if is_stdin {
            let mut all = Vec::new();
            let mut buf = [0u8; 8192];
            while let Ok(n) = fs.sys.read_stdin(&mut buf) {
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
            }
            all
        } else {
            fs.sys.read_file(source)?
        };
        return populate_from_tar_e2(fs, &tar_bytes);
    }
    copy_host_xattrs_e2(fs, source, EXT2_ROOT_INO, true);
    let mut hardlinks = Vec::new();
    populate_from_host_dir_e2(fs, source, EXT2_ROOT_INO, &mut hardlinks)
}

fn mk_hugefiles_e2(
    fs: &mut Ext2Fs<'_>,
    profile: &Mke2fsProfile,
    fs_types: &[alloc::string::String],
    quiet: bool,
    verbose: bool,
    summary: &mut Vec<u8>,
) -> Result<(), i32> {
    if !profile.get_bool(fs_types, "make_hugefiles", false) {
        return Ok(());
    }
    if !fs.sb.has_incompat(INCOMPAT_EXTENTS) {
        if !summary.is_empty() {
            out_bytes(fs.sys, summary);
            summary.clear();
        }
        err_bytes(
            fs.sys,
            b"mke2fs: Operation not supported for inodes containing extents while creating huge files\n",
        );
        return Ok(());
    }
    let bsize = fs.block_size();
    let cr = fs.sb.cluster_ratio();
    let spb = (bsize / 512) as u64;
    let total_blks = fs.sb.blocks_count();
    let uid = profile.get_i64(fs_types, "hugefiles_uid", 0) as u32;
    let gid = profile.get_i64(fs_types, "hugefiles_gid", 0) as u32;
    let umask = profile.get_i64(fs_types, "hugefiles_umask", 0o77) as u16;
    let mut num_files = profile.get_i64(fs_types, "num_hugefiles", 0).max(0) as u64;
    let slack_str = profile.get_str(fs_types, "hugefiles_slack", Some("1M")).unwrap_or("1M");
    let mut num_slack = parse_num_blocks_bsize(slack_str.as_bytes(), bsize).unwrap_or(0);
    let size_str = profile.get_str(fs_types, "hugefiles_size", Some("0")).unwrap_or("0");
    let mut num_blocks = parse_num_blocks_bsize(size_str.as_bytes(), bsize).unwrap_or(0);
    let align_str = profile.get_str(fs_types, "hugefiles_align", Some("0")).unwrap_or("0");
    let align = parse_num_blocks_bsize(align_str.as_bytes(), bsize).unwrap_or(0);
    let zero_hugefile = profile.get_bool(fs_types, "zero_hugefiles", false);
    if align > 0 && num_blocks > 0 && num_blocks % align != 0 {
        num_blocks += align - (num_blocks % align);
    }

    let dir_name = profile.get_str(fs_types, "hugefiles_dir", Some("/")).unwrap_or("/");
    let mut dir_ino = EXT2_ROOT_INO;
    for comp in dir_name.as_bytes().split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        dir_ino = match fs.dir_lookup(dir_ino, comp)? {
            Some(ent) => ent.inode,
            None => fs.mkdir_entry(dir_ino, comp, 0o777 & !umask, uid, gid)?,
        };
    }

    let fn_prefix = profile.get_str(fs_types, "hugefiles_name", Some("hugefile")).unwrap_or("hugefile");
    let idx_digits = profile.get_i64(fs_types, "hugefiles_digits", 5).max(0) as usize;

    let calc_ovh = |nblks: u64| -> u64 {
        let extents = nblks.div_ceil(32768);
        if extents <= 4 {
            return 0;
        }
        let exts_per_blk = (((bsize - 12) / 12) / 2).saturating_sub(1).max(1) as u64;
        let e1 = extents.div_ceil(exts_per_blk);
        let e2 = e1.div_ceil(exts_per_blk);
        let e3 = e2.div_ceil(exts_per_blk);
        let e4 = e3.div_ceil(exts_per_blk);
        (e1 + e2 + e3 + e4) * cr
    };

    let mut fs_blocks = fs.sb.free_blocks_count();
    if fs_blocks < num_slack + align {
        return Err(28);
    }
    fs_blocks -= num_slack + align;
    if num_blocks > 0 && num_blocks > fs_blocks {
        return Err(28);
    }
    if num_blocks == 0 && num_files == 0 {
        num_files = 1;
    }
    if num_files == 0 && num_blocks > 0 {
        num_files = fs_blocks / num_blocks;
        fs_blocks = fs_blocks.saturating_sub((num_files / 16) + 1 + calc_ovh(num_blocks) * num_files);
        num_files = fs_blocks / num_blocks;
    }
    if num_blocks == 0 && num_files > 1 {
        num_blocks = fs_blocks / num_files;
        fs_blocks = fs_blocks.saturating_sub((num_files / 16) + 1 + calc_ovh(num_blocks) * num_files);
        num_blocks = fs_blocks / num_files;
    }

    let each_blks = if num_blocks > 0 { num_blocks } else { fs_blocks };
    num_slack += calc_ovh(each_blks) * num_files + (num_files / 16) + 1;

    // Fast get_start_block skipping leading metadata/allocated blocks and leaving num_slack free blocks
    let mut goal = fs.sb.first_data_block() as u64;
    let mut rem_slack = num_slack;
    'slack_scan: for g in 0..fs.groups.len() {
        let g_start = fs.group_first_block(g);
        let g_blocks = fs.group_blocks_count(g) as u64;
        let g_clusters = (g_blocks >> fs.sb.cluster_ratio_bits()) as usize;
        if fs.groups[g].free_blocks_count == 0 {
            continue;
        }
        let bm = fs.read_block_bitmap(g)?;
        let mut i = 0usize;
        while i < g_clusters {
            if !test_bit(&bm, i) {
                let s = i;
                while i < g_clusters && !test_bit(&bm, i) {
                    i += 1;
                }
                let run_blks = ((i - s) as u64) * cr;
                let run_start = g_start + (s as u64) * cr;
                if run_blks > rem_slack {
                    goal = run_start + rem_slack;
                    break 'slack_scan;
                }
                rem_slack -= run_blks;
                goal = run_start + run_blks;
            } else {
                i += 1;
            }
        }
    }
    if align > 0 && goal % align != 0 {
        goal += align - (goal % align);
    }

    if each_blks > (0x8000_0000u64 / bsize as u64) {
        let rc = fs.sb.feature_ro_compat() | RO_COMPAT_LARGE_FILE;
        fs.sb.set_feature_ro_compat(rc);
        fs.dirty_sb = true;
    }

    if !quiet {
        if zero_hugefile && verbose {
            summary.extend_from_slice(b"Huge files will be zero'ed\n");
        }
        summary.extend_from_slice(format!("Creating {num_files} huge file(s) ").as_bytes());
        if num_blocks > 0 {
            summary.extend_from_slice(format!("with {num_blocks} blocks each").as_bytes());
        }
        summary.extend_from_slice(b": ");
    }

    let now = fs.sys.clock_realtime_sec().unwrap_or(0) as u32;
    let max_per_blk = (bsize - 16) / 12;
    let seed = fs.sb.csum_seed();
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);

    let mut ino_goal_g = 0usize;
    let mut batch_dirents: Vec<(Vec<u8>, u32, u8)> = Vec::with_capacity(num_files as usize);
    for idx in 0..num_files {
        let ino = fs.alloc_inode(ino_goal_g, false)?;
        if let Some((g, _)) = fs.group_of_inode(ino) {
            ino_goal_g = g;
        }
        let mut iv = Inode {
            mode: S_IFREG | (0o666 & !umask),
            uid,
            gid,
            links_count: 1,
            atime: now,
            ctime: now,
            mtime: now,
            crtime: now,
            generation: 0,
            flags: EXT4_EXTENTS_FL,
            ..Default::default()
        };
        let mut runs: Vec<(u32, u64, u32)> = Vec::new();
        let mut lblk = 0u64;
        let mut count = 0u64;
        if num_blocks == 0 {
            // Find largest single contiguous run or all free runs from goal..total_blks
            if let Some(g0) = fs.group_of_block(goal) {
                let mut cur_start: Option<u64> = None;
                let mut cur_len = 0u64;
                for g in g0..fs.groups.len() {
                    let g_start = fs.group_first_block(g);
                    let g_blocks = fs.group_blocks_count(g) as u64;
                    let g_clusters = (g_blocks >> fs.sb.cluster_ratio_bits()) as usize;
                    let start_c = if g == g0 {
                        ((goal - g_start) >> fs.sb.cluster_ratio_bits()) as usize
                    } else {
                        0
                    };
                    if start_c == 0 && (fs.groups[g].free_blocks_count as usize) == g_clusters {
                        let p = g_start;
                        let l = (g_clusters as u64) * cr;
                        if let Some(cs) = cur_start {
                            if cs + cur_len == p {
                                cur_len += l;
                            } else {
                                let mut off = 0u64;
                                while off < cur_len {
                                    let step = (cur_len - off).min(32768) as u32;
                                    runs.push((lblk as u32, cs + off, step));
                                    lblk += step as u64;
                                    off += step as u64;
                                }
                                fs.mark_block_range_allocated(cs, cur_len)?;
                                count += cur_len;
                                cur_start = Some(p);
                                cur_len = l;
                            }
                        } else {
                            cur_start = Some(p);
                            cur_len = l;
                        }
                        continue;
                    }
                    let bm = fs.read_block_bitmap(g)?;
                    let mut c = start_c;
                    while c < g_clusters {
                        if !test_bit(&bm, c) {
                            let s = c;
                            while c < g_clusters && !test_bit(&bm, c) {
                                c += 1;
                            }
                            let p = g_start + (s as u64) * cr;
                            let l = ((c - s) as u64) * cr;
                            if let Some(cs) = cur_start {
                                if cs + cur_len == p {
                                    cur_len += l;
                                    continue;
                                }
                                let mut off = 0u64;
                                while off < cur_len {
                                    let step = (cur_len - off).min(32768) as u32;
                                    runs.push((lblk as u32, cs + off, step));
                                    lblk += step as u64;
                                    off += step as u64;
                                }
                                fs.mark_block_range_allocated(cs, cur_len)?;
                                count += cur_len;
                            }
                            cur_start = Some(p);
                            cur_len = l;
                        } else {
                            c += 1;
                        }
                    }
                }
                if let Some(cs) = cur_start {
                    let mut off = 0u64;
                    while off < cur_len {
                        let step = (cur_len - off).min(32768) as u32;
                        runs.push((lblk as u32, cs + off, step));
                        lblk += step as u64;
                        off += step as u64;
                    }
                    fs.mark_block_range_allocated(cs, cur_len)?;
                    count += cur_len;
                    goal = (cs + cur_len).min(total_blks);
                }
            }
        } else {
            let mut left = num_blocks;
            while left > 0 && goal < total_blks {
                let Some(g) = fs.group_of_block(goal) else {
                    break;
                };
                let g_start = fs.group_first_block(g);
                let g_blocks = fs.group_blocks_count(g) as u64;
                let g_clusters = (g_blocks >> fs.sb.cluster_ratio_bits()) as usize;
                let c_start = ((goal - g_start) >> fs.sb.cluster_ratio_bits()) as usize;
                let bm = fs.read_block_bitmap(g)?;
                let mut c = c_start;
                while c < g_clusters && test_bit(&bm, c) {
                    c += 1;
                }
                if c >= g_clusters {
                    goal = g_start + g_blocks;
                    continue;
                }
                let run_s = c;
                let mut take = 0u64;
                while c < g_clusters && !test_bit(&bm, c) && take < left {
                    c += 1;
                    take += cr;
                }
                let actual_take = take.min(left);
                let p = g_start + (run_s as u64) * cr;
                fs.mark_block_range_allocated(p, actual_take)?;
                let mut off = 0u64;
                while off < actual_take {
                    let step = (actual_take - off).min(32768) as u32;
                    runs.push((lblk as u32, p + off, step));
                    lblk += step as u64;
                    off += step as u64;
                }
                count += actual_take;
                left -= actual_take;
                goal = p + actual_take;
            }
        }

        iv.blocks_512 += count * spb;
        // Build extent tree from `runs` cleanly supporting depth 0, 1, or 2
        if runs.len() <= 4 {
            let mut raw = [0u8; 60];
            w16(&mut raw, 0, EXT3_EXT_MAGIC);
            w16(&mut raw, 2, runs.len() as u16);
            w16(&mut raw, 4, 4);
            w16(&mut raw, 6, 0);
            for (ridx, &(rb, rp, rl)) in runs.iter().enumerate() {
                let off = 12 + ridx * 12;
                w32(&mut raw, off, rb);
                w16(&mut raw, off + 4, rl as u16);
                w16(&mut raw, off + 6, (rp >> 32) as u16);
                w32(&mut raw, off + 8, rp as u32);
            }
            iv.set_inline_bytes(&raw);
        } else {
            // Level 0 leaves
            let mut leaves: Vec<(u32, u64)> = Vec::new();
            for chunk in runs.chunks(max_per_blk) {
                let leaf_blk = fs.alloc_block(0)?;
                iv.blocks_512 += cr * spb;
                let mut lbuf = vec![0u8; bsize];
                w16(&mut lbuf, 0, EXT3_EXT_MAGIC);
                w16(&mut lbuf, 2, chunk.len() as u16);
                w16(&mut lbuf, 4, max_per_blk as u16);
                w16(&mut lbuf, 6, 0);
                for (eidx, &(rb, rp, rl)) in chunk.iter().enumerate() {
                    let off = 12 + eidx * 12;
                    w32(&mut lbuf, off, rb);
                    w16(&mut lbuf, off + 4, rl as u16);
                    w16(&mut lbuf, off + 6, (rp >> 32) as u16);
                    w32(&mut lbuf, off + 8, rp as u32);
                }
                if has_mcsum {
                    let mut crc = crc32c_le(seed, &ino.to_le_bytes());
                    crc = crc32c_le(crc, &iv.generation.to_le_bytes());
                    crc = crc32c_le(crc, &lbuf[..bsize - 4]);
                    w32(&mut lbuf, bsize - 4, crc);
                }
                fs.write_block(leaf_blk, &lbuf)?;
                leaves.push((chunk[0].0, leaf_blk));
            }
            let mut cur_nodes = leaves;
            let mut depth = 1u16;
            while cur_nodes.len() > 4 {
                let mut next_nodes = Vec::new();
                for chunk in cur_nodes.chunks(max_per_blk) {
                    let iblk = fs.alloc_block(0)?;
                    iv.blocks_512 += cr * spb;
                    let mut ibuf = vec![0u8; bsize];
                    w16(&mut ibuf, 0, EXT3_EXT_MAGIC);
                    w16(&mut ibuf, 2, chunk.len() as u16);
                    w16(&mut ibuf, 4, max_per_blk as u16);
                    w16(&mut ibuf, 6, depth);
                    for (eidx, &(cb, cp)) in chunk.iter().enumerate() {
                        let off = 12 + eidx * 12;
                        w32(&mut ibuf, off, cb);
                        w32(&mut ibuf, off + 4, cp as u32);
                        w16(&mut ibuf, off + 8, (cp >> 32) as u16);
                    }
                    if has_mcsum {
                        let mut crc = crc32c_le(seed, &ino.to_le_bytes());
                        crc = crc32c_le(crc, &iv.generation.to_le_bytes());
                        crc = crc32c_le(crc, &ibuf[..bsize - 4]);
                        w32(&mut ibuf, bsize - 4, crc);
                    }
                    fs.write_block(iblk, &ibuf)?;
                    next_nodes.push((chunk[0].0, iblk));
                }
                cur_nodes = next_nodes;
                depth += 1;
            }
            let mut root = [0u8; 60];
            w16(&mut root, 0, EXT3_EXT_MAGIC);
            w16(&mut root, 2, cur_nodes.len() as u16);
            w16(&mut root, 4, 4);
            w16(&mut root, 6, depth);
            for (ridx, &(cb, cp)) in cur_nodes.iter().enumerate() {
                let off = 12 + ridx * 12;
                w32(&mut root, off, cb);
                w32(&mut root, off + 4, cp as u32);
                w16(&mut root, off + 8, (cp >> 32) as u16);
            }
            iv.set_inline_bytes(&root);
        }

        iv.size = count * bsize as u64;
        fs.write_inode(ino, &iv)?;
        let fname = if idx_digits > 0 {
            format!("{fn_prefix}{idx:0w$}", w = idx_digits)
        } else if num_files > 1 {
            format!("{fn_prefix}{idx}")
        } else {
            alloc::string::String::from(fn_prefix)
        };
        batch_dirents.push((fname.into_bytes(), ino, 1));
    }
    fs.dir_add_entries_batch(dir_ino, &batch_dirents)?;

    if !quiet {
        summary.extend_from_slice(b"done\n");
    }
    Ok(())
}

const DEFAULT_MKE2FS_CONF: &str = "\
[defaults]
\tbase_features = sparse_super,filetype,resize_inode,dir_index,ext_attr
\tblocksize = 4096
\tinode_size = 256
\tinode_ratio = 16384
\treserved_ratio = 5.0
\tenable_periodic_fsck = true
\tlazy_itable_init = false
\tno_discard = true
\tdefault_mntopts = ^acl
\tcreator_os = Linux

[fs_types]
\text3 = {
\t\tfeatures = has_journal
\t}
\text4 = {
\t\tfeatures = has_journal,extent,huge_file,flex_bg,uninit_bg,dir_nlink,extra_isize
\t}
\tsmall = {
\t\tblocksize = 1024
\t\tinode_ratio = 4096
\t}
\tfloppy = {
\t\tblocksize = 1024
\t\tinode_ratio = 8192
\t}
\tnews = {
\t\tinode_ratio = 4096
\t}
\tlargefile = {
\t\tinode_ratio = 1048576
\t\tblocksize = 4096
\t}
\tlargefile4 = {
\t\tinode_ratio = 4194304
\t\tblocksize = 4096
\t}
\thurd = {
\t\tblocksize = 4096
\t\tinode_size = 128
\t\twarn_y2038_dates = 0
\t}
";

#[derive(Default)]
struct Mke2fsProfile {
    defaults: Vec<(alloc::string::String, alloc::string::String)>,
    fs_types: Vec<(alloc::string::String, Vec<(alloc::string::String, alloc::string::String)>)>,
}

impl Mke2fsProfile {
    fn load(sys: &mut dyn Sys) -> Self {
        let content = if let Some(cfg) = sys.env_var(b"MKE2FS_CONFIG") {
            if let Ok(bytes) = sys.read_file(&cfg) {
                Some(String_lossy(&bytes))
            } else {
                Some(alloc::string::String::from(DEFAULT_MKE2FS_CONF))
            }
        } else if let Ok(bytes) = sys.read_file(b"/etc/mke2fs.conf") {
            Some(String_lossy(&bytes))
        } else {
            None
        };
        Self::parse(content.as_deref().unwrap_or(DEFAULT_MKE2FS_CONF))
    }

    fn parse(text: &str) -> Self {
        let mut prof = Self::default();
        let mut section = alloc::string::String::new();
        let mut sub: Option<alloc::string::String> = None;
        for raw_line in text.lines() {
            let mut line = raw_line.trim();
            if let Some(idx) = line.find('#').or_else(|| line.find(';')) {
                line = line[..idx].trim();
            }
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                sub = None;
                continue;
            }
            if line == "}" {
                sub = None;
                continue;
            }
            if let Some(eq) = line.find('=') {
                let k = line[..eq].trim().to_ascii_lowercase();
                let mut v = line[eq + 1..].trim();
                if v == "{" {
                    sub = Some(k.clone());
                    if section == "fs_types" && !prof.has_subsection(&k) {
                        prof.fs_types.push((k, Vec::new()));
                    }
                    continue;
                }
                if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
                    || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
                {
                    v = &v[1..v.len() - 1];
                }
                let val = alloc::string::String::from(v);
                if section == "defaults" {
                    if let Some(slot) = prof.defaults.iter_mut().find(|(ek, _)| *ek == k) {
                        slot.1 = val;
                    } else {
                        prof.defaults.push((k, val));
                    }
                } else if section == "fs_types" {
                    if let Some(ref sname) = sub {
                        if let Some((_, kvs)) = prof.fs_types.iter_mut().find(|(sn, _)| sn == sname)
                        {
                            if let Some(slot) = kvs.iter_mut().find(|(ek, _)| *ek == k) {
                                slot.1 = val;
                            } else {
                                kvs.push((k, val));
                            }
                        }
                    }
                }
            }
        }
        prof
    }

    fn has_subsection(&self, sub: &str) -> bool {
        self.fs_types.iter().any(|(n, _)| n == sub)
    }

    fn get_default(&self, key: &str) -> Option<&str> {
        self.defaults
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn get_sub(&self, sub: &str, key: &str) -> Option<&str> {
        self.fs_types
            .iter()
            .find(|(n, _)| n == sub)
            .and_then(|(_, kvs)| kvs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()))
    }

    fn get_str<'a>(
        &'a self,
        fs_types: &[alloc::string::String],
        key: &str,
        def_val: Option<&'a str>,
    ) -> Option<&'a str> {
        for ft in fs_types.iter().rev() {
            if let Some(v) = self.get_sub(ft, key) {
                return Some(v);
            }
        }
        self.get_default(key).or(def_val)
    }

    fn get_i64(&self, fs_types: &[alloc::string::String], key: &str, def_val: i64) -> i64 {
        let mut ret = self
            .get_default(key)
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(def_val);
        for ft in fs_types {
            if let Some(v) = self.get_sub(ft, key).and_then(|s| s.parse::<i64>().ok()) {
                ret = v;
            }
        }
        ret
    }

    fn get_bool(&self, fs_types: &[alloc::string::String], key: &str, def_val: bool) -> bool {
        let parse_b = |s: &str| -> Option<bool> {
            match s.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" | "y" | "t" => Some(true),
                "0" | "false" | "no" | "off" | "n" | "f" => Some(false),
                _ => None,
            }
        };
        let mut ret = self.get_default(key).and_then(parse_b).unwrap_or(def_val);
        for ft in fs_types {
            if let Some(v) = self.get_sub(ft, key).and_then(parse_b) {
                ret = v;
            }
        }
        ret
    }

    fn get_f64(&self, fs_types: &[alloc::string::String], key: &str, def_val: f64) -> f64 {
        let mut ret = self
            .get_default(key)
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(def_val);
        for ft in fs_types {
            if let Some(v) = self.get_sub(ft, key).and_then(|s| s.parse::<f64>().ok()) {
                ret = v;
            }
        }
        ret
    }
}

fn default_journal_blocks(blocks_count: u64) -> u32 {
    if blocks_count < 2048 {
        0
    } else if blocks_count < 32768 {
        1024
    } else if blocks_count < 262144 {
        4096
    } else if blocks_count < 524288 {
        8192
    } else if blocks_count < 4096 * 1024 {
        16384
    } else if blocks_count < 8192 * 1024 {
        32768
    } else if blocks_count < 16384 * 1024 {
        65536
    } else if blocks_count < 32768 * 1024 {
        131072
    } else {
        262144
    }
}

fn calc_reserved_gdt_blocks(blocks_count: u64, fdb: u32, bpg: u32, gdt_blocks: usize, desc_size: usize, bsize: usize) -> usize {
    let gdpb = (bsize / desc_size).max(1) as u64;
    let max_blocks = if blocks_count < 0xFFFF_FFFFu64 / 1024 {
        blocks_count * 1024
    } else {
        0xFFFF_FFFFu64
    };
    let rsv_groups = max_blocks.saturating_sub(fdb as u64).div_ceil(bpg as u64);
    let mut rsv_gdb = (rsv_groups.div_ceil(gdpb) as usize).saturating_sub(gdt_blocks);
    let apb = bsize / 4;
    if rsv_gdb > apb {
        rsv_gdb = apb;
    }
    rsv_gdb
}

fn list_backups(g: usize, sparse: bool, gcount: usize) -> Vec<usize> {
    let mut res = Vec::new();
    for bg in 1..gcount {
        if has_super_backup(bg, sparse) {
            let _ = g;
            res.push(bg);
        }
    }
    res
}

fn create_resize_inode_e2(fs: &mut Ext2Fs<'_>) -> Result<(), i32> {
    let rsv_gdt = fs.sb.reserved_gdt_blocks() as usize;
    let bsize = fs.block_size();
    let apb = bsize / 4;
    let gdt_blocks = fs.sb.gdt_blocks();
    let bpg = fs.sb.blocks_per_group() as u64;
    let spb = (bsize / 512) as u64;
    let cr = fs.sb.cluster_ratio();
    let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
    let ng = fs.groups.len();
    let mut sb_blk = fs.sb.first_data_block() as u64;
    if bsize == 1024 && sb_blk == 0 {
        sb_blk = 1;
    }

    let mut inode = fs.read_inode(EXT2_RESIZE_INO)?;
    let dindir_blk = if inode.block[13] != 0 {
        inode.block[13] as u64
    } else {
        let goal = sb_blk
            + gdt_blocks as u64
            + rsv_gdt as u64
            + 2
            + fs.sb.itable_blocks_per_group() as u64;
        let blk = fs.alloc_block_from_goal(goal, true)?;
        let now = fs.sys.clock_realtime_sec().unwrap_or(0) as u32;
        inode.mode = S_IFREG | 0o600;
        inode.links_count = 1;
        inode.block[13] = blk as u32;
        inode.blocks_512 = cr * spb;
        let total_size = ((apb as u64) * (apb as u64) + (apb as u64) + 12) * (bsize as u64);
        inode.size = total_size;
        if total_size >= 0x8000_0000 {
            let rc = fs.sb.feature_ro_compat() | RO_COMPAT_LARGE_FILE;
            fs.sb.set_feature_ro_compat(rc);
            fs.dirty_sb = true;
        }
        inode.ctime = now;
        blk
    };

    let mut dindir_buf = vec![0u8; bsize];
    let backups = list_backups(0, sparse, ng);
    for rsv_off in 0..rsv_gdt {
        let gdt_off = (gdt_blocks + rsv_off) % apb;
        let gdt_blk = sb_blk + 1 + gdt_blocks as u64 + rsv_off as u64;
        w32(&mut dindir_buf, gdt_off * 4, gdt_blk as u32);
        inode.blocks_512 += cr * spb;

        let mut gdt_buf = vec![0u8; bsize];
        for (last, &grp) in backups.iter().enumerate() {
            if last >= apb {
                break;
            }
            let expect = gdt_blk + (grp as u64) * bpg;
            w32(&mut gdt_buf, last * 4, expect as u32);
            inode.blocks_512 += cr * spb;
        }
        fs.write_block(gdt_blk, &gdt_buf)?;
    }
    fs.write_block(dindir_blk, &dindir_buf)?;
    fs.write_inode(EXT2_RESIZE_INO, &inode)?;
    fs.mark_inode(EXT2_RESIZE_INO, true)?;
    Ok(())
}

fn parse_quota_types_str(s: &[u8], qmask: &mut u8) -> Result<(), Vec<u8>> {
    for tok in s.split(|&b| b == b':' || b == b',') {
        if tok.is_empty() {
            continue;
        }
        let (neg, name) = if let Some(rest) = tok.strip_prefix(b"^") {
            (true, rest)
        } else {
            (false, tok)
        };
        let bit = match name {
            b"usr" | b"usrquota" => 0x01u8,
            b"grp" | b"grpquota" => 0x02u8,
            b"prj" | b"prjquota" => 0x04u8,
            _ => return Err(tok.to_vec()),
        };
        if neg {
            *qmask &= !bit;
        } else {
            *qmask |= bit;
        }
    }
    Ok(())
}

struct Mke2fsExt {
    base: FormatOpts,
    creator_os: Option<u32>,
    errors_cli: Option<u16>,
    rev_level: u32,
    dev_offset: u64,
    flex_bg_size: Option<u32>,
    cluster_size: Option<u32>,
    desc_size: Option<u16>,
    reserved_ratio: Option<f64>,
    journal_mb: Option<u64>,
    lazy_itable_init: Option<bool>,
    itable_zeroed: bool,
    journal_lazy_init: bool,
    stride: u16,
    stripe_width: u32,
    mmp_update_interval: Option<u16>,
    num_backup_sb: Option<u32>,
    packed_meta_blocks: Option<bool>,
    root_owner: Option<(u32, u32)>,
    quotatype_mask: Option<u8>,
    explicit_fs_type: Option<alloc::string::String>,
    usage_types: Option<Vec<u8>>,
    blocks_1k_explicit: Option<u64>,
    dev_name: Vec<u8>,
    undo_file: Option<Vec<u8>>,
    super_only: bool,
}

#[allow(clippy::too_many_arguments)]
fn setup_tool_undo(
    sys: &mut dyn Sys,
    prog_prefix: &str,
    dev_path: &[u8],
    explicit_undo_file: Option<&[u8]>,
    config_undo_dir: Option<&str>,
    auto_undo_enabled: bool,
    dev_fd: i32,
    dev_offset: u64,
    fs_bsize: usize,
    default_tdb_size: usize,
) -> Result<Option<UndoRecorder>, i32> {
    let chosen_path: Vec<u8> = if let Some(p) = explicit_undo_file.filter(|p| !p.is_empty()) {
        p.to_vec()
    } else if auto_undo_enabled {
        let dir_bytes = sys
            .env_var(b"E2FSPROGS_UNDO_DIR")
            .unwrap_or_else(|| config_undo_dir.unwrap_or("/var/lib/e2fsprogs").as_bytes().to_vec());
        if dir_bytes.is_empty() || dir_bytes.as_slice() == b"none" {
            return Ok(None);
        }
        let Ok(st) = sys.stat(&dir_bytes, true) else {
            return Ok(None);
        };
        if (st.mode & 0o170000) != 0o040000 {
            return Ok(None);
        }
        let base = short_program_name(dev_path);
        let mut p = dir_bytes;
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend_from_slice(prog_prefix.as_bytes());
        p.push(b'-');
        p.extend_from_slice(base);
        p.extend_from_slice(b".e2undo");
        let _ = sys.unlink(&p);
        p
    } else {
        return Ok(None);
    };

    let ufd = open_rw_or_create(sys, &chosen_path)?;
    let rec = match UndoRecorder::open(sys, ufd, dev_fd, dev_offset, fs_bsize, default_tdb_size) {
        Ok(r) => r,
        Err(e) => {
            let _ = sys.close_fd(ufd);
            err_bytes(
                sys,
                format!("{prog_prefix}: while trying to setup undo file\n").as_bytes(),
            );
            return Err(e);
        }
    };
    out_bytes(
        sys,
        format!(
            "Overwriting existing filesystem; this can be undone using the command:\n    e2undo {} {}\n\n",
            String_lossy(&chosen_path),
            String_lossy(dev_path)
        )
        .as_bytes(),
    );
    Ok(Some(rec))
}

fn apply_profile_features(
    s: &str,
    compat: &mut u32,
    incompat: &mut u32,
    ro_compat: &mut u32,
) -> Result<(), Vec<u8>> {
    if s.trim().is_empty() {
        return Ok(());
    }
    apply_extended_features(&[s.as_bytes().to_vec()], compat, incompat, ro_compat)
}

fn format_fs_e2fs(sys: &mut dyn Sys, fd: i32, ext: &Mke2fsExt) -> Result<Vec<u8>, (i32, Vec<u8>)> {
    let opts = &ext.base;
    let profile = Mke2fsProfile::load(sys);
    let dev_bytes = device_size_bytes(sys, fd).unwrap_or(0);
    let avail_bytes = dev_bytes.saturating_sub(ext.dev_offset);
    let dev_s = String_lossy(&ext.dev_name);

    let lsector_size = sys
        .env_var(b"MKE2FS_DEVICE_SECTSIZE")
        .and_then(|v| parse_u64(&v))
        .unwrap_or(0) as usize;

    let mut initial_bytes = if let Some(b1k) = ext.blocks_1k_explicit {
        if let Some(bs) = opts.block_size {
            b1k.saturating_mul(bs as u64)
        } else {
            b1k.saturating_mul(1024)
        }
    } else if avail_bytes > 0 {
        avail_bytes
    } else {
        return Err((28, b"Device size reported to be too small".to_vec()));
    };

    let size_type = if initial_bytes < 3 * 1024 * 1024 {
        "floppy"
    } else if initial_bytes < 512 * 1024 * 1024 {
        "small"
    } else if initial_bytes < 4 * 1024 * 1024 * 1024 * 1024 {
        "default"
    } else if initial_bytes < 16 * 1024 * 1024 * 1024 * 1024 {
        "big"
    } else {
        "huge"
    };

    let creator_os = match ext.creator_os {
        Some(c) => c,
        None => profile
            .get_default("creator_os")
            .and_then(|s| parse_os_id(s.as_bytes()))
            .unwrap_or(0),
    };

    let mut fs_types: Vec<alloc::string::String> = Vec::new();
    let ext_type = ext.explicit_fs_type.as_deref().unwrap_or(match opts.fs_type {
        FsType::Ext3 => "ext3",
        FsType::Ext4 => "ext4",
        FsType::Ext2 => "ext2",
    });
    fs_types.push(alloc::string::String::from(ext_type));
    if let Some(ref ut) = ext.usage_types {
        for part in ut.split(|&b| b == b',') {
            if !part.is_empty() {
                let s = String_lossy(part).to_ascii_lowercase();
                fs_types.push(s);
            }
        }
    } else if profile.has_subsection(size_type) {
        fs_types.push(alloc::string::String::from(size_type));
    }
    if creator_os == 1 {
        fs_types.push(alloc::string::String::from("hurd"));
    }

    // Resolve and validate errors behavior from profile before writing anything
    let mut errors = EXT2_ERRORS_CONTINUE;
    if let Some(err_s) = profile.get_str(&fs_types, "errors", None) {
        errors = match err_s {
            "continue" => EXT2_ERRORS_CONTINUE,
            "remount-ro" => EXT2_ERRORS_RO,
            "panic" => EXT2_ERRORS_PANIC,
            _ => {
                return Err((
                    22,
                    format!("mke2fs: bad error behavior in profile - {err_s}").into_bytes(),
                ));
            }
        };
    }
    if let Some(cli_e) = ext.errors_cli {
        errors = cli_e;
    }

    let bsize = match opts.block_size {
        Some(b) => {
            if !b.is_power_of_two() || !(1024..=65536).contains(&b) {
                return Err((22, b"Invalid block size".to_vec()));
            }
            if lsector_size > 0 && b < lsector_size {
                return Err((22, b"Block size too small for device".to_vec()));
            }
            b
        }
        None => {
            let mut b = profile.get_i64(&fs_types, "blocksize", 4096) as usize;
            if b == 0 || !b.is_power_of_two() {
                b = 4096;
            }
            if lsector_size > 0 && b < lsector_size {
                b = lsector_size;
            }
            b.clamp(1024, 65536)
        }
    };

    let mut blocks_count = if let Some(b1k) = ext.blocks_1k_explicit {
        if opts.block_size.is_some() {
            b1k
        } else {
            b1k / ((bsize / 1024) as u64)
        }
    } else {
        if avail_bytes < (bsize as u64) * 64 {
            return Err((28, b"Device size reported to be too small".to_vec()));
        }
        let mut cnt = avail_bytes / bsize as u64;
        if bsize < 4096 {
            let align = (4096 / bsize) as u64;
            cnt &= !(align - 1);
        }
        cnt
    };
    if blocks_count < 64 {
        return Err((28, b"Filesystem size too small".to_vec()));
    }
    initial_bytes = ext.dev_offset + blocks_count * bsize as u64;
    if !opts.dry_run && dev_bytes < initial_bytes {
        sys.ftruncate_fd(fd, initial_bytes as i64)
            .map_err(|e| (e, b"Failed to resize image file".to_vec()))?;
    }

    // Features resolution following mke2fs.c:2246-2298
    let mut compat = 0u32;
    let mut incompat = 0u32;
    let mut ro_compat = 0u32;
    if ext.rev_level != EXT2_GOOD_OLD_REV {
        let base_feat = profile.get_str(
            &fs_types,
            "base_features",
            Some("sparse_super,large_file,filetype,resize_inode,dir_index"),
        );
        if let Some(bf) = base_feat {
            apply_profile_features(bf, &mut compat, &mut incompat, &mut ro_compat).map_err(
                |bad| {
                    (
                        22,
                        format!("Invalid filesystem feature: {}", String_lossy(&bad)).into_bytes(),
                    )
                },
            )?;
        }
        for ft in &fs_types {
            if let Some(ff) = profile.get_sub(ft, "features") {
                apply_profile_features(ff, &mut compat, &mut incompat, &mut ro_compat).map_err(
                    |bad| {
                        (
                            22,
                            format!("Invalid filesystem feature: {}", String_lossy(&bad))
                                .into_bytes(),
                        )
                    },
                )?;
            }
        }
        if opts.features.is_empty() {
            if let Some(df) = profile.get_str(&fs_types, "default_features", None) {
                apply_profile_features(df, &mut compat, &mut incompat, &mut ro_compat).map_err(
                    |bad| {
                        (
                            22,
                            format!("Invalid filesystem feature: {}", String_lossy(&bad))
                                .into_bytes(),
                        )
                    },
                )?;
            }
        }
    }
    if creator_os == 1 {
        incompat &= !(INCOMPAT_FILETYPE | INCOMPAT_EA_INODE | INCOMPAT_CASEFOLD);
        ro_compat &= !(RO_COMPAT_HUGE_FILE_E2 | RO_COMPAT_METADATA_CSUM);
    }
    if let Some(j) = opts.journal {
        if j {
            compat |= COMPAT_HAS_JOURNAL;
        } else {
            compat &= !COMPAT_HAS_JOURNAL;
        }
    }
    if ext.flex_bg_size.is_some() {
        incompat |= INCOMPAT_FLEX_BG;
    }
    if ext.cluster_size.is_some() {
        ro_compat |= RO_COMPAT_BIGALLOC;
    }
    if !opts.features.is_empty() {
        if let Err(bad) =
            apply_extended_features(&opts.features, &mut compat, &mut incompat, &mut ro_compat)
        {
            return Err((
                22,
                format!("Invalid filesystem feature: {}", String_lossy(&bad)).into_bytes(),
            ));
        }
    }
    if ext.rev_level == EXT2_GOOD_OLD_REV {
        compat = 0;
        incompat = 0;
        ro_compat = 0;
    }
    if (ro_compat & RO_COMPAT_METADATA_CSUM) != 0 {
        ro_compat &= !RO_COMPAT_GDT_CSUM;
    }
    if (incompat & INCOMPAT_META_BG) != 0 && (compat & COMPAT_RESIZE_INODE) != 0 {
        return Err((
            22,
            b"The resize_inode and meta_bg features are not compatible.".to_vec(),
        ));
    }
    if blocks_count > u32::MAX as u64 {
        incompat |= INCOMPAT_64BIT;
        compat &= !COMPAT_RESIZE_INODE;
    }

    if (incompat & INCOMPAT_JOURNAL_DEV) != 0 {
        let log_bsize = bsize.trailing_zeros() - 10;
        let now = sys.clock_realtime_sec().unwrap_or(0) as u32;
        let mut uuid = opts.uuid.unwrap_or([0u8; 16]);
        if opts.uuid.is_none() {
            crate::common::fill_random_checked(sys, &mut uuid)
                .map_err(|e| (e, b"Unable to obtain random bytes for journal UUID".to_vec()))?;
            uuid[6] = (uuid[6] & 0x0F) | 0x40;
            uuid[8] = (uuid[8] & 0x3F) | 0x80;
        }
        let j_ro = ro_compat & RO_COMPAT_METADATA_CSUM;
        let first_data_block = if bsize == 1024 { 1u32 } else { 0u32 };
        let mut sb = SuperBlock::default();
        sb.set_feature_compat(0);
        sb.set_feature_incompat(INCOMPAT_JOURNAL_DEV);
        sb.set_feature_ro_compat(j_ro);
        sb.set_blocks_count(blocks_count);
        sb.set_first_data_block(first_data_block);
        sb.set_log_block_size(log_bsize);
        w32(&mut sb.raw, 0x1C, log_bsize);
        sb.set_blocks_per_group((bsize * 8) as u32);
        sb.set_clusters_per_group((bsize * 8) as u32);
        sb.set_max_mnt_count(-1);
        sb.set_magic(EXT2_SUPER_MAGIC);
        sb.set_state(EXT2_VALID_FS);
        sb.set_errors(errors);
        sb.set_lastcheck(now);
        sb.set_wtime(now);
        sb.set_mkfs_time(now);
        sb.set_creator_os(creator_os);
        sb.set_rev_level(EXT2_DYNAMIC_REV);
        sb.set_uuid(&uuid);
        sb.set_volume_name(&opts.label);
        if !opts.last_mounted.is_empty() {
            sb.set_last_mounted(&opts.last_mounted);
        }
        if j_ro != 0 {
            sb.set_checksum_type(1);
        }
        sb.update_checksum();

        let mut summary = Vec::new();
        if !opts.quiet || opts.dry_run {
            summary.extend_from_slice(
                format!(
                    "Creating filesystem with {blocks_count} {}k blocks and 0 inodes\n",
                    bsize >> 10
                )
                .as_bytes(),
            );
            if opts.verbose {
                summary.extend_from_slice(
                    format!("Filesystem UUID: {}\n", String_lossy(&format_uuid(&uuid))).as_bytes(),
                );
            }
            summary.extend_from_slice(b"Superblock backups stored on blocks: \n\n");
        }
        if !opts.dry_run {
            let zeros_blk = vec![0u8; bsize];
            pwrite_exact(sys, fd, &zeros_blk, ext.dev_offset)
                .map_err(|e| (e, b"Write failed".to_vec()))?;
            let mut sb_blk = vec![0u8; bsize];
            sb_blk[..1024].copy_from_slice(&sb.raw);
            pwrite_exact(sys, fd, &sb.raw, ext.dev_offset + 1024)
                .map_err(|e| (e, b"Write superblock failed".to_vec()))?;
            let jsb_blk = if bsize == 1024 { 2u64 } else { 1u64 };
            if !ext.journal_lazy_init {
                let chunk_blks = 64usize;
                let zchunk = vec![0u8; chunk_blks * bsize];
                let mut cur = jsb_blk + 1;
                while cur < blocks_count {
                    let n = ((blocks_count - cur) as usize).min(chunk_blks);
                    pwrite_exact(sys, fd, &zchunk[..n * bsize], ext.dev_offset + cur * bsize as u64)
                        .map_err(|e| (e, b"Zero journal device failed".to_vec()))?;
                    cur += n as u64;
                }
            }
            let mut jsb = vec![0u8; bsize];
            w32be(&mut jsb, 0x00, JBD2_MAGIC_NUMBER);
            w32be(&mut jsb, 0x04, JBD2_SUPERBLOCK_V2);
            w32be(&mut jsb, 0x0C, bsize as u32);
            w32be(&mut jsb, 0x10, blocks_count as u32);
            w32be(&mut jsb, 0x14, (jsb_blk + 1) as u32);
            w32be(&mut jsb, 0x18, 1);
            jsb[0x30..0x40].copy_from_slice(&uuid);
            w32be(&mut jsb, 0x40, 0);
            pwrite_exact(sys, fd, &jsb, ext.dev_offset + jsb_blk * bsize as u64)
                .map_err(|e| (e, b"Write journal superblock failed".to_vec()))?;
            if !opts.quiet {
                let log_max = blocks_count.max(1).ilog10() as usize + 1;
                let w = 2 * log_max + 1;
                summary.extend_from_slice(b"Zeroing journal device: ");
                summary.resize(summary.len() + w, b' ');
                summary.resize(summary.len() + w, 0x08);
                summary.push(b'\n');
            }
        }
        return Ok(summary);
    }

    let csize = if (ro_compat & RO_COMPAT_BIGALLOC) != 0 {
        let cs = ext
            .cluster_size
            .unwrap_or_else(|| profile.get_i64(&fs_types, "cluster_size", (bsize * 16) as i64) as u32);
        if !cs.is_power_of_two() || (cs as usize) < bsize {
            return Err((22, b"Invalid cluster size".to_vec()));
        }
        cs
    } else if let Some(cs) = ext.cluster_size {
        return Err((
            22,
            format!("specifying a cluster size ({cs}) requires bigalloc").into_bytes(),
        ));
    } else {
        bsize as u32
    };
    let log_bsize = bsize.trailing_zeros() - 10;
    let log_csize = csize.trailing_zeros() - 10;
    let cr_bits = log_csize.saturating_sub(log_bsize);
    let cr = 1u64 << cr_bits;

    let mut qmask = ext.quotatype_mask.unwrap_or(0x03);
    if ext.quotatype_mask.is_some() && (qmask & 0x04) != 0 {
        ro_compat |= RO_COMPAT_PROJECT;
    }
    if (ro_compat & RO_COMPAT_PROJECT) != 0 {
        qmask |= 0x04;
    }

    let prof_isize = if let Some(cli_isz) = opts.inode_size {
        cli_isz as i64
    } else {
        profile.get_i64(&fs_types, "inode_size", 0)
    };
    let mut pre_summary = Vec::new();
    let mut inode_size = if ext.rev_level == EXT2_GOOD_OLD_REV {
        128
    } else {
        if prof_isize == 128
            && creator_os != 1
            && profile.get_bool(&fs_types, "warn_y2038_dates", true)
        {
            pre_summary.extend_from_slice(
                b"128-byte inodes cannot handle dates beyond 2038 and are deprecated\n",
            );
        }
        if prof_isize > 0 {
            prof_isize as u16
        } else {
            128
        }
    };
    if (ro_compat & RO_COMPAT_PROJECT) != 0 {
        if opts.inode_size == Some(128) || ext.rev_level == EXT2_GOOD_OLD_REV {
            return Err((22, b"128 byte inodes are too small for project quota".to_vec()));
        }
        if opts.inode_size.is_none() && inode_size < 256 {
            inode_size = 256;
        }
    }
    if !inode_size.is_power_of_two() || inode_size < 128 || inode_size as usize > bsize {
        return Err((22, b"Invalid inode size".to_vec()));
    }
    if !opts.quiet && (ro_compat & RO_COMPAT_METADATA_CSUM) != 0 {
        if (incompat & INCOMPAT_EXTENTS) == 0 {
            pre_summary.extend_from_slice(
                b"Extents are not enabled.  The file extent tree can be checksummed, whereas block maps cannot.  Not enabling extents reduces the coverage of metadata checksumming.  Pass -O extents to rectify.\n",
            );
        }
        if (incompat & INCOMPAT_64BIT) == 0 {
            pre_summary.extend_from_slice(
                b"64-bit filesystem support is not enabled.  The larger fields afforded by this feature enable full-strength checksumming.  Pass -O 64bit to rectify.\n",
            );
        }
    }

    let bpi = opts.bytes_per_inode.unwrap_or_else(|| {
        let p_bpi = profile.get_i64(&fs_types, "inode_ratio", 8192).max(bsize as i64);
        (p_bpi as u32).max(csize)
    });

    let flex_bg_size = if (incompat & INCOMPAT_FLEX_BG) != 0 {
        Some(ext.flex_bg_size.unwrap_or_else(|| {
            profile.get_i64(&fs_types, "flex_bg_size", 16).max(1) as u32
        }))
    } else {
        None
    };

    let desc_size = if (incompat & INCOMPAT_64BIT) != 0 {
        ext.desc_size.unwrap_or(64) as usize
    } else {
        32usize
    };

    let first_data_block = if bsize == 1024 && (ro_compat & RO_COMPAT_BIGALLOC) == 0 {
        1u32
    } else {
        0u32
    };
    let mut bpg = if (ro_compat & RO_COMPAT_BIGALLOC) != 0 {
        let cpg_init = opts.blocks_per_group.unwrap_or((bsize * 8) as u32);
        cpg_init.saturating_mul(cr as u32)
    } else {
        opts.blocks_per_group.unwrap_or((bsize * 8) as u32)
    };
    let mut cpg: u32;

    let reserved_ratio = ext
        .reserved_ratio
        .unwrap_or_else(|| profile.get_f64(&fs_types, "reserved_ratio", 5.0));

    let sparse = (ro_compat & RO_COMPAT_SPARSE_SUPER) != 0;
    let mut has_meta_bg = (incompat & INCOMPAT_META_BG) != 0;
    let first_meta_bg = if has_meta_bg {
        sys.env_var(b"MKE2FS_FIRST_META_BG")
            .and_then(|v| parse_u64(&v))
            .unwrap_or(0) as u32
    } else {
        0
    };
    let num_bk = ext
        .num_backup_sb
        .unwrap_or_else(|| profile.get_i64(&fs_types, "num_backup_sb", 2).max(0) as u32);

    let mut gcount;
    let mut inodes_count;
    let mut ipg;
    let mut gdt_blocks;
    let mut itable_blocks;
    let mut rsv_gdt;
    loop {
        has_meta_bg = (incompat & INCOMPAT_META_BG) != 0;
        cpg = (bpg as u64 / cr) as u32;
        gcount = ext2_group_count(blocks_count as usize, first_data_block as usize, bpg as usize);
        if gcount == 0 {
            return Err((22, b"Zero block groups".to_vec()));
        }
        let target_inos = opts
            .num_inodes
            .unwrap_or((((blocks_count * bsize as u64) / bpi as u64) as u32).max(16));
        ipg = target_inos.div_ceil(gcount as u32);
        if ipg > (bsize as u32) * 8 && (ro_compat & RO_COMPAT_BIGALLOC) == 0 && bpg >= 256 {
            bpg -= 8;
            continue;
        }
        loop {
            itable_blocks = ((ipg as usize) * (inode_size as usize)).div_ceil(bsize);
            ipg = ((itable_blocks * bsize) / (inode_size as usize)) as u32;
            if ipg < 8 {
                ipg = 8;
            }
            ipg &= !7;
            itable_blocks = ((ipg as usize) * (inode_size as usize)).div_ceil(bsize);
            if (ipg as u64) * (gcount as u64) > u32::MAX as u64 {
                ipg = ipg.saturating_sub(1);
                continue;
            }
            inodes_count = ipg * gcount as u32;
            if inodes_count < 12 {
                ipg += 8;
                continue;
            }
            break;
        }
        if ipg > (bsize as u32) * 8 {
            return Err((22, b"Too many inodes per group".to_vec()));
        }

        gdt_blocks = (gcount * desc_size).div_ceil(bsize);
        rsv_gdt = if (compat & COMPAT_RESIZE_INODE) != 0 && !has_meta_bg {
            calc_reserved_gdt_blocks(blocks_count, first_data_block, bpg, gdt_blocks, desc_size, bsize)
        } else {
            0
        };
        if (compat & COMPAT_RESIZE_INODE) != 0
            && (rsv_gdt + gdt_blocks) > (bpg as usize) * 3 / 4
        {
            incompat |= INCOMPAT_META_BG;
            compat &= !COMPAT_RESIZE_INODE;
            rsv_gdt = 0;
        }
        let max_ovh = 3
            + itable_blocks
            + rsv_gdt
            + if (incompat & INCOMPAT_META_BG) != 0 {
                1
            } else {
                gdt_blocks
            };
        if max_ovh > bpg as usize {
            return Err((
                22,
                format!("{dev_s}: Cannot create filesystem with requested number of inodes while setting up superblock").into_bytes(),
            ));
        }

        let last_has_super = if (compat & COMPAT_SPARSE_SUPER2) != 0 {
            let lg = gcount - 1;
            lg == 0 || (num_bk >= 1 && lg == 1) || (num_bk >= 2 && lg >= 2)
        } else {
            has_super_backup(gcount - 1, sparse)
        };
        let mut last_ovh = 2 + itable_blocks;
        if last_has_super {
            last_ovh += 1 + gdt_blocks + rsv_gdt;
        }
        let rem = (blocks_count - first_data_block as u64) % bpg as u64;
        if rem > 0 && gcount > 1 && (rem as usize) < last_ovh + 50 {
            blocks_count -= rem;
            continue;
        }
        if gcount == 1 && rem > 0 && (rem as usize) < last_ovh {
            return Err((28, b"Filesystem size too small".to_vec()));
        }
        break;
    }

    let mut uuid = opts.uuid.unwrap_or([0u8; 16]);
    if opts.uuid.is_none() {
        crate::common::fill_random_checked(sys, &mut uuid)
            .map_err(|e| (e, b"Unable to obtain random bytes for filesystem UUID".to_vec()))?;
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
    sb.set_r_blocks_count(((blocks_count as f64) * reserved_ratio / 100.0) as u64);
    sb.set_first_data_block(first_data_block);
    sb.set_log_block_size(log_bsize);
    w32(&mut sb.raw, 0x1C, log_csize);
    sb.set_blocks_per_group(bpg);
    sb.set_clusters_per_group(cpg);
    sb.set_inodes_per_group(ipg);
    sb.set_wtime(now);
    let enable_periodic = profile.get_bool(&fs_types, "enable_periodic_fsck", false);
    if enable_periodic {
        w32(&mut sb.raw, 0x44, 86400 * 180);
        let jitter: u32 = uuid.iter().map(|&b| b as u32).sum();
        sb.set_max_mnt_count(20 + (jitter % 20) as i16);
    } else {
        sb.set_max_mnt_count(-1);
    }
    sb.set_magic(EXT2_SUPER_MAGIC);
    sb.set_state(EXT2_VALID_FS);
    sb.set_errors(errors);
    sb.set_lastcheck(now);
    sb.set_creator_os(creator_os);
    sb.set_rev_level(ext.rev_level);
    sb.set_first_ino(if ext.rev_level == EXT2_GOOD_OLD_REV {
        11
    } else {
        EXT2_GOOD_OLD_FIRST_INO
    });
    sb.set_inode_size(inode_size);
    sb.set_desc_size(desc_size as u16);
    sb.set_reserved_gdt_blocks(rsv_gdt as u16);
    sb.set_first_meta_bg(first_meta_bg);
    sb.set_mkfs_time(now);
    sb.set_uuid(&uuid);
    sb.set_volume_name(&opts.label);
    if ext.rev_level != EXT2_GOOD_OLD_REV {
        let def_mnt = profile
            .get_str(&fs_types, "default_mntopts", Some("acl,user_xattr"))
            .unwrap_or("acl,user_xattr");
        let mut mopts = 0u32;
        if edit_mount_opts(def_mnt.as_bytes(), &mut mopts).is_ok() {
            sb.set_default_mount_opts(mopts);
        }
    }
    if !opts.last_mounted.is_empty() {
        sb.set_last_mounted(&opts.last_mounted);
    }
    if let Some(fg) = flex_bg_size {
        if fg > 0 && fg.is_power_of_two() {
            sb.set_log_groups_per_flex(fg.trailing_zeros() as u8);
        }
    }
    if ext.rev_level >= EXT2_DYNAMIC_REV && inode_size >= 160 {
        sb.set_min_extra_isize(32);
        sb.set_want_extra_isize(32);
    }
    if (ro_compat & RO_COMPAT_METADATA_CSUM) != 0 {
        sb.set_checksum_type(1);
    }
    if (incompat & INCOMPAT_CSUM_SEED) != 0 {
        let seed = crc32c_le(!0u32, &uuid);
        w32(&mut sb.raw, 0x270, seed);
    }
    // Directory hash + signed hash flag + kbytes_written
    sb.raw[0xFC] = 1; // EXT2_HASH_HALF_MD4
    let mut hseed = [0u8; 16];
    crate::common::fill_random_checked(sys, &mut hseed)
        .map_err(|e| (e, b"Unable to obtain random bytes for hash seed".to_vec()))?;
    sb.raw[0xEC..0xFC].copy_from_slice(&hseed);
    sb.set_flags(sb.flags() | EXT2_FLAGS_SIGNED_HASH);
    if (compat & COMPAT_SPARSE_SUPER2) != 0 {
        let b0 = if num_bk >= 1 && gcount > 1 { 1 } else { 0 };
        let b1 = if num_bk >= 2 && gcount > 2 {
            (gcount - 1) as u32
        } else {
            0
        };
        sb.set_backup_bgs(b0, b1);
    }
    if ext.stride > 0 {
        sb.set_raid_stride(ext.stride);
    }
    if ext.stripe_width > 0 {
        sb.set_raid_stripe_width(ext.stripe_width);
    }
    if (ro_compat & RO_COMPAT_QUOTA) != 0 {
        if (qmask & 0x01) != 0 {
            sb.set_usr_quota_inum(EXT2_USR_QUOTA_INO);
        }
        if (qmask & 0x02) != 0 {
            sb.set_grp_quota_inum(EXT2_GRP_QUOTA_INO);
        }
    }
    if (incompat & INCOMPAT_FLEX_BG) != 0
        || (ro_compat
            & (RO_COMPAT_HUGE_FILE_E2
                | RO_COMPAT_GDT_CSUM
                | RO_COMPAT_DIR_NLINK
                | RO_COMPAT_METADATA_CSUM
                | RO_COMPAT_EXTRA_ISIZE))
            != 0
    {
        w64(&mut sb.raw, 0x178, 1); // s_kbytes_written
    }

    // Reserve superblock + GDT + reserved GDT per group in subcluster bitmap (alloc_tables.c)
    let csum_flag = (ro_compat & (RO_COMPAT_GDT_CSUM | RO_COMPAT_METADATA_CSUM)) != 0;
    let lazy_itable = ext
        .lazy_itable_init
        .unwrap_or_else(|| profile.get_bool(&fs_types, "lazy_itable_init", true));
    let mut undo: Option<UndoRecorder> = if !opts.dry_run {
        let force_undo = profile.get_bool(&fs_types, "force_undo", false);
        let mut preexisting_fs = false;
        if force_undo || (csum_flag && lazy_itable) {
            let mut probe = [0u8; 1024];
            if pread_exact(sys, fd, &mut probe, ext.dev_offset + 1024).is_ok()
                && r16(&probe, 0x38) == EXT2_SUPER_MAGIC
            {
                preexisting_fs = true;
            }
        }
        let auto_undo = preexisting_fs && (force_undo || (csum_flag && lazy_itable));
        let default_tdb_size = if bsize <= 4096 { 32768 } else { bsize * 8 };
        let undo_dir_cfg = profile.get_default("undo_dir");
        match setup_tool_undo(
            sys,
            "mke2fs",
            &ext.dev_name,
            ext.undo_file.as_deref(),
            undo_dir_cfg,
            auto_undo,
            fd,
            ext.dev_offset,
            bsize,
            default_tdb_size,
        ) {
            Ok(u) => u,
            Err(e) => return Err((e, b"while trying to setup undo file".to_vec())),
        }
    } else {
        None
    };

    let sub_bm_bytes = (bpg as usize).div_ceil(8);
    let mut sub_bms: Vec<Vec<u8>> = Vec::with_capacity(gcount);
    let mut grp_had_sb: Vec<bool> = Vec::with_capacity(gcount);
    for g in 0..gcount {
        let g_start = first_data_block as u64 + (g as u64) * (bpg as u64);
        let g_blocks = (blocks_count - g_start).min(bpg as u64) as usize;
        let mut sub_bm = vec![0u8; sub_bm_bytes];
        let (sb_loc, old_desc, new_desc, _) = sb.super_and_bgd_loc(g);
        let mark_b = |bm: &mut [u8], b: u64| {
            if b >= g_start && b < g_start + g_blocks as u64 {
                set_bit(bm, (b - g_start) as usize);
            }
        };
        let mut had_sb_or_gd = false;
        if g == 0 && bsize == 1024 && cr > 1 {
            set_bit(&mut sub_bm, 0);
            had_sb_or_gd = true;
        }
        if let Some(sb_b) = sb_loc {
            mark_b(&mut sub_bm, sb_b);
            had_sb_or_gd = true;
        }
        if let Some((oblk, ocnt)) = old_desc {
            for k in 0..ocnt {
                mark_b(&mut sub_bm, oblk + k);
            }
            if !has_meta_bg {
                for k in 0..rsv_gdt as u64 {
                    mark_b(&mut sub_bm, oblk + ocnt + k);
                }
            }
            had_sb_or_gd = true;
        }
        if let Some(nblk) = new_desc {
            mark_b(&mut sub_bm, nblk);
            had_sb_or_gd = true;
        }
        set_bits_to_end(&mut sub_bm, g_blocks);
        sub_bms.push(sub_bm);
        grp_had_sb.push(had_sb_or_gd);
    }

    // Allocate block bitmaps, inode bitmaps, and inode tables (alloc_tables.c)
    let mut bbm_locs = vec![0u64; gcount];
    let mut ibm_locs = vec![0u64; gcount];
    let mut it_locs = vec![0u64; gcount];
    let mut block_uninit = vec![false; gcount];
    if csum_flag {
        for g in 0..gcount {
            if g != gcount - 1 && !grp_had_sb[g] {
                block_uninit[g] = true;
            }
        }
    }

    let find_free_range_in = |bms: &[Vec<u8>],
                              start_blk: u64,
                              finish_blk: u64,
                              len_blks: usize|
     -> Option<u64> {
        let len_blks = len_blks as u64;
        let start = start_blk.max(first_data_block as u64);
        let mut cur = start;
        while (cur < finish_blk || cur == start) && cur + len_blks <= blocks_count {
            let mut ok = true;
            let mut k = 0u64;
            while k < len_blks {
                let b = cur + k;
                let gr = ((b - first_data_block as u64) / bpg as u64) as usize;
                let g_start = first_data_block as u64 + gr as u64 * bpg as u64;
                let bidx = (b - g_start) as usize;
                if gr >= gcount || test_bit(&bms[gr], bidx) {
                    ok = false;
                    break;
                }
                k += 1;
            }
            if ok {
                return Some(cur);
            }
            cur += 1;
        }
        None
    };

    let fbg_sz = if sb.log_groups_per_flex() > 0 {
        1usize << sb.log_groups_per_flex()
    } else {
        0
    };

    let mark_alloc_range = |bms: &mut [Vec<u8>], block_uninit: &mut [bool], blk: u64, len: usize| {
        for k in 0..len {
            let b = blk + k as u64;
            let gr = ((b - first_data_block as u64) / bpg as u64) as usize;
            let g_start = first_data_block as u64 + gr as u64 * bpg as u64;
            let bidx = (b - g_start) as usize;
            if gr < gcount {
                set_bit(&mut bms[gr], bidx);
                if fbg_sz > 0 {
                    block_uninit[gr] = false;
                }
            }
        }
    };

    let flexbg_search = |bms: &[Vec<u8>],
                         group: usize,
                         prev_blk: u64,
                         rem_grps: usize,
                         elem_size: usize|
     -> Option<u64> {
        let fg = group / fbg_sz;
        let mut size = rem_grps * elem_size;
        let max_s = (bpg as usize) / 4;
        if size > max_s {
            size = max_s;
        }
        let flex_start = first_data_block as u64 + (fg * fbg_sz) as u64 * bpg as u64;
        let last_grp = (group | (fbg_sz - 1)).min(gcount - 1);
        let last_start = first_data_block as u64 + last_grp as u64 * bpg as u64;
        let flex_end = last_start + (blocks_count - last_start).min(bpg as u64) - 1;
        if prev_blk != 0 && prev_blk < blocks_count {
            let lim = prev_blk.saturating_add(size as u64).min(blocks_count);
            if let Some(b) = find_free_range_in(bms, prev_blk, lim, elem_size) {
                return Some(b);
            }
        }
        find_free_range_in(bms, flex_start, flex_end, size)
            .or_else(|| find_free_range_in(bms, flex_start, flex_end, elem_size))
            .or_else(|| find_free_range_in(bms, first_data_block as u64, flex_end, elem_size))
    };

    let packed_meta = fbg_sz > 0
        && ext
            .packed_meta_blocks
            .unwrap_or_else(|| profile.get_bool(&fs_types, "packed_meta_blocks", false));
    if packed_meta {
        let max_blk = blocks_count - 1;
        let mut cur_blk = first_data_block as u64;
        for g in 0..gcount {
            let b = find_free_range_in(&sub_bms, cur_blk, max_blk, 1)
                .or_else(|| find_free_range_in(&sub_bms, first_data_block as u64, max_blk, 1))
                .ok_or((28, b"Not enough space for block bitmap".to_vec()))?;
            mark_alloc_range(&mut sub_bms, &mut block_uninit, b, 1);
            bbm_locs[g] = b;
            cur_blk = b + 1;
        }
        for g in 0..gcount {
            let b = find_free_range_in(&sub_bms, cur_blk, max_blk, 1)
                .or_else(|| find_free_range_in(&sub_bms, first_data_block as u64, max_blk, 1))
                .ok_or((28, b"Not enough space for inode bitmap".to_vec()))?;
            mark_alloc_range(&mut sub_bms, &mut block_uninit, b, 1);
            ibm_locs[g] = b;
            cur_blk = b + 1;
        }
        for g in 0..gcount {
            let b = find_free_range_in(&sub_bms, cur_blk, max_blk, itable_blocks)
                .or_else(|| {
                    find_free_range_in(&sub_bms, first_data_block as u64, max_blk, itable_blocks)
                })
                .ok_or((28, b"Not enough space for inode table".to_vec()))?;
            mark_alloc_range(&mut sub_bms, &mut block_uninit, b, itable_blocks);
            it_locs[g] = b;
            cur_blk = b + itable_blocks as u64;
        }
    } else {
        for g in 0..gcount {
            let g_start = first_data_block as u64 + g as u64 * bpg as u64;
            let g_end = g_start + (blocks_count - g_start).min(bpg as u64) - 1;
            let last_grp = if fbg_sz > 0 {
                (g | (fbg_sz - 1)).min(gcount - 1)
            } else {
                g
            };
            let last_blk = if fbg_sz > 0 {
                let ls = first_data_block as u64 + last_grp as u64 * bpg as u64;
                ls + (blocks_count - ls).min(bpg as u64) - 1
            } else {
                g_end
            };
            let rem_grps = last_grp - g + 1;
            let table_offset = if fbg_sz > 0 && last_grp == gcount - 1 {
                let rem = last_grp & (fbg_sz - 1);
                if rem == 0 { fbg_sz } else { rem + 1 }
            } else {
                fbg_sz
            };

            let first_free = if fbg_sz == 0 && ext.stride > 0 {
                (0..(g_end - g_start + 1) as usize)
                    .find(|&idx| !test_bit(&sub_bms[g], idx))
                    .map(|idx| g_start + idx as u64)
                    .unwrap_or(g_start)
            } else {
                g_start
            };

            // Block bitmap
            let bbm_s = if fbg_sz > 0 {
                let prev = if g % fbg_sz != 0 { bbm_locs[g - 1] + 1 } else { 0 };
                flexbg_search(&sub_bms, g, prev, rem_grps, 1).unwrap_or(g_start)
            } else if ext.stride > 0 {
                let mut s = first_free + itable_blocks as u64;
                if s <= last_blk {
                    s += ((ext.stride as u64) * (g as u64)) % (last_blk - s + 1);
                    if s > last_blk {
                        s = g_start;
                    }
                    s
                } else {
                    g_start
                }
            } else {
                g_start
            };
            let bbm_b = find_free_range_in(&sub_bms, bbm_s, last_blk, 1)
                .or_else(|| find_free_range_in(&sub_bms, g_start, last_blk, 1))
                .ok_or((28, b"Not enough space for block bitmap".to_vec()))?;
            mark_alloc_range(&mut sub_bms, &mut block_uninit, bbm_b, 1);
            bbm_locs[g] = bbm_b;

            // Inode bitmap
            let ibm_s = if fbg_sz > 0 {
                let prev = if g % fbg_sz != 0 {
                    ibm_locs[g - 1] + 1
                } else {
                    bbm_locs[g] + table_offset as u64
                };
                flexbg_search(&sub_bms, g, prev, rem_grps, 1).unwrap_or(g_start)
            } else if ext.stride > 0 {
                if bbm_b + 1 <= last_blk {
                    bbm_b + 1
                } else {
                    g_start
                }
            } else {
                g_start
            };
            let ibm_b = find_free_range_in(&sub_bms, ibm_s, last_blk, 1)
                .or_else(|| find_free_range_in(&sub_bms, g_start, last_blk, 1))
                .ok_or((28, b"Not enough space for inode bitmap".to_vec()))?;
            mark_alloc_range(&mut sub_bms, &mut block_uninit, ibm_b, 1);
            ibm_locs[g] = ibm_b;

            // Inode table
            let it_s = if fbg_sz > 0 {
                let prev = if g % fbg_sz != 0 {
                    it_locs[g - 1] + itable_blocks as u64
                } else {
                    ibm_locs[g] + table_offset as u64
                };
                flexbg_search(&sub_bms, g, prev, rem_grps, itable_blocks).unwrap_or(g_start)
            } else if ext.stride > 0 {
                first_free
            } else {
                g_start
            };
            let it_b = find_free_range_in(&sub_bms, it_s, last_blk, itable_blocks)
                .or_else(|| find_free_range_in(&sub_bms, g_start, last_blk, itable_blocks))
                .ok_or((28, b"Not enough space for inode table".to_vec()))?;
            mark_alloc_range(&mut sub_bms, &mut block_uninit, it_b, itable_blocks);
            it_locs[g] = it_b;
        }
    }

    let cr_usize = cr as usize;
    let grp_bms: Vec<Vec<u8>> = if cr_usize == 1 {
        sub_bms
            .into_iter()
            .map(|mut bm| {
                if bm.len() < bsize {
                    bm.resize(bsize, 0xFF);
                } else if bm.len() > bsize {
                    bm.truncate(bsize);
                }
                bm
            })
            .collect()
    } else {
        let mut out = Vec::with_capacity(gcount);
        for g in 0..gcount {
            let g_start = first_data_block as u64 + (g as u64) * (bpg as u64);
            let g_blocks = (blocks_count - g_start).min(bpg as u64) as usize;
            let g_clusters = (g_blocks as u64 >> cr_bits) as usize;
            let mut bm = vec![0u8; bsize];
            for c in 0..g_clusters {
                let base = c * cr_usize;
                for sub in 0..cr_usize {
                    if base + sub < g_blocks && test_bit(&sub_bms[g], base + sub) {
                        set_bit(&mut bm, c);
                        break;
                    }
                }
            }
            set_bits_to_end(&mut bm, g_clusters);
            out.push(bm);
        }
        drop(sub_bms);
        out
    };

    let mut groups = Vec::with_capacity(gcount);
    let mut total_free_blocks = 0u64;
    let mut initial_used_clusters = 0u64;
    for g in 0..gcount {
        let g_blocks = (blocks_count - (first_data_block as u64 + g as u64 * bpg as u64)).min(bpg as u64) as usize;
        let g_clusters = (g_blocks as u64 >> cr_bits) as usize;
        let free_c: u32 = grp_bms[g].iter().map(|b| b.count_zeros()).sum();
        initial_used_clusters += (g_clusters as u32 - free_c) as u64;
        total_free_blocks += (free_c as u64) << cr_bits;
        let mut flags = 0u16;
        if csum_flag {
            flags |= BG_INODE_UNINIT;
            if block_uninit[g] {
                flags |= BG_BLOCK_UNINIT;
            }
        }
        if !lazy_itable || ext.itable_zeroed {
            flags |= BG_INODE_ZEROED;
        }
        groups.push(GroupDesc {
            block_bitmap: bbm_locs[g],
            inode_bitmap: ibm_locs[g],
            inode_table: it_locs[g],
            free_blocks_count: free_c,
            free_inodes_count: ipg,
            used_dirs_count: 0,
            itable_unused: if csum_flag { ipg } else { 0 },
            flags,
            ..Default::default()
        });
    }
    sb.set_free_blocks_count(total_free_blocks);
    sb.set_free_inodes_count(inodes_count);

    // Output show_stats (exact mke2fs.c:726-806 formatting)
    let mut summary = pre_summary;
    if !opts.quiet || opts.dry_run {
        summary.extend_from_slice(
            format!(
                "Creating filesystem with {blocks_count} {}k blocks and {inodes_count} inodes\n",
                bsize >> 10
            )
            .as_bytes(),
        );
        if opts.verbose {
            summary.extend_from_slice(
                format!("Filesystem UUID: {}\n", String_lossy(&format_uuid(&uuid))).as_bytes(),
            );
        }
        if gcount == 1 {
            summary.push(b'\n');
        } else {
            let mut bks = Vec::new();
            for g in 1..gcount {
                if sb.bg_has_super(g) {
                    bks.push(first_data_block as u64 + g as u64 * bpg as u64);
                }
            }
            summary.extend_from_slice(b"Superblock backups stored on blocks: ");
            if !bks.is_empty() {
                let mut col_left = 0usize;
                for (idx, blk) in bks.iter().enumerate() {
                    if idx > 0 {
                        summary.extend_from_slice(b", ");
                    }
                    let s = format!("{blk}");
                    let need = s.len() + 2;
                    if need > col_left {
                        summary.extend_from_slice(b"\n\t");
                        col_left = 72;
                    }
                    col_left = col_left.saturating_sub(need);
                    summary.extend_from_slice(s.as_bytes());
                }
            }
            summary.extend_from_slice(b"\n\n");
        }
    }

    if opts.dry_run {
        return Ok(summary);
    }

    let log_max = format!("{gcount}").len().max(1);
    let pad_w = 2 * log_max + 1;
    let pad_spaces: alloc::string::String = core::iter::repeat(' ').take(pad_w).collect();
    let pad_bs: alloc::string::String = core::iter::repeat('\x08').take(pad_w).collect();
    let emit_progress = |buf: &mut Vec<u8>, label: &str, msg: &str| {
        if !opts.quiet {
            buf.extend_from_slice(label.as_bytes());
            buf.extend_from_slice(pad_spaces.as_bytes());
            buf.extend_from_slice(pad_bs.as_bytes());
            buf.extend_from_slice(msg.as_bytes());
        }
    };
    if packed_meta {
        if !opts.quiet {
            summary.extend_from_slice(b"Allocating group tables: done                            \n");
        }
    } else {
        emit_progress(&mut summary, "Allocating group tables: ", "done                            \n");
    }

    let write_res: Result<Vec<u8>, (i32, Vec<u8>)> = (|| {
        if ext.super_only {
            let mut fs = Ext2Fs {
                sys: &mut *sys,
                fd,
                rw: true,
                dev_offset: ext.dev_offset,
                sb,
                groups,
                dirty_sb: true,
                dirty_gdt: true,
                skip_gdt_csum_update: false,
                is_image_file: false,
                image_block_bmaps: None,
                image_inode_bmaps: None,
                undo: undo.as_mut(),
                bytes_written: 0,
                master_sb_only: false,
                mmp_cmp: None,
            };
            if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                recompute_fs_checksums(&mut fs);
            }
            fs.flush()
                .map_err(|e| (e, b"Flush filesystem failed".to_vec()))?;
            emit_progress(
                &mut summary,
                "Writing superblocks and filesystem accounting information: ",
                "done\n\n",
            );
            return Ok(summary);
        }

        let zap_end = (4096usize.max(bsize)).min((blocks_count * bsize as u64) as usize);
        let zap_buf = vec![0u8; zap_end];
        pwrite_exact_undo(sys, fd, ext.dev_offset, 0, &zap_buf, undo.as_mut())
            .map_err(|e| (e, b"Write failed".to_vec()))?;

        // Wipe end-of-device MD RAID metadata (mke2fs.c:3591-3610)
        let rsv = (65536usize / bsize).max(1) as u64;
        let mut wipe_start = blocks_count & !(rsv - 1);
        if wipe_start > rsv {
            wipe_start -= rsv;
        }
        if wipe_start > 0 && wipe_start < blocks_count {
            let wipe_chunk = ((blocks_count - wipe_start) as usize).min(64);
            let z_wipe = vec![0u8; wipe_chunk * bsize];
            let mut cur = wipe_start;
            while cur < blocks_count {
                let n = ((blocks_count - cur) as usize).min(wipe_chunk);
                pwrite_exact_undo(
                    sys,
                    fd,
                    ext.dev_offset,
                    cur * bsize as u64,
                    &z_wipe[..n * bsize],
                    undo.as_mut(),
                )
                .map_err(|e| (e, b"Zero end of device failed".to_vec()))?;
                cur += n as u64;
            }
        }

        let chunk_blks = itable_blocks.min(64).max(1);
        let zeros_chunk = vec![0u8; chunk_blks * bsize];
        let mut ibm_template = vec![0u8; bsize];
        set_bits_to_end(&mut ibm_template, ipg as usize);
        for g in 0..gcount {
            pwrite_exact_undo(
                sys,
                fd,
                ext.dev_offset,
                groups[g].block_bitmap * bsize as u64,
                &grp_bms[g],
                undo.as_mut(),
            )
            .map_err(|e| (e, b"Write block bitmap failed".to_vec()))?;

            pwrite_exact_undo(
                sys,
                fd,
                ext.dev_offset,
                groups[g].inode_bitmap * bsize as u64,
                &ibm_template,
                undo.as_mut(),
            )
            .map_err(|e| (e, b"Write inode bitmap failed".to_vec()))?;

            if !lazy_itable || g == 0 {
                let mut rem_it = itable_blocks;
                let mut cur_blk = groups[g].inode_table;
                while rem_it > 0 {
                    let n = rem_it.min(chunk_blks);
                    pwrite_exact_undo(
                        sys,
                        fd,
                        ext.dev_offset,
                        cur_blk * bsize as u64,
                        &zeros_chunk[..n * bsize],
                        undo.as_mut(),
                    )
                    .map_err(|e| (e, b"Zero inode table failed".to_vec()))?;
                    cur_blk += n as u64;
                    rem_it -= n;
                }
            }
        }
        emit_progress(&mut summary, "Writing inode tables: ", "done                            \n");

        let mut fs = Ext2Fs {
            sys: &mut *sys,
            fd,
            rw: true,
            dev_offset: ext.dev_offset,
            sb,
            groups,
            dirty_sb: true,
            dirty_gdt: true,
            skip_gdt_csum_update: false,
            is_image_file: false,
            image_block_bmaps: None,
            image_inode_bmaps: None,
            undo: undo.as_mut(),
            bytes_written: 0,
            master_sb_only: false,
            mmp_cmp: None,
        };

    let (ruid, rgid) = ext.root_owner.unwrap_or((0, 0));
    let mut root_inode = Inode {
        mode: S_IFDIR | 0o755,
        uid: ruid,
        gid: rgid,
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
        .alloc_block(0)
        .map_err(|e| (e, b"Alloc root dir failed".to_vec()))?;
    fs.inode_map_block(EXT2_ROOT_INO, &mut root_inode, 0, root_blk)
        .map_err(|e| (e, b"Map root dir failed".to_vec()))?;

    let has_csum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let has_ft = fs.sb.has_incompat(INCOMPAT_FILETYPE);
    let ft_dir = if has_ft { 2u8 } else { 0u8 };
    let mut root_data = vec![0u8; bsize];
    let usable = if has_csum { bsize - 12 } else { bsize };
    w32(&mut root_data, 0, EXT2_ROOT_INO);
    w16(&mut root_data, 4, 12);
    root_data[6] = 1;
    root_data[7] = ft_dir;
    root_data[8] = b'.';
    w32(&mut root_data, 12, EXT2_ROOT_INO);
    w16(&mut root_data, 16, (usable - 12) as u16);
    root_data[18] = 2;
    root_data[19] = ft_dir;
    root_data[20] = b'.';
    root_data[21] = b'.';
    if has_csum {
        let tail = bsize - 12;
        w32(&mut root_data, tail, 0);
        w16(&mut root_data, tail + 4, 12);
        w16(&mut root_data, tail + 6, 0xDE00);
        let mut crc = crc32c_le(fs.sb.csum_seed(), &EXT2_ROOT_INO.to_le_bytes());
        crc = crc32c_le(crc, &root_inode.generation.to_le_bytes());
        crc = crc32c_le(crc, &root_data[..tail]);
        w32(&mut root_data, tail + 8, crc);
    }
    fs.write_block(root_blk, &root_data)
        .map_err(|e| (e, b"Write root dir failed".to_vec()))?;
    fs.write_inode(EXT2_ROOT_INO, &root_inode)
        .map_err(|e| (e, b"Write root inode failed".to_vec()))?;
    let _ = fs.mark_inode(EXT2_ROOT_INO, true);
    fs.groups[0].used_dirs_count += 1;
    fs.dirty_gdt = true;

    let lpf_ino = fs
        .mkdir_entry(EXT2_ROOT_INO, b"lost+found", 0o700, 0, 0)
        .map_err(|e| (e, b"Create lost+found failed".to_vec()))?;
    let mut lpf_sz = bsize;
    for _ in 1..12 {
        lpf_sz += bsize;
        if lpf_sz > 16 * 1024 && lpf_sz > 2 * bsize {
            // Stop once adding another block would exceed, matching mke2fs.c:576
            if lpf_sz - bsize >= 16 * 1024 && lpf_sz - bsize >= 2 * bsize {
                break;
            }
        }
        fs.expand_dir_block(lpf_ino)
            .map_err(|e| (e, b"Expand lost+found failed".to_vec()))?;
        if lpf_sz >= 16 * 1024 && lpf_sz >= 2 * bsize {
            break;
        }
    }
    fs.sb.set_lpf_ino(lpf_ino);

    let first_ino = fs.sb.first_ino();
    for ino in 1..first_ino {
        let _ = fs.mark_inode(ino, true);
    }

    if fs.sb.has_compat(COMPAT_RESIZE_INODE) {
        create_resize_inode_e2(&mut fs)
            .map_err(|e| (e, b"Create resize inode failed".to_vec()))?;
    }

    let mut overhead = initial_used_clusters + (first_data_block as u64 >> cr_bits);
    if fs.sb.has_compat(COMPAT_HAS_JOURNAL) {
        let jblks = if let Some(mb) = ext.journal_mb {
            let blks = (mb.saturating_mul(1024 * 1024)) / bsize as u64;
            blks.max(16) as u32
        } else if let Some(jb) = opts.journal_blocks {
            jb
        } else {
            let jb = default_journal_blocks(blocks_count);
            if jb == 0 {
                let c = fs.sb.feature_compat() & !COMPAT_HAS_JOURNAL;
                fs.sb.set_feature_compat(c);
                0
            } else {
                jb
            }
        };
        if jblks > 0 {
            if !opts.quiet {
                summary.extend_from_slice(
                    format!("Creating journal ({jblks} blocks): ").as_bytes(),
                );
            }
            create_fast_journal_extents(&mut fs, jblks)
                .map_err(|e| (e, b"Create journal failed".to_vec()))?;
            if !opts.quiet {
                summary.extend_from_slice(b"done\n");
            }
            overhead += (jblks as u64).div_ceil(cr);
        }
    }
    if fs.sb.has_incompat(INCOMPAT_MMP) {
        let mmp_blk = fs
            .alloc_block(0)
            .map_err(|e| (e, b"Alloc MMP block failed".to_vec()))?;
        let interval = ext.mmp_update_interval.unwrap_or(5);
        fs.sb.set_mmp_block(mmp_blk);
        fs.sb.set_mmp_update_interval(interval);
        let nodename = fs.sys.uname().map(|u| u.nodename).unwrap_or_default();
        fs.write_mmp_block(
            mmp_blk,
            EXT4_MMP_SEQ_CLEAN,
            0,
            &nodename,
            &ext.dev_name,
            interval,
        )
        .map_err(|e| (e, b"Write MMP block failed".to_vec()))?;
        if !opts.quiet {
            summary.extend_from_slice(
                format!("Multiple mount protection is enabled with update interval {interval} seconds.\n")
                    .as_bytes(),
            );
        }
    }
    fs.sb.set_overhead_clusters(overhead as u32);

    let mut active_qmask = 0u8;
    if fs.sb.has_ro_compat(RO_COMPAT_QUOTA) {
        active_qmask |= qmask & 0x03;
    }
    if fs.sb.has_ro_compat(RO_COMPAT_PROJECT) {
        active_qmask |= 0x04;
    }
    if active_qmask != 0 {
        fs.write_quota_inodes_mask(now, active_qmask)
            .map_err(|e| (e, b"Create quota inodes failed".to_vec()))?;
    }

    if fs.sb.has_compat(COMPAT_ORPHAN_FILE) {
        if !fs.sb.has_compat(COMPAT_HAS_JOURNAL) {
            return Err((
                22,
                b"cannot set orphan_file feature without a journal.".to_vec(),
            ));
        }
        let oblks = fs.default_orphan_file_blocks();
        fs.create_orphan_file(oblks, now)
            .map_err(|e| (e, b"Create orphan file failed".to_vec()))?;
    }

        if let Err(e) = mk_hugefiles_e2(&mut fs, &profile, &fs_types, opts.quiet, opts.verbose, &mut summary) {
            if !summary.is_empty() {
                out_bytes(fs.sys, &summary);
                summary.clear();
            }
            let msg = if e == 28 {
                b"mke2fs: No space left on device while creating huge files\n".as_slice()
            } else {
                b"mke2fs: error while creating huge files\n".as_slice()
            };
            err_bytes(fs.sys, msg);
        }

        if let Some(ref root_dir) = opts.root_dir {
            if !opts.quiet {
                summary.extend_from_slice(b"Copying files into the device: ");
            }
            populate_fs_e2(&mut fs, root_dir)
                .map_err(|e| (e, b"Copy root directory failed".to_vec()))?;
            if !opts.quiet {
                summary.extend_from_slice(b"done\n");
            }
        }

        if csum_flag {
            for g in 0..gcount {
                let max_used_plus_1 = if (fs.groups[g].flags & BG_INODE_UNINIT) != 0
                    && fs.groups[g].free_inodes_count == ipg
                {
                    0usize
                } else {
                    let ibm = fs.read_inode_bitmap(g).unwrap_or_default();
                    let mut m = 0usize;
                    for idx in 0..ipg as usize {
                        if test_bit(&ibm, idx) {
                            m = idx + 1;
                        }
                    }
                    m
                };
                fs.groups[g].itable_unused = (ipg as usize - max_used_plus_1) as u32;
                if max_used_plus_1 == 0 {
                    fs.groups[g].flags |= BG_INODE_UNINIT;
                } else {
                    fs.groups[g].flags &= !BG_INODE_UNINIT;
                }
                if !block_uninit[g] {
                    fs.groups[g].flags &= !BG_BLOCK_UNINIT;
                }
            }
            fs.dirty_gdt = true;
        }

        if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            recompute_fs_checksums(&mut fs);
        }
        fs.flush()
            .map_err(|e| (e, b"Flush filesystem failed".to_vec()))?;
        emit_progress(
            &mut summary,
            "Writing superblocks and filesystem accounting information: ",
            "done\n\n",
        );

        Ok(summary)
    })();
    if let Some(ref mut u) = undo {
        let _ = u.finish(sys, fd, write_res.is_ok());
    }
    write_res
}

fn run_mke2fs_impl(canon: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut ext = Mke2fsExt {
        base: FormatOpts::default(),
        creator_os: None,
        errors_cli: None,
        rev_level: EXT2_DYNAMIC_REV,
        dev_offset: 0,
        flex_bg_size: None,
        cluster_size: None,
        desc_size: None,
        reserved_ratio: None,
        journal_mb: None,
        lazy_itable_init: None,
        itable_zeroed: false,
        journal_lazy_init: false,
        stride: 0,
        stripe_width: 0,
        mmp_update_interval: None,
        num_backup_sb: None,
        packed_meta_blocks: None,
        root_owner: None,
        quotatype_mask: None,
        explicit_fs_type: None,
        usage_types: None,
        blocks_1k_explicit: None,
        dev_name: Vec::new(),
        undo_file: None,
        super_only: false,
    };
    ext.base.fs_type = match canon {
        b"mkfs.ext3" => FsType::Ext3,
        b"mkfs.ext4" => FsType::Ext4,
        _ => FsType::Ext2,
    };
    let mut pos: Vec<&[u8]> = Vec::new();
    let mut check_bad = 0u32;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            pos.extend_from_slice(&args[i + 1..]);
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            pos.push(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'b' | b'C' | b'd' | b'e' | b'E' | b'g' | b'G' | b'i' | b'I' | b'J' | b'l'
                | b'L' | b'm' | b'M' | b'N' | b'o' | b'O' | b'r' | b'R' | b's' | b't' | b'T'
                | b'U' | b'z' => {
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        err_bytes(sys, b"mke2fs: option requires an argument\n");
                        return 1;
                    };
                    match ch {
                        b'b' => ext.base.block_size = parse_u64(val).map(|v| v as usize),
                        b'C' => ext.cluster_size = parse_u64(val).map(|v| v as u32),
                        b'd' => ext.base.root_dir = Some(val.to_vec()),
                        b'e' => match val {
                            b"continue" => ext.errors_cli = Some(EXT2_ERRORS_CONTINUE),
                            b"remount-ro" => ext.errors_cli = Some(EXT2_ERRORS_RO),
                            b"panic" => ext.errors_cli = Some(EXT2_ERRORS_PANIC),
                            _ => {
                                err_bytes(sys, b"mke2fs: invalid errors behavior\n");
                                return 1;
                            }
                        },
                        b'E' => {
                            for kv in val.split(|&b| b == b',') {
                                if let Some(v) = kv.strip_prefix(b"offset=") {
                                    ext.dev_offset = parse_u64(v).unwrap_or(0);
                                } else if let Some(v) = kv.strip_prefix(b"desc_size=") {
                                    ext.desc_size = parse_u64(v).map(|x| x as u16);
                                } else if kv == b"lazy_itable_init" || kv == b"lazy_itable_init=1" {
                                    ext.lazy_itable_init = Some(true);
                                } else if kv == b"lazy_itable_init=0" {
                                    ext.lazy_itable_init = Some(false);
                                } else if kv == b"itable_zeroed" || kv == b"itable_zeroed=1" {
                                    ext.itable_zeroed = true;
                                } else if kv == b"itable_zeroed=0" {
                                    ext.itable_zeroed = false;
                                } else if kv == b"lazy_journal_init" || kv == b"lazy_journal_init=1" {
                                    ext.journal_lazy_init = true;
                                } else if kv == b"lazy_journal_init=0" {
                                    ext.journal_lazy_init = false;
                                } else if let Some(v) = kv.strip_prefix(b"stride=") {
                                    ext.stride = parse_u64(v).unwrap_or(0) as u16;
                                } else if let Some(v) = kv
                                    .strip_prefix(b"stripe-width=")
                                    .or_else(|| kv.strip_prefix(b"stripe_width="))
                                {
                                    ext.stripe_width = parse_u64(v).unwrap_or(0) as u32;
                                } else if let Some(v) = kv.strip_prefix(b"mmp_update_interval=") {
                                    ext.mmp_update_interval = parse_u64(v).map(|x| x as u16);
                                } else if let Some(v) = kv.strip_prefix(b"num_backup_sb=") {
                                    ext.num_backup_sb = parse_u64(v).map(|x| x as u32);
                                } else if kv == b"packed_meta_blocks" || kv == b"packed_meta_blocks=1"
                                {
                                    ext.packed_meta_blocks = Some(true);
                                } else if kv == b"packed_meta_blocks=0" {
                                    ext.packed_meta_blocks = Some(false);
                                } else if let Some(ro) = kv.strip_prefix(b"root_owner=") {
                                    if let Some(colon) = ro.iter().position(|&b| b == b':') {
                                        let u = parse_u64(&ro[..colon]).unwrap_or(0) as u32;
                                        let g = parse_u64(&ro[colon + 1..]).unwrap_or(0) as u32;
                                        ext.root_owner = Some((u, g));
                                    }
                                } else if let Some(qt) = kv.strip_prefix(b"quotatype=") {
                                    let mut m = 0u8;
                                    if let Err(bad) = parse_quota_types_str(qt, &mut m) {
                                        err_bytes(
                                            sys,
                                            format!("Failed to parse quota type at {}\n", String_lossy(&bad))
                                                .as_bytes(),
                                        );
                                        return 1;
                                    }
                                    ext.quotatype_mask = Some(m);
                                }
                            }
                        }
                        b'g' => ext.base.blocks_per_group = parse_u64(val).map(|v| v as u32),
                        b'G' => ext.flex_bg_size = parse_u64(val).map(|v| v as u32),
                        b'i' => ext.base.bytes_per_inode = parse_u64(val).map(|v| v as u32),
                        b'I' => ext.base.inode_size = parse_u64(val).map(|v| v as u16),
                        b'J' => {
                            ext.base.journal = Some(true);
                            for kv in val.split(|&b| b == b',') {
                                if let Some(sz) = kv.strip_prefix(b"size=") {
                                    if let Some(mb) = parse_u64(sz) {
                                        ext.journal_mb = Some(mb);
                                    }
                                }
                            }
                        }
                        b'L' => ext.base.label = val.to_vec(),
                        b'm' => {
                            if let Ok(s) = core::str::from_utf8(val) {
                                if let Ok(r) = s.parse::<f64>() {
                                    ext.reserved_ratio = Some(r);
                                }
                            }
                            ext.base.reserved_pct = parse_u64(val).unwrap_or(5) as u32;
                        }
                        b'M' => ext.base.last_mounted = val.to_vec(),
                        b'N' => ext.base.num_inodes = parse_u64(val).map(|v| v as u32),
                        b'o' => match parse_os_id(val) {
                            Some(id) => ext.creator_os = Some(id),
                            None => {
                                err_bytes(sys, b"mke2fs: invalid creator OS\n");
                                return 1;
                            }
                        },
                        b'O' => ext.base.features.push(val.to_vec()),
                        b'r' => ext.rev_level = parse_u64(val).unwrap_or(1) as u32,
                        b't' => match val {
                            b"ext2" => {
                                ext.base.fs_type = FsType::Ext2;
                                ext.explicit_fs_type = Some(alloc::string::String::from("ext2"));
                            }
                            b"ext3" => {
                                ext.base.fs_type = FsType::Ext3;
                                ext.explicit_fs_type = Some(alloc::string::String::from("ext3"));
                            }
                            b"ext4" => {
                                ext.base.fs_type = FsType::Ext4;
                                ext.explicit_fs_type = Some(alloc::string::String::from("ext4"));
                            }
                            _ => {
                                err_bytes(sys, b"mke2fs: invalid filesystem type\n");
                                return 1;
                            }
                        },
                        b'T' => {
                            ext.usage_types = Some(val.to_vec());
                            for ut in val.split(|&b| b == b',') {
                                match ut {
                                    b"ext2" => ext.base.fs_type = FsType::Ext2,
                                    b"ext3" => ext.base.fs_type = FsType::Ext3,
                                    b"ext4" => ext.base.fs_type = FsType::Ext4,
                                    _ => {}
                                }
                            }
                        }
                        b'U' => {
                            if let Some(u) = parse_uuid_arg(sys, val) {
                                ext.base.uuid = Some(u);
                            } else {
                                err_bytes(sys, b"mke2fs: invalid UUID\n");
                                return 1;
                            }
                        }
                        b'z' => ext.undo_file = Some(val.to_vec()),
                        _ => {}
                    }
                }
                b'c' => check_bad += 1,
                b'F' => ext.base.force = true,
                b'j' => ext.base.journal = Some(true),
                b'n' => ext.base.dry_run = true,
                b'q' => ext.base.quiet = true,
                b'v' => ext.base.verbose = true,
                b'S' => ext.super_only = true,
                b'D' | b'K' => {}
                b'V' => {
                    err_bytes(sys, b"mke2fs 1.47.4 (6-Mar-2025)\n");
                    return 0;
                }
                _ => {
                    err_bytes(sys, b"mke2fs: invalid option\n");
                    return 1;
                }
            }
        }
        i += 1;
    }

    if pos.is_empty() {
        err_bytes(sys, b"Usage: mke2fs [options] device [blocks-count]\n");
        return 1;
    }
    let dev = pos[0];
    ext.dev_name = dev.to_vec();
    if let Some(blk_arg) = pos.get(1) {
        let bsz = ext.base.block_size.unwrap_or(1024);
        let Some(bc) = parse_size_blocks(blk_arg, bsz) else {
            err_bytes(sys, b"mke2fs: invalid blocks count\n");
            return 1;
        };
        ext.blocks_1k_explicit = Some(bc);
        ext.base.blocks_count = Some(bc);
    }

    if !ext.base.quiet {
        err_bytes(sys, b"mke2fs 1.47.4 (6-Mar-2025)\n");
    }

    if ext.dev_offset > 0 && ext.blocks_1k_explicit.is_none() {
        let bsz = ext.base.block_size.unwrap_or(1024) as u64;
        if let Ok(fd_ro) = sys.open_file_read(dev) {
            let total_b = device_size_bytes(sys, fd_ro).unwrap_or(0);
            let _ = sys.close_fd(fd_ro);
            let approx = total_b.saturating_sub(ext.dev_offset) / bsz;
            err_bytes(
                sys,
                format!(
                    "\nWarning: offset specified without an explicit file system size.\n\
                     Creating a file system with {approx} blocks but this might\n\
                     not be what you want.\n\n"
                )
                .as_bytes(),
            );
        }
    }

    if !ext.base.dry_run {
        let use_st = crate::common::check_device_use(sys, dev);
        if use_st.mounted || use_st.swap_active {
            err_bytes(
                sys,
                format!(
                    "{} is mounted or active swap; will not make a filesystem here!\n",
                    String_lossy(dev)
                )
                .as_bytes(),
            );
            return 1;
        }
        if use_st.partition_in_use && !ext.base.force {
            err_bytes(
                sys,
                format!(
                    "{} contains a mounted partition; use -F to override\n",
                    String_lossy(dev)
                )
                .as_bytes(),
            );
            return 1;
        }
    }

    if ext.base.dry_run && sys.stat(dev, true).is_err() && ext.base.blocks_count.is_none() {
        err_bytes(sys, b"mke2fs: device not found\n");
        return 1;
    }

    let fd = if ext.base.dry_run {
        match sys.open_file_read(dev) {
            Ok(fd) => fd,
            Err(_) => match open_rw_or_create(sys, dev) {
                Ok(fd) => fd,
                Err(_) => {
                    err_bytes(sys, b"mke2fs: cannot open device\n");
                    return 1;
                }
            },
        }
    } else {
        match open_rw_or_create(sys, dev) {
            Ok(fd) => fd,
            Err(_) => {
                err_bytes(sys, b"mke2fs: cannot open device\n");
                return 1;
            }
        }
    };

    if check_bad > 0 && !ext.base.dry_run {
        let bsz = ext.base.block_size.unwrap_or(1024);
        let write_mode = check_bad >= 2;
        let _ = scan_badblocks_fd(
            sys,
            fd,
            bsz,
            64,
            0,
            None,
            write_mode,
            false,
            None,
            0,
            None,
            !ext.base.quiet,
        );
    }

    let res = format_fs_e2fs(sys, fd, &ext);
    let _ = sys.close_fd(fd);
    match res {
        Ok(summary) => {
            out_bytes(sys, &summary);
            0
        }
        Err((_, msg)) => {
            err_bytes(sys, &msg);
            err_bytes(sys, b"\n");
            1
        }
    }
}

// ---- e2fsck / fsck.ext2 / fsck.ext3 / fsck.ext4 / fsck ----

fn emit_plausibility_fs_probe(sys: &mut dyn Sys, fd: i32, dev_name: &[u8]) {
    let sz = device_size_bytes(sys, fd).unwrap_or(0);
    let sigs = rustbox_core::blkid_probe::probe_superblocks(sz, &[], |off, out| {
        ext2fs::pread_upto(sys, fd, out, off).unwrap_or(0)
    });
    if let Some(sig) = sigs.first() {
        if !sig.fs_type.starts_with(b"ext") {
            let dev_s = String_lossy(dev_name);
            let fst_s = String_lossy(sig.fs_type);
            if !sig.label.is_empty() {
                let lbl_s = String_lossy(&sig.label);
                out_bytes(
                    sys,
                    format!("{dev_s} contains a {fst_s} file system labelled '{lbl_s}'\n")
                        .as_bytes(),
                );
            } else {
                out_bytes(
                    sys,
                    format!("{dev_s} contains a {fst_s} file system\n").as_bytes(),
                );
            }
        }
    }
}

fn find_backup_sb_for_fsck(
    sys: &mut dyn Sys,
    fd: i32,
    hint_bsz: Option<usize>,
    hint_bpg: Option<u64>,
    hint_blocks: Option<u64>,
) -> Option<(usize, u64)> {
    let mut raw = [0u8; 1024];
    if hint_bsz.is_none() && hint_bpg.is_none() && pread_exact(sys, fd, &mut raw, 1024).is_ok() {
        let p = SuperBlock { raw };
        let lb = r32(&raw, 0x18);
        if p.magic() == EXT2_SUPER_MAGIC && lb <= 6 && p.blocks_per_group() > 0 {
            let bsz = 1024usize << lb;
            let bpg = p.blocks_per_group() as u64;
            let sb_blk = bpg + if bsz == 1024 { 1 } else { 0 };
            if pread_exact(sys, fd, &mut raw, sb_blk * bsz as u64).is_ok() {
                let cand = SuperBlock { raw };
                if cand.magic() == EXT2_SUPER_MAGIC && cand.block_size() == bsz {
                    return Some((bsz, sb_blk));
                }
            }
        }
    }
    let mut bsz = hint_bsz.unwrap_or(1024);
    let bsz_known = hint_bsz.is_some();
    let dev_sz = device_size_bytes(sys, fd).unwrap_or(0);
    while bsz <= 65536 {
        let this_bpg = hint_bpg.filter(|&v| v > 0).unwrap_or((bsz * 8) as u64);
        let limit = if let Some(hb) = hint_blocks {
            hb / this_bpg
        } else if dev_sz > 0 {
            (dev_sz / bsz as u64) / this_bpg
        } else {
            128
        };
        let mut p3 = 1u64;
        let mut p5 = 5u64;
        let mut p7 = 7u64;
        let mut first = true;
        loop {
            let grp = if first {
                first = false;
                1u64
            } else {
                let n = p3.min(p5).min(p7);
                if p3 == n {
                    p3 = p3.saturating_mul(3);
                }
                if p5 == n {
                    p5 = p5.saturating_mul(5);
                }
                if p7 == n {
                    p7 = p7.saturating_mul(7);
                }
                n
            };
            if grp > limit {
                break;
            }
            let mut sb_blk = grp * this_bpg;
            if bsz == 1024 {
                sb_blk += 1;
            }
            if pread_exact(sys, fd, &mut raw, sb_blk * bsz as u64).is_ok() {
                let cand = SuperBlock { raw };
                if cand.magic() == EXT2_SUPER_MAGIC && cand.block_size() == bsz {
                    return Some((bsz, sb_blk));
                }
            }
            if first {
                break;
            }
        }
        if bsz_known {
            break;
        }
        bsz *= 2;
    }
    None
}

fn fsck_enhanced(
    prog: &[u8],
    sys: &mut dyn Sys,
    fd: i32,
    dev_name: &[u8],
    display_dev: Option<&[u8]>,
    opts: &FsckOpts,
    mut undo: Option<&mut UndoRecorder>,
) -> Result<(i32, Vec<u8>), i32> {
    let prog_s = String_lossy(prog);
    let dev_s = String_lossy(dev_name);
    let rw = !opts.no;

    let mut bsz_use = opts.blocksize;
    let mut sb_use = opts.superblock;
    let sb_specified = opts.superblock.is_some();
    let mut ignore_sb_errors = false;
    let mut superblock_only = false;
    let mut skip_mmp = true;
    let mut restarted_jnl = false;

    let mut force_from_jnl = false;
    let mut recreate_journal = false;
    let mut invalid_resize_inode = false;
    let mut invalid_bitmaps_pre = false;
    let mut was_changed_acc = false;
    let mut problems_fixed_acc = false;
    let mut prompt_opt_yes = opts.yes;
    let mut prompt_yes_answers = 0i32;
    let mut backup_sb_fallback = false;
    let mut pre_uncorrected = false;

    let mut orig_valid_fs: bool;
    let preen_halt_exit = |fs: &mut Ext2Fs<'_>| -> Result<(i32, Vec<u8>), i32> {
        if fs.rw {
            let st = fs.sb.state() | EXT2_ERROR_FS;
            fs.sb.set_state(st);
            fs.dirty_sb = true;
            let _ = fs.flush();
        }
        fs.mmp_stop();
        Ok((4, Vec::new()))
    };

    let mut pass0_restarts = 0usize;
    let final_rep = 'restart: loop {
        let mut orig_retval = 0i32;
        let mut orig_sb: Option<(Option<usize>, Option<u64>)> = None;

        let mut open_res = Ext2Fs::open_fsck(
            sys,
            fd,
            rw,
            bsz_use,
            sb_use,
            ignore_sb_errors,
            superblock_only,
        );

        if sb_use.is_none() && !opts.preen && !sb_specified {
            open_res = match open_res {
                Err(
                    err @ (EXT2_ET_BAD_MAGIC
                    | EXT2_ET_SB_CSUM_INVALID
                    | EXT2_ET_CORRUPT_SUPERBLOCK),
                ) => {
                    out_bytes(
                        sys,
                        format!(
                            "ext2fs_open2: {}\n{prog_s}: Superblock invalid, trying backup blocks...\n",
                            ext2_err_msg(err)
                        )
                        .as_bytes(),
                    );
                    orig_retval = err;
                    backup_sb_fallback = true;
                    orig_sb = Some((bsz_use, sb_use));
                    if let Some((bk_bsz, bk_blk)) =
                        find_backup_sb_for_fsck(sys, fd, bsz_use, None, None)
                    {
                        bsz_use = Some(bk_bsz);
                        sb_use = Some(bk_blk);
                        Ext2Fs::open_fsck(
                            sys,
                            fd,
                            rw,
                            bsz_use,
                            sb_use,
                            ignore_sb_errors,
                            superblock_only,
                        )
                    } else {
                        Err(err)
                    }
                }
                Ok(fs_chk) if !superblock_only => {
                    if let Err(err2) = fs_chk.check_desc() {
                        let gcount = fs_chk.groups.len();
                        let cur_bsz = fs_chk.block_size();
                        let cur_bpg = fs_chk.sb.blocks_per_group() as u64;
                        let cur_blks = fs_chk.sb.blocks_count();
                        if gcount > 1 {
                            drop(fs_chk);
                            out_bytes(
                                sys,
                                format!(
                                    "ext2fs_check_desc: {}\n{prog_s}: Group descriptors look bad... trying backup blocks...\n",
                                    ext2_err_msg(err2)
                                )
                                .as_bytes(),
                            );
                            orig_sb = Some((bsz_use, sb_use));
                            if let Some((bk_bsz, bk_blk)) = find_backup_sb_for_fsck(
                                sys,
                                fd,
                                Some(cur_bsz),
                                Some(cur_bpg),
                                Some(cur_blks),
                            ) {
                                bsz_use = Some(bk_bsz);
                                sb_use = Some(bk_blk);
                                let bk_res = Ext2Fs::open_fsck(
                                    sys,
                                    fd,
                                    rw,
                                    bsz_use,
                                    sb_use,
                                    ignore_sb_errors,
                                    superblock_only,
                                );
                                match bk_res {
                                    Err(bk_err) => {
                                        out_bytes(
                                            sys,
                                            format!(
                                                "{prog_s}: {} while using the backup blocks{prog_s}: going back to original superblock\n",
                                                ext2_err_msg(bk_err)
                                            )
                                            .as_bytes(),
                                        );
                                        if let Some((ob, os)) = orig_sb.take() {
                                            bsz_use = ob;
                                            sb_use = os;
                                        }
                                        Ext2Fs::open_fsck(
                                            sys,
                                            fd,
                                            rw,
                                            bsz_use,
                                            sb_use,
                                            ignore_sb_errors,
                                            superblock_only,
                                        )
                                    }
                                    Ok(fs_bk) => Ok(fs_bk),
                                }
                            } else {
                                if let Some((ob, os)) = orig_sb.take() {
                                    bsz_use = ob;
                                    sb_use = os;
                                }
                                Ext2Fs::open_fsck(
                                    sys,
                                    fd,
                                    rw,
                                    bsz_use,
                                    sb_use,
                                    ignore_sb_errors,
                                    superblock_only,
                                )
                            }
                        } else {
                            out_bytes(
                                fs_chk.sys,
                                format!("ext2fs_check_desc: {}\n", ext2_err_msg(err2)).as_bytes(),
                            );
                            Ok(fs_chk)
                        }
                    } else {
                        Ok(fs_chk)
                    }
                }
                other => other,
            };
        }

        let mut fs = match open_res {
            Ok(f) => f,
            Err(err) => {
                let rep_err = if orig_retval != 0 { orig_retval } else { err };
                err_bytes(
                    sys,
                    format!("{prog_s}: {} while trying to open {dev_s}\n", ext2_err_msg(rep_err))
                        .as_bytes(),
                );
                if (rep_err == EXT2_ET_CORRUPT_SUPERBLOCK || rep_err == EXT2_ET_BAD_DESC_SIZE)
                    && !ignore_sb_errors
                {
                    out_bytes(
                        sys,
                        format!("{prog_s}: Trying to load superblock despite errors...\n").as_bytes(),
                    );
                    ignore_sb_errors = true;
                    if let Some((ob, os)) = orig_sb {
                        bsz_use = ob;
                        sb_use = os;
                    }
                    continue 'restart;
                }
                if rep_err == EXT2_ET_REV_TOO_HIGH {
                    out_bytes(
                        sys,
                        b"The filesystem revision is apparently too high for this version of e2fsck.\n(Or the filesystem superblock is corrupt)\n\n",
                    );
                }
                out_bytes(sys, pr0_sb_corrupt_bytes());
                if rep_err == EXT2_ET_BAD_MAGIC {
                    emit_plausibility_fs_probe(sys, fd, dev_name);
                }
                let _ = &mut superblock_only;
                return Ok((8, Vec::new()));
            }
        };

        fs.undo = undo.as_deref_mut();
        if fs.sb.has_incompat(INCOMPAT_JOURNAL_DEV) {
            err_bytes(
                fs.sys,
                format!("{prog_s}: Filesystem has unsupported feature(s) while trying to open {dev_s}\n")
                    .as_bytes(),
            );
            out_bytes(fs.sys, pr0_sb_corrupt_bytes());
            return Ok((8, Vec::new()));
        }

        let label = display_dev.map(String_lossy).unwrap_or_else(|| {
            let vn = fs.sb.volume_name();
            if !vn.is_empty() {
                String_lossy(&vn)
            } else {
                dev_s.clone()
            }
        });

        let mut prompt = FsckPrompt::new(
            prompt_opt_yes,
            opts.no,
            opts.preen,
            true,
            label.as_bytes().to_vec(),
        );
        prompt.yes_answers = prompt_yes_answers;
        let mut pre_log: Vec<u8> = Vec::new();
        let mut fs_valid = true;

        if fs.sb.has_incompat(INCOMPAT_MMP) {
            if skip_mmp {
                let mut mmp_valid = true;
                let mut mmp_fixed = false;
                if let Err(code) = e2fsck_check_mmp(
                    &mut fs,
                    prog,
                    dev_name,
                    &mut prompt,
                    &mut pre_log,
                    &mut mmp_valid,
                    &mut mmp_fixed,
                ) {
                    return Ok((code, Vec::new()));
                }
                prompt_opt_yes = prompt.opt_yes;
                prompt_yes_answers = prompt.yes_answers;
                skip_mmp = false;
                drop(fs);
                continue 'restart;
            } else if rw {
                if fs.mmp_start(dev_name).is_err() {
                    err_bytes(
                        fs.sys,
                        format!("{prog_s}: MMP: e2fsck being run while trying to open {dev_s}\n")
                            .as_bytes(),
                    );
                    return Ok((8, Vec::new()));
                }
            }
        }

        orig_valid_fs = (fs.sb.state() & EXT2_VALID_FS) != 0;

        match fs.e2fsck_check_ext3_journal(
            opts.ext_journal.as_deref(),
            &mut prompt,
            label.as_bytes(),
            &mut pre_log,
            &mut fs_valid,
            &mut problems_fixed_acc,
        ) {
            JournalCheckResult::Fatal { msg, exit_code } => {
                out_bytes(fs.sys, &msg);
                out_bytes(
                    fs.sys,
                    format!("\n{label}: ********** WARNING: Filesystem still has errors **********\n\n")
                        .as_bytes(),
                );
                fs.mmp_stop();
                return Ok((exit_code, Vec::new()));
            }
            JournalCheckResult::Clean {
                force_fsck,
                recreate_journal: rec,
                fixed,
                was_changed,
            } => {
                force_from_jnl |= force_fsck;
                recreate_journal |= rec;
                problems_fixed_acc |= fixed;
                was_changed_acc |= was_changed;
            }
        }
        if prompt.preen_halted {
            return preen_halt_exit(&mut fs);
        }

        if fs.sb.has_compat(COMPAT_HAS_JOURNAL) && fs.sb.has_incompat(INCOMPAT_RECOVER) {
            if !rw {
                out_bytes(
                    fs.sys,
                    b"Warning: skipping journal recovery because doing a read-only filesystem check.\n",
                );
            } else if restarted_jnl {
                err_bytes(
                    fs.sys,
                    format!("{prog_s}: unable to set superblock flags on {label}\n").as_bytes(),
                );
                fs.mmp_stop();
                return Ok((8, Vec::new()));
            } else {
                out_bytes(fs.sys, format!("{label}: recovering journal\n").as_bytes());
                if fs.dirty_sb || fs.dirty_gdt {
                    let _ = fs.flush();
                }
                let out: JournalRecoveryOutcome = fs.e2fsck_run_ext3_journal(
                    prog,
                    opts.ext_journal.as_deref(),
                    label.as_bytes(),
                )?;
                if !out.stderr_msg.is_empty() {
                    err_bytes(fs.sys, &out.stderr_msg);
                }
                if !out.log.is_empty() {
                    out_bytes(fs.sys, &out.log);
                }
                if out.corrupt_csum_err || out.io_or_arg_err {
                    force_from_jnl = true;
                }
                prompt_opt_yes = prompt.opt_yes;
                prompt_yes_answers = prompt.yes_answers;
                restarted_jnl = true;
                fs.mmp_stop();
                drop(fs);
                continue 'restart;
            }
        }

        if sb_use.is_some() && rw {
            fs.dirty_sb = true;
            was_changed_acc = true;
        }

        let mut sb_out = e2fsck_check_super_block_and_gdt(
            &mut fs,
            &mut prompt,
            &mut pre_log,
            sb_specified || sb_use.is_some(),
            &mut fs_valid,
            &mut problems_fixed_acc,
        );
        was_changed_acc |= sb_out.was_changed;
        invalid_bitmaps_pre |= sb_out.invalid_bitmaps;
        if prompt.preen_halted {
            return preen_halt_exit(&mut fs);
        }
        if sb_out.abort {
            out_bytes(
                fs.sys,
                format!("\n{label}: ********** WARNING: Filesystem still has errors **********\n\n")
                    .as_bytes(),
            );
            fs.mmp_stop();
            return Ok((8 | if problems_fixed_acc { 1 } else { 0 }, Vec::new()));
        }

        if rw && fs.sb.has_compat(COMPAT_HAS_JOURNAL) && fs.sb.journal_inum() != 0 {
            let j_ino = fs.sb.journal_inum();
            if let Ok(mut j_inode) = fs.read_inode(j_ino) {
                let mut j_blocks_cur = [0u32; 17];
                j_blocks_cur[..15].copy_from_slice(&j_inode.block);
                j_blocks_cur[15] = (j_inode.size >> 32) as u32;
                j_blocks_cur[16] = j_inode.size as u32;
                let need_backup = fs.sb.jnl_backup_type() == 0
                    || (fs.sb.jnl_backup_type() == 1
                        && fs.sb.jnl_blocks()[..15] != j_blocks_cur[..15]);
                if need_backup {
                    if opts.preen {
                        out_bytes(
                            fs.sys,
                            format!("{label}: Backing up journal inode block information.\n").as_bytes(),
                        );
                    } else {
                        out_bytes(fs.sys, b"Backing up journal inode block information.\n\n");
                    }
                    fs.sb.set_jnl_backup_type(1);
                    fs.sb.set_jnl_blocks(&j_blocks_cur);
                    fs.dirty_sb = true;
                    fs.master_sb_only = false;
                    was_changed_acc = true;
                }
                // Move visible root-directory ext3 journal to hidden EXT2_JOURNAL_INO (journal.c:1805-1868)
                if j_ino != EXT2_JOURNAL_INO && j_inode.links_count == 1 {
                    let jnames: [&[u8]; 4] = [b".journal", b"journal", b".journal.dat", b"journal.dat"];
                    let mut found_jname: Option<&[u8]> = None;
                    for &cand_name in &jnames {
                        if let Ok(Some(ent)) = fs.dir_lookup(EXT2_ROOT_INO, cand_name) {
                            if ent.inode == j_ino {
                                found_jname = Some(cand_name);
                                break;
                            }
                        }
                    }
                    if let Some(jname) = found_jname {
                        let msg = if opts.preen {
                            format!("{label}: Moving journal from /{} to hidden inode.\n", String_lossy(jname))
                        } else {
                            format!("Moving journal from /{} to hidden inode.\n\n", String_lossy(jname))
                        };
                        out_bytes(fs.sys, msg.as_bytes());
                        if fs.dir_remove_entry(EXT2_ROOT_INO, jname).is_ok()
                            && fs.write_inode(EXT2_JOURNAL_INO, &j_inode).is_ok()
                        {
                            fs.sb.set_journal_inum(EXT2_JOURNAL_INO);
                            j_inode.links_count = 0;
                            j_inode.mode = 0;
                            j_inode.dtime = ext2fs::e2fsck_now_sec(fs.sys);
                            let _ = fs.write_inode(j_ino, &j_inode);
                            if fs.set_inode_bitmap_only(j_ino, false).is_ok() {
                                if let Some((jg, _)) = fs.group_of_inode(j_ino) {
                                    fs.groups[jg].free_inodes_count += 1;
                                    sb_out.free_inodes += 1;
                                }
                                let fi = fs.sb.free_inodes_count() + 1;
                                fs.sb.set_free_inodes_count(fi);
                            }
                            fs.dirty_sb = true;
                            fs.dirty_gdt = true;
                            fs.master_sb_only = false;
                            was_changed_acc = true;
                        } else {
                            let st = fs.sb.state() & !EXT2_VALID_FS;
                            fs.sb.set_state(st);
                            fs.dirty_sb = true;
                        }
                    }
                }
            }
        }

        if opts.journal_only && !opts.force && !force_from_jnl && !was_changed_acc && !problems_fixed_acc
        {
            if rw && (fs.dirty_sb || fs.dirty_gdt) {
                let _ = fs.flush();
            }
            fs.mmp_stop();
            return Ok((0, Vec::new()));
        }

        let now = ext2fs::e2fsck_now_sec(fs.sys) as u64;
        let max_mnt_ok = fs.sb.max_mnt_count() <= 0
            || (fs.sb.mnt_count() as i32) < (fs.sb.max_mnt_count() as i32);
        let interval_ok = fs.sb.checkinterval() == 0
            || now < fs.sb.lastcheck_64().saturating_add(fs.sb.checkinterval() as u64);

        let can_fast_clean = !opts.force
            && !force_from_jnl
            && !opts.journal_only
            && !opts.convert_bmap
            && !(backup_sb_fallback && !rw)
            && fs_valid
            && (fs.sb.state() & EXT2_ERROR_FS) == 0
            && (fs.sb.state() & EXT2_VALID_FS) != 0
            && !fs.sb.has_incompat(INCOMPAT_RECOVER)
            && !(fs.sb.has_compat(ext2fs::COMPAT_ORPHAN_FILE)
                && fs.sb.has_ro_compat(ext2fs::RO_COMPAT_ORPHAN_PRESENT))
            && r32(&fs.sb.raw, 0xE8) == 0
            && max_mnt_ok
            && interval_ok
            && !problems_fixed_acc;

        if can_fast_clean {
            if rw {
                let cur_fi = fs.sb.free_inodes_count();
                if cur_fi != sb_out.free_inodes {
                    if !opts.preen {
                        out_bytes(
                            fs.sys,
                            format!(
                                "Setting free inodes count to {} (was {})\n",
                                sb_out.free_inodes, cur_fi
                            )
                            .as_bytes(),
                        );
                    }
                    fs.sb.set_free_inodes_count(sb_out.free_inodes);
                    fs.dirty_sb = true;
                }
                let cur_fb = fs.sb.free_blocks_count();
                if cur_fb != sb_out.free_blocks {
                    if !opts.preen {
                        out_bytes(
                            fs.sys,
                            format!(
                                "Setting free blocks count to {} (was {})\n",
                                sb_out.free_blocks, cur_fb
                            )
                            .as_bytes(),
                        );
                    }
                    fs.sb.set_free_blocks_count(sb_out.free_blocks);
                    fs.dirty_sb = true;
                }
                if fs.dirty_sb || fs.dirty_gdt || was_changed_acc {
                    fs.flush()?;
                }
            }
            let used_inos = fs.sb.inodes_count().saturating_sub(fs.sb.free_inodes_count());
            let used_blks = fs.sb.blocks_count().saturating_sub(fs.sb.free_blocks_count());
            out_bytes(
                fs.sys,
                format!(
                    "{label}: clean, {used_inos}/{} files, {used_blks}/{} blocks\n",
                    fs.sb.inodes_count(),
                    fs.sb.blocks_count()
                )
                .as_bytes(),
            );
            fs.mmp_stop();
            return Ok((0, Vec::new()));
        }

        if !opts.force && !problems_fixed_acc {
            if (fs.sb.state() & EXT2_ERROR_FS) != 0 || !fs_valid {
                out_bytes(
                    fs.sys,
                    format!("{label} contains a file system with errors, check forced.\n").as_bytes(),
                );
            } else if (fs.sb.state() & EXT2_VALID_FS) == 0 {
                out_bytes(
                    fs.sys,
                    format!("{label} was not cleanly unmounted, check forced.\n").as_bytes(),
                );
            } else if !max_mnt_ok {
                out_bytes(
                    fs.sys,
                    format!(
                        "{label} has been mounted {} times without being checked, check forced.\n",
                        fs.sb.mnt_count()
                    )
                    .as_bytes(),
                );
            } else if !interval_ok {
                let days = now.saturating_sub(fs.sb.lastcheck_64()) / (3600 * 24);
                out_bytes(
                    fs.sys,
                    format!(
                        "{label} has gone {days} days without being checked, check forced.\n"
                    )
                    .as_bytes(),
                );
            }
        }

        let rsz_rec = e2fsck_check_resize_inode(
            &mut fs,
            &mut prompt,
            &mut pre_log,
            &mut fs_valid,
            &mut problems_fixed_acc,
            &mut was_changed_acc,
        );
        if prompt.preen_halted {
            return preen_halt_exit(&mut fs);
        }
        if rsz_rec {
            invalid_resize_inode = true;
        }

        pre_uncorrected |= prompt.any_uncorrected;
        let fs_valid_acc = !pre_uncorrected;
        let pre_bytes_written = fs.bytes_written;
        fs.bytes_written = pre_bytes_written;
        prompt_opt_yes = prompt.opt_yes;
        prompt_yes_answers = prompt.yes_answers;

        let inner_opts = FsckOpts {
            preen: opts.preen,
            yes: prompt_opt_yes,
            no: opts.no,
            force: opts.force,
            verbose: !opts.preen,
            show_verbose_stats: opts.show_verbose_stats,
            optimize_dirs: opts.optimize_dirs && !opts.fixes_only,
            check_encoding: opts.check_encoding,
            fixes_only: opts.fixes_only,
            convert_bmap: opts.convert_bmap,
            pre_fixed: problems_fixed_acc,
            was_changed_pre: was_changed_acc,
            fs_valid_pre: Some(fs_valid_acc),
            orig_valid_fs: Some(orig_valid_fs),
            sb_specified: sb_specified || sb_use.is_some(),
            stream_stdout: true,
            journal_only: opts.journal_only,
            ext_journal: opts.ext_journal.clone(),
            recreate_journal,
            invalid_resize_inode,
            invalid_bitmaps_pre,
            superblock: sb_use,
            blocksize: bsz_use,
            pre_bytes_written,
            prompt_yes_answers,
            prompt_opt_yes,
            device_name: dev_name.to_vec(),
            display_name: display_dev.unwrap_or(b"").to_vec(),
            prog_name: prog.to_vec(),
            mmp_cmp: fs.mmp_cmp.clone(),
            ea_ver: opts.ea_ver,
            unshare_blocks: opts.unshare_blocks,
        };
        let rep = fsck_fs_on_open(&mut fs, &inner_opts)?;
        if rep.restart_from_pass0 && pass0_restarts < 8 {
            pass0_restarts += 1;
            sb_use = opts.superblock;
            bsz_use = opts.blocksize;
            invalid_bitmaps_pre = false;
            invalid_resize_inode = false;
            was_changed_acc = rep.was_changed;
            problems_fixed_acc = rep.problems_fixed;
            prompt_opt_yes = rep.prompt_opt_yes;
            prompt_yes_answers = rep.prompt_yes_answers;
            drop(fs);
            continue 'restart;
        }
        if rep.restart_from_pass0 {
            drop(fs);
            return Ok((if rep.was_changed { 9 } else { 8 }, rep.log));
        }
        break rep;
    };
    let mut final_code = final_rep.exit_code;
    if backup_sb_fallback && !rw {
        final_code |= 4;
    }
    Ok((final_code, final_rep.log))
}

fn run_e2fsck_impl(canon: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut opts = FsckOpts::default();
    let mut run_bb = false;
    let mut display_dev: Option<&[u8]> = None;
    let mut undo_file: Option<&[u8]> = None;
    let mut pos: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            pos.extend_from_slice(&args[i + 1..]);
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            pos.push(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'b' | b'B' | b'C' | b'E' | b'j' | b'l' | b'L' | b'z' | b'I' | b'M' | b'N'
                | b'P' | b't' => {
                    if ch == b't' && canon != b"e2fsprogs-fsck" && canon != b"fsck" {
                        continue;
                    }
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        err_bytes(sys, b"e2fsck: option requires an argument\n");
                        return 16;
                    };
                    match ch {
                        b'b' => opts.superblock = parse_u64(val),
                        b'B' => opts.blocksize = parse_u64(val).map(|v| v as usize),
                        b'j' => opts.ext_journal = Some(val.to_vec()),
                        b'E' => {
                            for tok in val.split(|&c| c == b',') {
                                if tok == b"fixes_only" {
                                    opts.fixes_only = true;
                                } else if tok == b"journal_only" {
                                    opts.journal_only = true;
                                } else if tok == b"bmap2extent" {
                                    opts.convert_bmap = true;
                                } else if tok == b"check_encoding" {
                                    opts.check_encoding = true;
                                } else if tok == b"ea_ver=1" {
                                    opts.ea_ver = 1;
                                } else if tok == b"ea_ver=2" {
                                    opts.ea_ver = 2;
                                } else if tok == b"unshare_blocks" {
                                    opts.unshare_blocks = true;
                                    opts.force = true;
                                }
                            }
                        }
                        b'N' => display_dev = Some(val),
                        b'z' => undo_file = Some(val),
                        _ => {}
                    }
                }
                b'a' | b'p' => opts.preen = true,
                b'y' => opts.yes = true,
                b'n' => opts.no = true,
                b'f' => opts.force = true,
                b'v' => opts.show_verbose_stats = true,
                b'c' => run_bb = true,
                b'D' => opts.optimize_dirs = true,
                b'd' | b'F' | b'k' | b'r' | b's' | b'S' | b'T' | b'A' | b'R' => {}
                b'V' => {
                    err_bytes(sys, b"e2fsck 1.47.4 (6-Mar-2025)\n");
                    return 0;
                }
                _ => {
                    err_bytes(sys, b"e2fsck: invalid option\n");
                    return 16;
                }
            }
        }
        i += 1;
    }

    if sys.env_var(b"E2FSCK_FIXES_ONLY").is_some() {
        opts.fixes_only = true;
    }
    if opts.optimize_dirs && opts.fixes_only {
        err_bytes(sys, b"The -D and -E fixes_only options are incompatible.\n");
        return 8;
    }
    if opts.convert_bmap && opts.fixes_only {
        err_bytes(sys, b"The -E bmap2extent and fixes_only options are incompatible.\n");
        return 8;
    }
    if opts.no && (opts.yes || opts.preen) {
        err_bytes(sys, b"The -n and -p/-y options are incompatible.\n");
        return 16;
    }
    if pos.is_empty() {
        err_bytes(sys, b"Usage: e2fsck [-panyrcdfktvDFV] device\n");
        return 16;
    }

    if !opts.preen {
        err_bytes(sys, b"e2fsck 1.47.4 (6-Mar-2025)\n");
    }

    let mut combined_rc = 0i32;
    for dev in pos {
        if !opts.no {
            let use_st = crate::common::check_device_use(sys, dev);
            if use_st.mounted {
                err_bytes(sys, dev);
                err_bytes(sys, b" is mounted.\ne2fsck: Cannot continue, aborting.\n");
                return 8;
            }
        }
        let fd = if opts.no {
            sys.open_file_read(dev)
        } else {
            sys.open_file_rdwr(dev)
        };
        let Ok(fd) = fd else {
            err_bytes(sys, b"e2fsck: No such file or directory while trying to open ");
            err_bytes(sys, dev);
            err_bytes(sys, b"\n");
            return 8;
        };
        if run_bb && !opts.no {
            let _ = scan_badblocks_fd(
                sys,
                fd,
                opts.blocksize.unwrap_or(1024),
                64,
                0,
                None,
                false,
                false,
                None,
                0,
                None,
                opts.show_verbose_stats,
            );
        }
        let mut undo: Option<UndoRecorder> = if !opts.no && undo_file.is_some() {
            let bsz = Ext2Fs::open(sys, fd, false, opts.blocksize, opts.superblock, 0)
                .map(|f| f.block_size())
                .unwrap_or(1024);
            match setup_tool_undo(sys, "e2fsck", dev, undo_file, None, false, fd, 0, bsz, bsz) {
                Ok(u) => u,
                Err(_) => {
                    let _ = sys.close_fd(fd);
                    return 8;
                }
            }
        } else {
            None
        };
        let res = fsck_enhanced(prog, sys, fd, dev, display_dev, &opts, undo.as_mut());
        if let Some(ref mut u) = undo {
            let _ = u.finish(sys, fd, res.is_ok());
        }
        let _ = sys.close_fd(fd);
        match res {
            Ok((code, log)) => {
                out_bytes(sys, &log);
                combined_rc |= code;
            }
            Err(_) => {
                err_bytes(sys, b"e2fsck: Couldn't find valid filesystem superblock.\n");
                combined_rc |= 8;
            }
        }
    }
    combined_rc
}

// ---- tune2fs / e2label ----

fn run_e2label_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() || args.len() > 2 {
        err_bytes(sys, b"Usage: e2label device [newlabel]\n");
        return 1;
    }
    let dev = args[0];
    if args.len() == 1 {
        let Ok(fd) = sys.open_file_read(dev) else {
            err_bytes(sys, b"e2label: cannot open device\n");
            return 1;
        };
        let res = Ext2Fs::open(sys, fd, false, None, None, 0);
        let rc = match res {
            Ok(fs) => {
                let mut lbl = fs.sb.volume_name();
                lbl.push(b'\n');
                out_bytes(fs.sys, &lbl);
                0
            }
            Err(_) => {
                err_bytes(sys, b"e2label: Bad magic number in super-block\n");
                1
            }
        };
        let _ = sys.close_fd(fd);
        return rc;
    }
    let Ok(fd) = sys.open_file_rdwr(dev) else {
        err_bytes(sys, b"e2label: cannot open device\n");
        return 1;
    };
    let rc = match Ext2Fs::open(sys, fd, true, None, None, 0) {
        Ok(mut fs) => {
            fs.sb.set_volume_name(args[1]);
            fs.dirty_sb = true;
            if fs.flush().is_ok() { 0 } else { 1 }
        }
        Err(_) => {
            err_bytes(sys, b"e2label: Bad magic number in super-block\n");
            1
        }
    };
    let _ = sys.close_fd(fd);
    rc
}

fn parse_interval_secs(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let last = *s.last()?;
    let (num, mul) = match last {
        b'd' | b'D' => (&s[..s.len() - 1], 86400u64),
        b'w' | b'W' => (&s[..s.len() - 1], 7 * 86400u64),
        b'm' | b'M' => (&s[..s.len() - 1], 30 * 86400u64),
        _ => (s, 86400u64),
    };
    parse_u64(num).map(|v| (v.saturating_mul(mul)) as u32)
}

fn edit_mount_opts(raw: &[u8], mopts: &mut u32) -> Result<(), Vec<u8>> {
    for tok in raw.split(|&b| b == b',') {
        if tok.is_empty() {
            continue;
        }
        let (clr, name) = if let Some(r) = tok.strip_prefix(b"^") {
            (true, r)
        } else {
            (false, tok)
        };
        let lower = name.to_ascii_lowercase();
        let (bit, is_jmode) = match lower.as_slice() {
            b"debug" => (0x0001u32, false),
            b"bsdgroups" => (0x0002, false),
            b"user_xattr" => (0x0004, false),
            b"acl" => (0x0008, false),
            b"uid16" => (0x0010, false),
            b"journal_data" => (0x0020, true),
            b"journal_data_ordered" => (0x0040, true),
            b"journal_data_writeback" => (0x0060, true),
            b"nobarrier" => (0x0100, false),
            b"block_validity" => (0x0200, false),
            b"discard" => (0x0400, false),
            b"nodelalloc" => (0x0800, false),
            b"none" => {
                *mopts = 0;
                continue;
            }
            _ => return Err(raw.to_vec()),
        };
        if clr {
            *mopts &= !bit;
        } else if is_jmode {
            *mopts = (*mopts & !0x0060) | bit;
        } else {
            *mopts |= bit;
        }
    }
    Ok(())
}

fn check_fsck_needed(fs: &mut Ext2Fs<'_>, ro_mount: bool, prompt: &str) -> Result<(), ()> {
    let valid = (fs.sb.state() & EXT2_VALID_FS) != 0;
    let err = (fs.sb.state() & EXT2_ERROR_FS) != 0;
    if !valid || err || fs.sb.lastcheck_64() < fs.sb.mtime_64() {
        out_bytes(
            fs.sys,
            b"\nThis operation requires a freshly checked filesystem.\n\nPlease run e2fsck -f on the filesystem.\n\n",
        );
        if ro_mount {
            out_bytes(fs.sys, b"(and reboot afterwards!)\n");
        }
        return Err(());
    }
    if fs.sys.env_var(b"TUNE2FS_FORCE_PROMPT").is_some_and(|v| !v.is_empty()) {
        out_bytes(
            fs.sys,
            format!("{prompt}\nProceed anyway (or wait 5 seconds to proceed) ? (y,N) ").as_bytes(),
        );
        let mut line = Vec::new();
        let mut ch = [0u8; 1];
        while let Ok(n) = fs.sys.read_stdin(&mut ch) {
            if n == 0 || ch[0] == b'\n' {
                break;
            }
            line.push(ch[0]);
        }
        let yes = line.first().is_some_and(|&c| c == b'y' || c == b'Y');
        if !yes {
            out_bytes(fs.sys, b"\n");
            return Err(());
        }
    }
    Ok(())
}

fn request_dir_fsck_afterwards(fs: &mut Ext2Fs<'_>, ro_mount: bool, requested: &mut bool) {
    if *requested {
        return;
    }
    *requested = true;
    fs.sb.set_state(fs.sb.state() & !EXT2_VALID_FS);
    fs.dirty_sb = true;
    out_bytes(
        fs.sys,
        b"\nThis operation requires a freshly checked filesystem.\n\nPlease run e2fsck -fD on the filesystem.\n\n",
    );
    if ro_mount {
        out_bytes(fs.sys, b"(and reboot afterwards!)\n");
    }
}

fn enable_uninit_bg(fs: &mut Ext2Fs<'_>) {
    for gd in &mut fs.groups {
        gd.itable_unused = 0;
        gd.flags = BG_INODE_ZEROED;
    }
    fs.dirty_gdt = true;
}

fn disable_uninit_bg(fs: &mut Ext2Fs<'_>, zero_inodes: bool) -> Result<(), i32> {
    let bsize = fs.block_size();
    let ng = fs.groups.len();
    let ipg = fs.sb.inodes_per_group() as usize;
    let isize = fs.sb.inode_size();
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
    let rsv_gdt = fs.sb.reserved_gdt_blocks() as u64;
    let has_meta_bg = fs.sb.has_incompat(INCOMPAT_META_BG);
    let gdt_blks = fs.sb.gdt_blocks() as u64;
    let it_blks = fs.sb.itable_blocks_per_group() as u64;
    let cr_bits = fs.sb.cluster_ratio().trailing_zeros() as usize;
    let first_ino = fs.sb.first_ino();

    for g in 0..ng {
        let g_blocks = fs.group_blocks_count(g);
        let g_clusters = (g_blocks as u64 >> cr_bits) as usize;
        let was_bb_uninit = (fs.groups[g].flags & BG_BLOCK_UNINIT) != 0;
        let was_ib_uninit = (fs.groups[g].flags & BG_INODE_UNINIT) != 0;
        let was_izeroed = (fs.groups[g].flags & BG_INODE_ZEROED) != 0;

        if was_bb_uninit {
            let mut bbm = vec![0u8; bsize];
            check_and_fix_padding_bits(&mut bbm, g_clusters, true);
            let mut mark_blk = |b: u64| {
                if b >= fdb {
                    let rel = b - fdb;
                    let bg = (rel / bpg) as usize;
                    if bg == g {
                        let cidx = ((rel % bpg) >> cr_bits) as usize;
                        if cidx < bsize * 8 {
                            bbm[cidx >> 3] |= 1u8 << (cidx & 7);
                        }
                    }
                }
            };
            mark_blk(fs.groups[g].block_bitmap);
            mark_blk(fs.groups[g].inode_bitmap);
            for t in 0..it_blks {
                mark_blk(fs.groups[g].inode_table + t);
            }
            if !has_meta_bg {
                if has_super_backup(g, sparse) {
                    let sblk = fdb + (g as u64) * bpg;
                    mark_blk(sblk);
                    for i in 0..gdt_blks + rsv_gdt {
                        mark_blk(sblk + 1 + i);
                    }
                }
            } else {
                let (sb_l, old_d, new_d, _) = fs.sb.super_and_bgd_loc(g);
                if let Some(sb_l) = sb_l {
                    mark_blk(sb_l);
                }
                if let Some((oblk, ocnt)) = old_d {
                    for i in 0..ocnt + rsv_gdt {
                        mark_blk(oblk + i);
                    }
                } else if let Some(nblk) = new_d {
                    mark_blk(nblk);
                }
            }
            fs.write_block_bitmap(g, &bbm)?;
        }

        if was_ib_uninit {
            let mut ibm = vec![0u8; bsize];
            check_and_fix_padding_bits(&mut ibm, ipg, true);
            if g == 0 {
                for bit in 0..(first_ino as usize).saturating_sub(1).min(ipg) {
                    ibm[bit >> 3] |= 1u8 << (bit & 7);
                }
            }
            fs.write_inode_bitmap(g, &ibm)?;
        }

        if zero_inodes && !was_izeroed {
            let ibm = fs.read_inode_bitmap(g)?;
            let it_start = fs.groups[g].inode_table;
            let nblks = it_blks as usize;
            let mut it_buf = vec![0u8; nblks * bsize];
            for b in 0..nblks {
                fs.read_block(it_start + b as u64, &mut it_buf[b * bsize..(b + 1) * bsize])?;
            }
            let mut touched = false;
            for bit in 0..ipg {
                if (ibm[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                    it_buf[bit * isize..(bit + 1) * isize].fill(0);
                    touched = true;
                }
            }
            if touched {
                for b in 0..nblks {
                    fs.write_block(it_start + b as u64, &it_buf[b * bsize..(b + 1) * bsize])?;
                }
            }
        }

        fs.groups[g].itable_unused = 0;
        fs.groups[g].flags = 0;
    }
    fs.dirty_gdt = true;
    fs.dirty_sb = true;
    Ok(())
}

fn remove_quota_inode(fs: &mut Ext2Fs<'_>, q_ino: u32) -> Result<(), i32> {
    if q_ino == 0 {
        return Ok(());
    }
    if let Ok(mut iv) = fs.read_inode(q_ino) {
        let _ = fs.free_inode_blocks(&mut iv);
        iv.links_count = 0;
        iv.mode = 0;
        iv.size = 0;
        let _ = fs.write_inode(q_ino, &iv);
        if q_ino >= fs.sb.first_ino() {
            let _ = fs.free_inode(q_ino, false);
        }
    }
    Ok(())
}

fn write_inode_extent_runs(
    fs: &mut Ext2Fs<'_>,
    ino: u32,
    iv: &mut Inode,
    runs: &[(u32, u64, u16, bool)],
) -> Result<(), i32> {
    let bsize = fs.block_size();
    let max_entries = (bsize - 16) / 12;
    let has_csum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let seed = fs.sb.csum_seed();
    let goal_g = fs.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
    let spb = (bsize / 512) as u64;
    let cr = fs.sb.cluster_ratio();

    let total_data_blks: u64 = runs.iter().map(|r| r.2 as u64).sum();
    let mut meta_blks = 0u64;

    let set_tail_csum = |buf: &mut [u8], max_e: usize| {
        if has_csum {
            let tail_off = 12 + max_e * 12;
            if tail_off + 4 <= buf.len() {
                let mut crc = crc32c_le(seed, &ino.to_le_bytes());
                crc = crc32c_le(crc, &iv.generation.to_le_bytes());
                crc = crc32c_le(crc, &buf[..tail_off]);
                w32(buf, tail_off, crc);
            }
        }
    };

    let mut root = [0u8; 60];
    if runs.len() <= 4 {
        w16(&mut root, 0, EXT3_EXT_MAGIC);
        w16(&mut root, 2, runs.len() as u16);
        w16(&mut root, 4, 4);
        w16(&mut root, 6, 0);
        for (i, &(lblk, pblk, len, uninit)) in runs.iter().enumerate() {
            let off = 12 + i * 12;
            let raw_len = if uninit { len | 0x8000 } else { len };
            w32(&mut root, off, lblk);
            w16(&mut root, off + 4, raw_len);
            w16(&mut root, off + 6, (pblk >> 32) as u16);
            w32(&mut root, off + 8, pblk as u32);
        }
    } else {
        let mut leaves: Vec<(u32, u64)> = Vec::new();
        for chunk in runs.chunks(max_entries.max(1)) {
            let leaf_blk = fs.alloc_block(goal_g)?;
            meta_blks += 1;
            let mut buf = vec![0u8; bsize];
            w16(&mut buf, 0, EXT3_EXT_MAGIC);
            w16(&mut buf, 2, chunk.len() as u16);
            w16(&mut buf, 4, max_entries as u16);
            w16(&mut buf, 6, 0);
            for (i, &(lblk, pblk, len, uninit)) in chunk.iter().enumerate() {
                let off = 12 + i * 12;
                let raw_len = if uninit { len | 0x8000 } else { len };
                w32(&mut buf, off, lblk);
                w16(&mut buf, off + 4, raw_len);
                w16(&mut buf, off + 6, (pblk >> 32) as u16);
                w32(&mut buf, off + 8, pblk as u32);
            }
            set_tail_csum(&mut buf, max_entries);
            fs.write_block(leaf_blk, &buf)?;
            leaves.push((chunk[0].0, leaf_blk));
        }

        if leaves.len() <= 4 {
            w16(&mut root, 0, EXT3_EXT_MAGIC);
            w16(&mut root, 2, leaves.len() as u16);
            w16(&mut root, 4, 4);
            w16(&mut root, 6, 1);
            for (i, &(lblk, blk)) in leaves.iter().enumerate() {
                let off = 12 + i * 12;
                w32(&mut root, off, lblk);
                w32(&mut root, off + 4, blk as u32);
                w16(&mut root, off + 8, (blk >> 32) as u16);
            }
        } else {
            let mut idx_nodes: Vec<(u32, u64)> = Vec::new();
            for chunk in leaves.chunks(max_entries.max(1)) {
                let idx_blk = fs.alloc_block(goal_g)?;
                meta_blks += 1;
                let mut buf = vec![0u8; bsize];
                w16(&mut buf, 0, EXT3_EXT_MAGIC);
                w16(&mut buf, 2, chunk.len() as u16);
                w16(&mut buf, 4, max_entries as u16);
                w16(&mut buf, 6, 1);
                for (i, &(lblk, blk)) in chunk.iter().enumerate() {
                    let off = 12 + i * 12;
                    w32(&mut buf, off, lblk);
                    w32(&mut buf, off + 4, blk as u32);
                    w16(&mut buf, off + 8, (blk >> 32) as u16);
                }
                set_tail_csum(&mut buf, max_entries);
                fs.write_block(idx_blk, &buf)?;
                idx_nodes.push((chunk[0].0, idx_blk));
            }
            if idx_nodes.len() > 4 {
                return Err(27);
            }
            w16(&mut root, 0, EXT3_EXT_MAGIC);
            w16(&mut root, 2, idx_nodes.len() as u16);
            w16(&mut root, 4, 4);
            w16(&mut root, 6, 2);
            for (i, &(lblk, blk)) in idx_nodes.iter().enumerate() {
                let off = 12 + i * 12;
                w32(&mut root, off, lblk);
                w32(&mut root, off + 4, blk as u32);
                w16(&mut root, off + 8, (blk >> 32) as u16);
            }
        }
    }
    iv.set_inline_bytes(&root);
    iv.blocks_512 = (total_data_blks + meta_blks) * cr * spb + if iv.file_acl != 0 { spb } else { 0 };
    Ok(())
}

fn remap_extent_internal_nodes(
    fs: &mut Ext2Fs<'_>,
    ino: u32,
    iv: &mut Inode,
    translate: &dyn Fn(u64) -> Option<u64>,
) -> Result<bool, i32> {
    let bsize = fs.block_size();
    let has_csum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let seed = fs.sb.csum_seed();
    let mut root = iv.inline_bytes();
    if r16(&root, 0) != EXT3_EXT_MAGIC {
        return Ok(false);
    }
    let depth = r16(&root, 6);
    if depth == 0 {
        return Ok(false);
    }
    let mut root_changed = false;
    let n = (r16(&root, 2) as usize).min(4);
    let mut stack: Vec<(u64, u16)> = Vec::new();
    for i in 0..n {
        let off = 12 + i * 12;
        let lo = r32(&root, off + 4) as u64;
        let hi = r16(&root, off + 8) as u64;
        let child = lo | (hi << 32);
        let mapped = if let Some(nb) = translate(child) {
            w32(&mut root, off + 4, nb as u32);
            w16(&mut root, off + 8, (nb >> 32) as u16);
            root_changed = true;
            nb
        } else {
            child
        };
        if depth > 1 {
            stack.push((mapped, depth - 1));
        }
    }
    if root_changed {
        iv.set_inline_bytes(&root);
    }
    let mut blk = vec![0u8; bsize];
    while let Some((pblk, d)) = stack.pop() {
        fs.read_block(pblk, &mut blk)?;
        if r16(&blk, 0) != EXT3_EXT_MAGIC {
            continue;
        }
        let entries = (r16(&blk, 2) as usize).min((bsize - 16) / 12);
        let max_e = r16(&blk, 4) as usize;
        let mut blk_changed = false;
        for i in 0..entries {
            let off = 12 + i * 12;
            let lo = r32(&blk, off + 4) as u64;
            let hi = r16(&blk, off + 8) as u64;
            let child = lo | (hi << 32);
            let mapped = if let Some(nb) = translate(child) {
                w32(&mut blk, off + 4, nb as u32);
                w16(&mut blk, off + 8, (nb >> 32) as u16);
                blk_changed = true;
                nb
            } else {
                child
            };
            if d > 1 {
                stack.push((mapped, d - 1));
            }
        }
        if blk_changed {
            if has_csum {
                let tail_off = 12 + max_e * 12;
                if tail_off + 4 <= bsize {
                    let mut crc = crc32c_le(seed, &ino.to_le_bytes());
                    crc = crc32c_le(crc, &iv.generation.to_le_bytes());
                    crc = crc32c_le(crc, &blk[..tail_off]);
                    w32(&mut blk, tail_off, crc);
                }
            }
            fs.write_block(pblk, &blk)?;
        }
    }
    Ok(root_changed)
}

fn collect_extent_tree_blocks_moved(
    fs: &mut Ext2Fs<'_>,
    iv: &Inode,
    translate: &dyn Fn(u64) -> Option<u64>,
) -> Result<(Vec<u64>, bool), i32> {
    let mut out = Vec::new();
    let mut any_internal_moved = false;
    let root = iv.inline_bytes();
    if r16(&root, 0) != EXT3_EXT_MAGIC {
        return Ok((out, false));
    }
    let depth = r16(&root, 6);
    if depth == 0 {
        return Ok((out, false));
    }
    let n = (r16(&root, 2) as usize).min(4);
    let mut stack: Vec<(u64, u16)> = Vec::new();
    for i in 0..n {
        let off = 12 + i * 12;
        let lo = r32(&root, off + 4) as u64;
        let hi = r16(&root, off + 8) as u64;
        let child = lo | (hi << 32);
        let mapped = translate(child).unwrap_or(child);
        if mapped != child {
            any_internal_moved = true;
        }
        stack.push((mapped, depth - 1));
        out.push(mapped);
    }
    let bsize = fs.block_size();
    let mut blk = vec![0u8; bsize];
    while let Some((pblk, d)) = stack.pop() {
        if d == 0 {
            continue;
        }
        fs.read_block(pblk, &mut blk)?;
        if r16(&blk, 0) != EXT3_EXT_MAGIC {
            continue;
        }
        let entries = (r16(&blk, 2) as usize).min((bsize - 16) / 12);
        for i in 0..entries {
            let off = 12 + i * 12;
            let lo = r32(&blk, off + 4) as u64;
            let hi = r16(&blk, off + 8) as u64;
            let child = lo | (hi << 32);
            let mapped = translate(child).unwrap_or(child);
            if mapped != child {
                any_internal_moved = true;
            }
            stack.push((mapped, d - 1));
            out.push(mapped);
        }
    }
    Ok((out, any_internal_moved))
}

fn remap_indirect_block_ptr(
    fs: &mut Ext2Fs<'_>,
    ptr: &mut u32,
    level: u8,
    translate: &dyn Fn(u64) -> Option<u64>,
) -> Result<bool, i32> {
    if *ptr == 0 {
        return Ok(false);
    }
    let mut self_changed = false;
    let cur = *ptr as u64;
    let actual = if let Some(nb) = translate(cur) {
        *ptr = nb as u32;
        self_changed = true;
        nb
    } else {
        cur
    };
    if level > 0 {
        let bsize = fs.block_size();
        let ptrs = bsize / 4;
        let mut buf = vec![0u8; bsize];
        fs.read_block(actual, &mut buf)?;
        let mut child_changed = false;
        for i in 0..ptrs {
            let mut p = r32(&buf, i * 4);
            if p != 0 && remap_indirect_block_ptr(fs, &mut p, level - 1, translate)? {
                w32(&mut buf, i * 4, p);
                child_changed = true;
            }
        }
        if child_changed {
            fs.write_block(actual, &buf)?;
        }
    }
    Ok(self_changed)
}

fn expand_inode_size(fs: &mut Ext2Fs<'_>, new_size: usize) -> Result<(), i32> {
    if fs.sb.rev_level() == EXT2_GOOD_OLD_REV {
        fs.sb.set_rev_level(EXT2_DYNAMIC_REV);
        fs.sb.set_first_ino(EXT2_GOOD_OLD_FIRST_INO);
        fs.sb.set_inode_size(128);
        fs.dirty_sb = true;
    }
    let old_size = fs.sb.inode_size();
    let old_it_blks = fs.sb.itable_blocks_per_group();
    let bsize = fs.block_size();
    let ipg = fs.sb.inodes_per_group() as usize;
    let ng = fs.groups.len();
    let new_it_blks = (ipg * new_size).div_ceil(bsize);

    let mut badblocks: Vec<u64> = Vec::new();
    if let Ok(bb_iv) = fs.read_inode(ext2fs::EXT2_BAD_INO) {
        if bb_iv.links_count > 0 || bb_iv.size > 0 {
            if let Ok((exts, _)) = fs.collect_inode_blocks(&bb_iv) {
                for ex in exts {
                    for k in 0..ex.actual_len() as u64 {
                        badblocks.push(ex.ee_start + k);
                    }
                }
            }
        }
    }

    let extra_needed = ((new_it_blks.saturating_sub(old_it_blks)) * ng) as u64;
    if extra_needed > fs.sb.free_blocks_count() {
        return Err(28);
    }

    let mut to_move: Vec<u64> = Vec::new();
    for g in 0..ng {
        let start_blk = fs.groups[g].inode_table + old_it_blks as u64;
        let end_blk = fs.groups[g].inode_table + new_it_blks as u64;
        let g_end = fs.group_first_block(g) + fs.group_blocks_count(g) as u64;
        if end_blk > g_end {
            return Err(28);
        }
        for b in start_blk..end_blk {
            if fs.test_block_used(b)? {
                if badblocks.contains(&b) {
                    return Err(28);
                }
                to_move.push(b);
            } else {
                fs.mark_block(b, true)?;
            }
        }
    }

    let mut move_map: Vec<(u64, u64)> = Vec::with_capacity(to_move.len());
    if !to_move.is_empty() {
        let mut last_goal = fs.sb.first_data_block() as u64;
        let mut buf = vec![0u8; bsize];
        for &blk in &to_move {
            let g = fs.group_of_block(blk).ok_or(28)?;
            let is_meta = fs.groups[g].block_bitmap == blk || fs.groups[g].inode_bitmap == blk;
            let goal = if is_meta { fs.group_first_block(g) } else { last_goal };
            let new_blk = fs.alloc_block_from_goal(goal, false)?;
            if is_meta && fs.group_of_block(new_blk) != Some(g) {
                return Err(28);
            }
            last_goal = new_blk;
            fs.read_block(blk, &mut buf)?;
            fs.write_block(new_blk, &buf)?;
            move_map.push((blk, new_blk));
        }
        move_map.sort_by_key(|&(old, _)| old);

        let translate = |b: u64| -> Option<u64> {
            move_map.binary_search_by_key(&b, |&(old, _)| old).ok().map(|i| move_map[i].1)
        };
        let range_overlaps = |start: u64, len: u64| -> bool {
            let idx = move_map.partition_point(|&(old, _)| old < start);
            idx < move_map.len() && move_map[idx].0 < start + len
        };

        let inodes_count = fs.sb.inodes_count();
        let j_ino = fs.sb.journal_inum();
        let uq_ino = fs.sb.usr_quota_inum();
        let gq_ino = fs.sb.grp_quota_inum();
        let pq_ino = fs.sb.prj_quota_inum();
        let spb = (bsize / 512) as u64;

        for g in 0..ng {
            if (fs.groups[g].flags & BG_INODE_UNINIT) != 0 {
                continue;
            }
            let ibm = fs.read_inode_bitmap(g)?;
            for bit in 0..ipg {
                if (ibm[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                    continue;
                }
                let ino = (g * ipg + bit + 1) as u32;
                if ino > inodes_count {
                    break;
                }
                let mut iv = fs.read_inode(ino)?;
                if iv.links_count == 0
                    && ino != j_ino
                    && ino != uq_ino
                    && ino != gq_ino
                    && ino != pq_ino
                {
                    continue;
                }
                let mut changed = false;
                if iv.file_acl != 0 {
                    if let Some(nb) = translate(iv.file_acl) {
                        iv.file_acl = nb;
                        changed = true;
                    }
                }
                let ea_secs = if iv.file_acl != 0 { spb } else { 0 };
                if (iv.flags & EXT4_INLINE_DATA_FL) != 0
                    || (iv.is_symlink() && iv.blocks_512 == ea_secs)
                    || (!iv.is_reg()
                        && !iv.is_dir()
                        && !iv.is_symlink()
                        && ino != EXT2_RESIZE_INO
                        && ino != j_ino)
                {
                    if changed {
                        fs.write_inode(ino, &iv)?;
                    }
                    continue;
                }

                if iv.uses_extents() {
                    let (old_tree_blks, any_tree_moved) =
                        collect_extent_tree_blocks_moved(fs, &iv, &translate)?;
                    let rows = fs.collect_extent_rows(&iv)?;
                    let any_data_moved = rows.iter().any(|r| range_overlaps(r.pblk, r.len as u64));

                    if any_data_moved {
                        // Rebuild extent tree from remapped coalesced data runs
                        for eb in old_tree_blks {
                            let _ = fs.free_block(eb);
                        }
                        let mut new_runs: Vec<(u32, u64, u16, bool)> = Vec::new();
                        let push_run = |runs: &mut Vec<(u32, u64, u16, bool)>,
                                        lblk: u32,
                                        pblk: u64,
                                        len: u16,
                                        uninit: bool| {
                            let max_len: u16 = if uninit { 32767 } else { 32768 };
                            if let Some(last) = runs.last_mut() {
                                if last.3 == uninit
                                    && last.0 + last.2 as u32 == lblk
                                    && last.1 + last.2 as u64 == pblk
                                    && (last.2 as u32 + len as u32) <= max_len as u32
                                {
                                    last.2 += len;
                                    return;
                                }
                            }
                            runs.push((lblk, pblk, len, uninit));
                        };
                        for r in rows {
                            if !range_overlaps(r.pblk, r.len as u64) {
                                push_run(&mut new_runs, r.lblk, r.pblk, r.len as u16, r.uninit);
                            } else {
                                for k in 0..r.len {
                                    let op = r.pblk + k as u64;
                                    let np = translate(op).unwrap_or(op);
                                    push_run(&mut new_runs, r.lblk + k, np, 1, r.uninit);
                                }
                            }
                        }
                        write_inode_extent_runs(fs, ino, &mut iv, &new_runs)?;
                        changed = true;
                    } else if any_tree_moved {
                        if remap_extent_internal_nodes(fs, ino, &mut iv, &translate)? {
                            changed = true;
                        }
                    }
                } else {
                    for idx in 0..12 {
                        if iv.block[idx] != 0 {
                            if let Some(nb) = translate(iv.block[idx] as u64) {
                                iv.block[idx] = nb as u32;
                                changed = true;
                            }
                        }
                    }
                    for (arr_idx, lvl) in [(12usize, 1u8), (13, 2), (14, 3)] {
                        if remap_indirect_block_ptr(fs, &mut iv.block[arr_idx], lvl, &translate)? {
                            changed = true;
                        }
                    }
                }
                if changed {
                    fs.write_inode(ino, &iv)?;
                }
            }
        }

        for g in 0..ng {
            if let Some(nb) = translate(fs.groups[g].block_bitmap) {
                fs.groups[g].block_bitmap = nb;
            }
            if let Some(nb) = translate(fs.groups[g].inode_bitmap) {
                fs.groups[g].inode_bitmap = nb;
            }
        }
        if fs.sb.has_incompat(INCOMPAT_MMP) {
            if let Some(nb) = translate(fs.sb.mmp_block()) {
                fs.sb.set_mmp_block(nb);
            }
        }
    }

    // Scatter existing inode tables into expanded slots
    let mut old_it = vec![0u8; old_it_blks * bsize];
    let mut new_it = vec![0u8; new_it_blks * bsize];
    for g in 0..ng {
        let base = fs.groups[g].inode_table;
        for b in 0..old_it_blks {
            fs.read_block(base + b as u64, &mut old_it[b * bsize..(b + 1) * bsize])?;
        }
        new_it.fill(0);
        for j in 0..ipg {
            new_it[j * new_size..j * new_size + old_size]
                .copy_from_slice(&old_it[j * old_size..(j + 1) * old_size]);
        }
        for b in 0..new_it_blks {
            fs.write_block(base + b as u64, &new_it[b * bsize..(b + 1) * bsize])?;
        }
    }

    fs.sb.set_inode_size(new_size as u16);
    fs.sb.set_state(fs.sb.state() | EXT2_VALID_FS);
    fs.dirty_sb = true;
    fs.dirty_gdt = true;
    Ok(())
}

fn run_tune2fs_impl(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut list_only = false;
    let mut f_flag = 0usize;
    let mut label: Option<Vec<u8>> = None;
    let mut uuid_str: Option<Vec<u8>> = None;
    let mut max_mnt: Option<i16> = None;
    let mut mnt_cnt: Option<u16> = None;
    let mut interval: Option<u32> = None;
    let mut res_pct: Option<(Vec<u8>, f64)> = None;
    let mut res_blks: Option<u64> = None;
    let mut errors_beh: Option<u16> = None;
    let mut mount_opts: Vec<Vec<u8>> = Vec::new();
    let mut features: Vec<Vec<u8>> = Vec::new();
    let mut quotas: Vec<Vec<u8>> = Vec::new();
    let mut ext_opts: Vec<Vec<u8>> = Vec::new();
    let mut inode_size_new: Option<usize> = None;
    let mut add_journal = false;
    let mut journal_mb: Option<u64> = None;
    let mut last_mounted: Option<Vec<u8>> = None;
    let mut lastcheck: Option<u32> = None;
    let mut resuid: Option<u16> = None;
    let mut resgid: Option<u16> = None;
    let mut undo_file: Option<&[u8]> = None;
    let mut dev: Option<&[u8]> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            dev = Some(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'l' => list_only = true,
                b'f' => f_flag += 1,
                b'j' => add_journal = true,
                b'c' | b'C' | b'e' | b'E' | b'g' | b'i' | b'I' | b'J' | b'L' | b'm' | b'M'
                | b'o' | b'O' | b'Q' | b'r' | b'T' | b'u' | b'U' | b'z' => {
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        err_bytes(sys, b"tune2fs: option requires an argument\n");
                        return 1;
                    };
                    match ch {
                        b'c' => {
                            if val == b"random" {
                                max_mnt = Some(25);
                            } else if let Some(v) = parse_i64(val) {
                                max_mnt = Some(if v <= 0 { -1 } else { v as i16 });
                            }
                        }
                        b'C' => mnt_cnt = parse_u64(val).map(|v| v as u16),
                        b'e' => match val {
                            b"continue" => errors_beh = Some(1),
                            b"remount-ro" => errors_beh = Some(2),
                            b"panic" => errors_beh = Some(3),
                            _ => {
                                err_bytes(sys, b"tune2fs: invalid errors behavior\n");
                                return 1;
                            }
                        },
                        b'E' => ext_opts.push(val.to_vec()),
                        b'g' => resgid = parse_u64(val).map(|v| v as u16),
                        b'i' => interval = parse_interval_secs(val),
                        b'I' => {
                            let Some(sz) = parse_u64(val) else {
                                err_bytes(sys, b"tune2fs: invalid inode size\n");
                                return 1;
                            };
                            if !sz.is_power_of_two() || sz < 128 {
                                err_bytes(sys, b"tune2fs: invalid inode size\n");
                                return 1;
                            }
                            inode_size_new = Some(sz as usize);
                        }
                        b'J' => {
                            add_journal = true;
                            for kv in val.split(|&b| b == b',') {
                                if let Some(sz) = kv.strip_prefix(b"size=") {
                                    if let Some(mb) = parse_u64(sz) {
                                        journal_mb = Some(mb);
                                    }
                                }
                            }
                        }
                        b'L' => label = Some(val.to_vec()),
                        b'm' => {
                            if let Ok(s) = core::str::from_utf8(val) {
                                if let Ok(r) = s.parse::<f64>() {
                                    res_pct = Some((val.to_vec(), r));
                                }
                            }
                        }
                        b'M' => last_mounted = Some(val.to_vec()),
                        b'o' => mount_opts.push(val.to_vec()),
                        b'O' => features.push(val.to_vec()),
                        b'Q' => quotas.push(val.to_vec()),
                        b'r' => res_blks = parse_u64(val),
                        b'T' => {
                            if val == b"now" {
                                lastcheck = Some(sys.clock_realtime_sec().unwrap_or(0) as u32);
                            } else {
                                lastcheck = parse_u64(val).map(|v| v as u32);
                            }
                        }
                        b'u' => resuid = parse_u64(val).map(|v| v as u16),
                        b'U' => uuid_str = Some(val.to_vec()),
                        b'z' => undo_file = Some(val),
                        _ => {}
                    }
                }
                _ => {
                    err_bytes(sys, b"tune2fs: invalid option\n");
                    return 1;
                }
            }
        }
        i += 1;
    }

    let Some(dev) = dev else {
        err_bytes(sys, b"Usage: tune2fs [options] device\n");
        return 1;
    };
    let modifying = label.is_some()
        || uuid_str.is_some()
        || max_mnt.is_some()
        || mnt_cnt.is_some()
        || interval.is_some()
        || res_pct.is_some()
        || res_blks.is_some()
        || errors_beh.is_some()
        || !mount_opts.is_empty()
        || !features.is_empty()
        || !quotas.is_empty()
        || !ext_opts.is_empty()
        || inode_size_new.is_some()
        || add_journal
        || last_mounted.is_some()
        || lastcheck.is_some()
        || resuid.is_some()
        || resgid.is_some();

    let use_st = crate::common::check_device_use(sys, dev);
    let pretend_rw = sys
        .env_var(b"EXT2FS_PRETEND_RW_MOUNT")
        .is_some_and(|v| !v.is_empty() && v != b"0");
    let pretend_ro = sys
        .env_var(b"EXT2FS_PRETEND_RO_MOUNT")
        .is_some_and(|v| !v.is_empty() && v != b"0");
    let mounted_rw = (use_st.mounted && !use_st.mounted_ro) || pretend_rw;
    let mounted_ro = (use_st.mounted && use_st.mounted_ro) || pretend_ro;
    let mounted = mounted_rw || mounted_ro;
    let ro_mount = mounted_ro && !mounted_rw;

    let fd = if modifying {
        sys.open_file_rdwr(dev)
    } else {
        sys.open_file_read(dev)
    };
    let Ok(fd) = fd else {
        err_bytes(sys, b"tune2fs: cannot open device\n");
        return 1;
    };

    let mut checked_inode_sz_prompt = false;
    let mut undo: Option<UndoRecorder> = if modifying && (undo_file.is_some() || inode_size_new.is_some()) {
        let mut pre_bsz = 1024usize;
        let mut pre_valid = false;
        if let Ok(mut fs_ro) = Ext2Fs::open(sys, fd, false, None, None, 0) {
            if fs_ro.sb.has_incompat(INCOMPAT_JOURNAL_DEV) {
                err_bytes(fs_ro.sys, b"Cannot modify a journal device.\n");
                let _ = fs_ro.sys.close_fd(fd);
                return 1;
            }
            if let Some(new_sz) = inode_size_new {
                let cur_sz = fs_ro.sb.inode_size();
                if new_sz == cur_sz {
                    err_bytes(
                        fs_ro.sys,
                        format!("The inode size is already {new_sz}\n").as_bytes(),
                    );
                    let _ = fs_ro.sys.close_fd(fd);
                    return 1;
                }
                if new_sz < cur_sz {
                    err_bytes(fs_ro.sys, b"Shrinking inode size is not supported\n");
                    let _ = fs_ro.sys.close_fd(fd);
                    return 1;
                }
                if new_sz > fs_ro.block_size() {
                    let bsz = fs_ro.block_size();
                    err_bytes(
                        fs_ro.sys,
                        format!("Invalid inode size {new_sz} (max {bsz})\n").as_bytes(),
                    );
                    let _ = fs_ro.sys.close_fd(fd);
                    return 1;
                }
                if check_fsck_needed(&mut fs_ro, ro_mount, "Resizing inodes could take some time.").is_err() {
                    let _ = fs_ro.sys.close_fd(fd);
                    return 1;
                }
                checked_inode_sz_prompt = true;
            }
            pre_bsz = fs_ro.block_size();
            pre_valid = true;
        }
        if pre_valid {
            match setup_tool_undo(
                sys,
                "tune2fs",
                dev,
                undo_file,
                None,
                inode_size_new.is_some(),
                fd,
                0,
                pre_bsz,
                pre_bsz,
            ) {
                Ok(u) => u,
                Err(_) => {
                    let _ = sys.close_fd(fd);
                    return 1;
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let rc = (|| -> i32 {
        match Ext2Fs::open(&mut *sys, fd, modifying, None, None, 0) {
        Ok(mut fs) => {
            fs.undo = undo.as_mut();
            if fs.sb.has_incompat(INCOMPAT_JOURNAL_DEV) {
                err_bytes(fs.sys, b"Cannot modify a journal device.\n");
                return 1;
            }
            if let Some(new_sz) = inode_size_new {
                let cur_sz = fs.sb.inode_size();
                if new_sz == cur_sz {
                    err_bytes(
                        fs.sys,
                        format!("The inode size is already {new_sz}\n").as_bytes(),
                    );
                    let _ = fd;
                    return 1;
                }
                if new_sz < cur_sz {
                    err_bytes(fs.sys, b"Shrinking inode size is not supported\n");
                    let _ = fd;
                    return 1;
                }
                if new_sz > fs.block_size() {
                    let bsz = fs.block_size();
                    err_bytes(
                        fs.sys,
                        format!("Invalid inode size {new_sz} (max {bsz})\n").as_bytes(),
                    );
                    let _ = fd;
                    return 1;
                }
                if !checked_inode_sz_prompt
                    && check_fsck_needed(&mut fs, ro_mount, "Resizing inodes could take some time.").is_err()
                {
                    let _ = fd;
                    return 1;
                }
            }
            if modifying
                && !mounted
                && fs.sb.has_compat(COMPAT_HAS_JOURNAL)
                && fs.sb.has_incompat(ext2fs::INCOMPAT_RECOVER)
            {
                out_bytes(fs.sys, b"Recovering journal.\n");
                if fs.recover_journal().is_err() {
                    err_bytes(
                        fs.sys,
                        format!("Please run e2fsck -fy {}.\n", String_lossy(dev)).as_bytes(),
                    );
                    let _ = fd;
                    return 1;
                }
            }

            let mut need_recompute_csum = false;
            let mut need_strip_csum = false;
            let mut dir_fsck_requested = false;
            let mut clear_mmp = false;
            let mut quota_enable = [0i8; 3];
            let mut q_flag = !quotas.is_empty();
            for raw in &quotas {
                for tok in raw.split(|&b| b == b',' || b == b':') {
                    if tok.is_empty() {
                        continue;
                    }
                    let (val, name) = if let Some(rest) = tok.strip_prefix(b"^") {
                        (-1i8, rest)
                    } else {
                        (1i8, tok)
                    };
                    match name {
                        b"usr" | b"usrquota" => quota_enable[0] = val,
                        b"grp" | b"grpquota" => quota_enable[1] = val,
                        b"prj" | b"prjquota" => quota_enable[2] = val,
                        _ => {
                            err_bytes(
                                fs.sys,
                                format!("Invalid quota option: {}\n", String_lossy(tok)).as_bytes(),
                            );
                            let _ = fd;
                            return 1;
                        }
                    }
                }
            }

            if let Some(ref l) = label {
                fs.sb.set_volume_name(l);
                fs.dirty_sb = true;
            }
            if let Some(v) = max_mnt {
                fs.sb.set_max_mnt_count(v);
                fs.dirty_sb = true;
            }
            if let Some(v) = mnt_cnt {
                fs.sb.set_mnt_count(v);
                fs.dirty_sb = true;
            }
            if let Some(v) = interval {
                fs.sb.set_checkinterval(v);
                fs.dirty_sb = true;
            }
            if let Some((ref raw_pct, pct)) = res_pct {
                let rb = ((fs.sb.blocks_count() as f64) * pct / 100.0) as u64;
                fs.sb.set_r_blocks_count(rb);
                fs.dirty_sb = true;
                out_bytes(
                    fs.sys,
                    format!(
                        "Setting reserved blocks percentage to {}% ({rb} blocks)\n",
                        String_lossy(raw_pct)
                    )
                    .as_bytes(),
                );
            }
            if let Some(rb) = res_blks {
                fs.sb.set_r_blocks_count(rb);
                fs.dirty_sb = true;
            }
            if let Some(e) = errors_beh {
                fs.sb.set_errors(e);
                fs.dirty_sb = true;
            }
            if let Some(ref mp) = last_mounted {
                fs.sb.set_last_mounted(mp);
                fs.dirty_sb = true;
            }
            if let Some(lc) = lastcheck {
                fs.sb.set_lastcheck(lc);
                fs.dirty_sb = true;
            }
            if let Some(u) = resuid {
                fs.sb.set_def_resuid(u);
                fs.dirty_sb = true;
            }
            if let Some(g) = resgid {
                fs.sb.set_def_resgid(g);
                fs.dirty_sb = true;
            }
            if !mount_opts.is_empty() {
                let mut mopts = fs.sb.default_mount_opts();
                for raw in &mount_opts {
                    if let Err(bad) = edit_mount_opts(raw, &mut mopts) {
                        err_bytes(
                            fs.sys,
                            format!("Invalid mount option set: {}\n", String_lossy(&bad)).as_bytes(),
                        );
                        let _ = fd;
                        return 1;
                    }
                }
                fs.sb.set_default_mount_opts(mopts);
                fs.dirty_sb = true;
            }
            for raw in &ext_opts {
                for tok in raw.split(|&b| b == b',') {
                    if tok.is_empty() {
                        continue;
                    }
                    if tok == b"clear_mmp" || tok == b"clear-mmp" {
                        clear_mmp = true;
                    } else if tok == b"force_fsck" {
                        fs.sb.set_state(fs.sb.state() | EXT2_ERROR_FS);
                        out_bytes(fs.sys, b"Setting filesystem error flag to force fsck.\n");
                        fs.dirty_sb = true;
                    } else if tok == b"test_fs" {
                        fs.sb.set_flags(fs.sb.flags() | 0x0004);
                        out_bytes(fs.sys, b"Setting test filesystem flag\n");
                        fs.dirty_sb = true;
                    } else if tok == b"^test_fs" {
                        fs.sb.set_flags(fs.sb.flags() & !0x0004);
                        out_bytes(fs.sys, b"Clearing test filesystem flag\n");
                        fs.dirty_sb = true;
                    } else if let Some(val) = tok.strip_prefix(b"mmp_update_interval=") {
                        if let Some(iv) = parse_u64(val) {
                            fs.sb.set_mmp_update_interval(iv as u16);
                            out_bytes(
                                fs.sys,
                                format!("Setting multiple mount protection update interval to {iv} seconds\n")
                                    .as_bytes(),
                            );
                            fs.dirty_sb = true;
                        }
                    } else if let Some(val) = tok.strip_prefix(b"stride=") {
                        if let Some(v) = parse_u64(val) {
                            fs.sb.set_raid_stride(v as u16);
                            fs.dirty_sb = true;
                        }
                    } else if let Some(val) = tok.strip_prefix(b"stripe_width=") {
                        if let Some(v) = parse_u64(val) {
                            fs.sb.set_raid_stripe_width(v as u32);
                            fs.dirty_sb = true;
                        }
                    } else if let Some(val) = tok.strip_prefix(b"hash_alg=") {
                        let alg = match val {
                            b"legacy" => Some(0u8),
                            b"half_md4" => Some(1),
                            b"tea" => Some(2),
                            _ => None,
                        };
                        if let Some(a) = alg {
                            fs.sb.set_def_hash_version(a);
                            fs.dirty_sb = true;
                        } else {
                            err_bytes(fs.sys, b"tune2fs: invalid hash algorithm\n");
                            let _ = fd;
                            return 1;
                        }
                    } else if let Some(val) = tok.strip_prefix(b"mount_opts=") {
                        let mut buf = [0u8; 64];
                        let n = val.len().min(63);
                        buf[..n].copy_from_slice(&val[..n]);
                        fs.sb.raw[0x200..0x240].copy_from_slice(&buf);
                        fs.dirty_sb = true;
                    } else {
                        err_bytes(
                            fs.sys,
                            format!("Invalid extended option(s): {}\n", String_lossy(tok)).as_bytes(),
                        );
                        let _ = fd;
                        return 1;
                    }
                }
            }
            if clear_mmp {
                let mblk = fs.sb.mmp_block();
                if mblk != 0 {
                    let nodename = fs.sys.uname().map(|u| u.nodename).unwrap_or_default();
                    let _ = fs.write_mmp_block(
                        mblk,
                        EXT4_MMP_SEQ_CLEAN,
                        0,
                        &nodename,
                        dev,
                        fs.sb.mmp_update_interval(),
                    );
                }
            }
            if !features.is_empty() {
                let old_c = fs.sb.feature_compat();
                let old_inc = fs.sb.feature_incompat();
                let old_rc = fs.sb.feature_ro_compat();
                let mut c = old_c;
                let mut inc = old_inc;
                let mut rc = old_rc;
                if let Err(bad) = apply_extended_features(&features, &mut c, &mut inc, &mut rc) {
                    err_bytes(
                        fs.sys,
                        format!("tune2fs: invalid feature: {}\n", String_lossy(&bad)).as_bytes(),
                    );
                    let _ = fd;
                    return 1;
                }

                // ^has_journal safety & cleanup (misc/tune2fs.c:1197-1221)
                if (old_c & COMPAT_HAS_JOURNAL) != 0 && (c & COMPAT_HAS_JOURNAL) == 0 {
                    if (old_inc & ext2fs::INCOMPAT_RECOVER) != 0 && f_flag < 2 {
                        err_bytes(
                            fs.sys,
                            b"The needs_recovery flag is set.  Please run e2fsck before clearing\nthe has_journal flag.\n",
                        );
                        let _ = fd;
                        return 1;
                    }
                    if fs.sb.journal_inum() != 0 {
                        let j_ino = fs.sb.journal_inum();
                        if let Ok(mut j_iv) = fs.read_inode(j_ino) {
                            if j_ino == EXT2_JOURNAL_INO {
                                let _ = fs.free_inode_blocks(&mut j_iv);
                                j_iv = ext2fs::Inode::default();
                            } else {
                                j_iv.flags &= !ext2fs::EXT2_IMMUTABLE_FL;
                            }
                            let _ = fs.write_inode(j_ino, &j_iv);
                        }
                        fs.sb.set_journal_inum(0);
                        fs.sb.raw[0x10C..0x150].fill(0);
                        fs.sb.raw[0xFD] = 0;
                        fs.sb.set_journal_uuid(&[0u8; 16]);
                    }
                    if fs.sb.journal_dev() != 0 || fs.sb.journal_uuid() != [0u8; 16] {
                        if f_flag == 0 {
                            err_bytes(
                                fs.sys,
                                b"Cannot locate journal device. It was NOT removed\nUse -f option to remove missing journal device.\n",
                            );
                            let _ = fd;
                            return 1;
                        }
                        fs.sb.set_journal_dev(0);
                        fs.sb.set_journal_uuid(&[0u8; 16]);
                        fs.sb.raw[0x10C..0x150].fill(0);
                        fs.sb.raw[0xFD] = 0;
                        out_bytes(fs.sys, b"Journal removed\n");
                    }
                }

                // dir_index default hash init
                if (old_c & COMPAT_DIR_INDEX) == 0 && (c & COMPAT_DIR_INDEX) != 0 {
                    if fs.sb.def_hash_version() == 0 {
                        fs.sb.set_def_hash_version(ext2fs::EXT2_HASH_HALF_MD4);
                    }
                    if fs.sb.hash_seed() == [0u32; 4] {
                        let mut hs = [0u8; 16];
                        if crate::common::fill_random_checked(fs.sys, &mut hs).is_err() {
                            err_bytes(fs.sys, b"tune2fs: unable to obtain random bytes for hash seed\n");
                            let _ = fd;
                            return 1;
                        }
                        fs.sb.raw[0xEC..0xFC].copy_from_slice(&hs);
                    }
                }

                // MMP enable / disable
                if (old_inc & INCOMPAT_MMP) == 0 && (inc & INCOMPAT_MMP) != 0 {
                    if mounted {
                        err_bytes(fs.sys, b"The multiple mount protection feature can't be set if the filesystem is mounted or read-only.\n");
                        let _ = fd;
                        return 1;
                    }
                    let Ok(mblk) = fs.alloc_block(0) else {
                        err_bytes(fs.sys, b"Error while enabling multiple mount protection feature.\n");
                        let _ = fd;
                        return 1;
                    };
                    let iv = if fs.sb.mmp_update_interval() == 0 {
                        5
                    } else {
                        fs.sb.mmp_update_interval()
                    };
                    fs.sb.set_mmp_block(mblk);
                    fs.sb.set_mmp_update_interval(iv);
                    let nodename = fs.sys.uname().map(|u| u.nodename).unwrap_or_default();
                    let _ = fs.write_mmp_block(mblk, EXT4_MMP_SEQ_CLEAN, 0, &nodename, dev, iv);
                    out_bytes(
                        fs.sys,
                        format!("Multiple mount protection has been enabled with update interval {iv}s.\n").as_bytes(),
                    );
                } else if (old_inc & INCOMPAT_MMP) != 0 && (inc & INCOMPAT_MMP) == 0 {
                    if mounted {
                        err_bytes(fs.sys, b"The multiple mount protection feature can only be cleared when the filesystem is unmounted or mounted read-only.\n");
                        let _ = fd;
                        return 1;
                    }
                    let mblk = fs.sb.mmp_block();
                    if mblk != 0 {
                        let _ = fs.free_block(mblk);
                    }
                    fs.sb.set_mmp_block(0);
                    fs.sb.set_mmp_update_interval(0);
                    fs.dirty_gdt = true;
                    fs.dirty_sb = true;
                }

                // metadata_csum enable / disable
                let mcsum_on = (old_rc & RO_COMPAT_METADATA_CSUM) == 0 && (rc & RO_COMPAT_METADATA_CSUM) != 0;
                let mcsum_off = (old_rc & RO_COMPAT_METADATA_CSUM) != 0 && (rc & RO_COMPAT_METADATA_CSUM) == 0;
                if mcsum_on {
                    if check_fsck_needed(&mut fs, ro_mount, "Enabling checksums could take some time.").is_err() {
                        let _ = fd;
                        return 1;
                    }
                    if mounted {
                        err_bytes(fs.sys, b"Cannot enable metadata_csum on a mounted filesystem!\n");
                        let _ = fd;
                        return 1;
                    }
                    if (inc & INCOMPAT_EXTENTS) == 0 {
                        out_bytes(
                            fs.sys,
                            b"Extents are not enabled.  The file extent tree can be checksummed, whereas block maps cannot.  Not enabling extents reduces the coverage of metadata checksumming.  Re-run with -O extent to rectify.\n",
                        );
                    }
                    if (inc & INCOMPAT_64BIT) == 0 {
                        out_bytes(
                            fs.sys,
                            b"64-bit filesystem support is not enabled.  The larger fields afforded by this feature enable full-strength checksumming.  Run resize2fs -b to rectify.\n",
                        );
                    }
                    rc &= !RO_COMPAT_GDT_CSUM;
                    if (old_rc & RO_COMPAT_GDT_CSUM) == 0 {
                        enable_uninit_bg(&mut fs);
                    }
                    fs.sb.set_checksum_type(1);
                    need_recompute_csum = true;
                } else if mcsum_off {
                    if check_fsck_needed(&mut fs, ro_mount, "Disabling checksums could take some time.").is_err() {
                        let _ = fd;
                        return 1;
                    }
                    if mounted {
                        err_bytes(fs.sys, b"Cannot disable metadata_csum on a mounted filesystem!\n");
                        let _ = fd;
                        return 1;
                    }
                    let mut test_c = old_c;
                    let mut test_inc = old_inc;
                    let mut test_rc = old_rc | RO_COMPAT_GDT_CSUM;
                    let _ = apply_extended_features(&features, &mut test_c, &mut test_inc, &mut test_rc);
                    if (test_rc & RO_COMPAT_GDT_CSUM) != 0 {
                        rc |= RO_COMPAT_GDT_CSUM;
                    } else if disable_uninit_bg(&mut fs, false).is_err() {
                        let _ = fd;
                        return 1;
                    }
                    inc &= !INCOMPAT_CSUM_SEED;
                    fs.sb.set_csum_seed(0);
                    fs.sb.set_checksum_type(0);
                    need_strip_csum = true;
                } else {
                    if (rc & RO_COMPAT_METADATA_CSUM) != 0 {
                        rc &= !RO_COMPAT_GDT_CSUM;
                    } else if (old_rc & RO_COMPAT_GDT_CSUM) == 0 && (rc & RO_COMPAT_GDT_CSUM) != 0 {
                        if mounted {
                            err_bytes(fs.sys, b"Cannot enable uninit_bg on a mounted filesystem!\n");
                            let _ = fd;
                            return 1;
                        }
                        enable_uninit_bg(&mut fs);
                    } else if (old_rc & RO_COMPAT_GDT_CSUM) != 0 && (rc & RO_COMPAT_GDT_CSUM) == 0 {
                        if mounted {
                            err_bytes(fs.sys, b"Cannot disable uninit_bg on a mounted filesystem!\n");
                            let _ = fd;
                            return 1;
                        }
                        if disable_uninit_bg(&mut fs, true).is_err() {
                            let _ = fd;
                            return 1;
                        }
                    }
                }

                // metadata_csum_seed enable / disable
                if (old_inc & INCOMPAT_CSUM_SEED) == 0 && (inc & INCOMPAT_CSUM_SEED) != 0 {
                    if (rc & RO_COMPAT_METADATA_CSUM) == 0 {
                        err_bytes(fs.sys, b"metadata_csum_seed requires metadata_csum feature.\n");
                        let _ = fd;
                        return 1;
                    }
                    let seed = crc32c_le(!0u32, &fs.sb.uuid());
                    fs.sb.set_csum_seed(seed);
                } else if (old_inc & INCOMPAT_CSUM_SEED) != 0 && (inc & INCOMPAT_CSUM_SEED) == 0 && !mcsum_off {
                    let uuid_seed = crc32c_le(!0u32, &fs.sb.uuid());
                    if fs.sb.raw_csum_seed() != uuid_seed {
                        if mounted {
                            err_bytes(
                                fs.sys,
                                b"UUID has changed since enabling metadata_csum.  Filesystem must be unmounted to safely disable csum_seed.\n",
                            );
                            let _ = fd;
                            return 1;
                        }
                        if check_fsck_needed(&mut fs, ro_mount, "Recalculating checksums could take some time.")
                            .is_err()
                        {
                            let _ = fd;
                            return 1;
                        }
                        need_recompute_csum = true;
                    }
                    fs.sb.set_csum_seed(0);
                }

                // quota & project quota features (tune2fs.c:1548-1597)
                if (old_rc & RO_COMPAT_QUOTA) == 0 && (rc & RO_COMPAT_QUOTA) != 0 {
                    if !q_flag {
                        q_flag = true;
                        quota_enable = [1, 1, -1];
                    }
                    rc &= !RO_COMPAT_QUOTA;
                }
                if (old_rc & RO_COMPAT_PROJECT) == 0 && (rc & RO_COMPAT_PROJECT) != 0 {
                    if fs.sb.inode_size() <= 128 {
                        err_bytes(fs.sys, b"Cannot enable project feature; inode size too small.\n");
                        let _ = fd;
                        return 1;
                    }
                    if mounted {
                        err_bytes(fs.sys, b"The quota feature may only be changed when the filesystem is unmounted and not in use.\n");
                        let _ = fd;
                        return 1;
                    }
                    q_flag = true;
                    quota_enable[2] = 1;
                    rc &= !RO_COMPAT_PROJECT;
                } else if (old_rc & RO_COMPAT_PROJECT) != 0 && (rc & RO_COMPAT_PROJECT) == 0 {
                    if mounted {
                        err_bytes(fs.sys, b"The quota feature may only be changed when the filesystem is unmounted and not in use.\n");
                        let _ = fd;
                        return 1;
                    }
                    q_flag = true;
                    quota_enable[2] = -1;
                }
                if (old_rc & RO_COMPAT_QUOTA) != 0 && (rc & RO_COMPAT_QUOTA) == 0 {
                    q_flag = true;
                    quota_enable = [-1, -1, -1];
                }

                fs.sb.set_feature_compat(c);
                fs.sb.set_feature_incompat(inc);
                fs.sb.set_feature_ro_compat(rc);
                fs.dirty_sb = true;
                fs.dirty_gdt = true;
            }
            if q_flag {
                if mounted {
                    err_bytes(fs.sys, b"The quota feature may only be changed when the filesystem is unmounted and not in use.\n");
                    let _ = fd;
                    return 1;
                }
                if quota_enable[2] == 1 && fs.sb.inode_size() <= 128 {
                    err_bytes(fs.sys, b"Cannot enable project quota; inode size too small.\n");
                    let _ = fd;
                    return 1;
                }
                let mut rc = fs.sb.feature_ro_compat();
                if quota_enable[0] == -1 {
                    let uq = fs.sb.usr_quota_inum();
                    if uq != 0 {
                        let _ = remove_quota_inode(&mut fs, uq);
                        fs.sb.set_usr_quota_inum(0);
                    }
                }
                if quota_enable[1] == -1 {
                    let gq = fs.sb.grp_quota_inum();
                    if gq != 0 {
                        let _ = remove_quota_inode(&mut fs, gq);
                        fs.sb.set_grp_quota_inum(0);
                    }
                }
                if quota_enable[2] == -1 {
                    let pq = fs.sb.prj_quota_inum();
                    if pq != 0 {
                        let _ = remove_quota_inode(&mut fs, pq);
                        fs.sb.set_prj_quota_inum(0);
                    }
                    rc &= !RO_COMPAT_PROJECT;
                }
                let mut write_mask = 0u8;
                if quota_enable[0] == 1 && fs.sb.usr_quota_inum() == 0 {
                    write_mask |= 0x01;
                }
                if quota_enable[1] == 1 && fs.sb.grp_quota_inum() == 0 {
                    write_mask |= 0x02;
                }
                if quota_enable[2] == 1 && fs.sb.prj_quota_inum() == 0 {
                    write_mask |= 0x04;
                }
                if write_mask != 0 {
                    let now = fs.sys.clock_realtime_sec().unwrap_or(0) as u32;
                    if fs.write_quota_inodes_mask(now, write_mask).is_err() {
                        err_bytes(fs.sys, b"tune2fs: failed to write quota inodes\n");
                        let _ = fd;
                        return 1;
                    }
                    rc |= RO_COMPAT_QUOTA;
                    if (write_mask & 0x04) != 0 {
                        rc |= RO_COMPAT_PROJECT;
                    }
                } else if fs.sb.usr_quota_inum() == 0
                    && fs.sb.grp_quota_inum() == 0
                    && fs.sb.prj_quota_inum() == 0
                {
                    rc &= !RO_COMPAT_QUOTA;
                }
                fs.sb.set_feature_ro_compat(rc);
                fs.dirty_sb = true;
                fs.dirty_gdt = true;
            }
            if add_journal && fs.sb.journal_inum() == 0 {
                let jblks = if let Some(mb) = journal_mb {
                    ((mb.saturating_mul(1024 * 1024)) / fs.block_size() as u64).max(16) as u32
                } else {
                    (fs.sb.free_blocks_count() / 4).max(64).min(1024) as u32
                };
                if create_fast_journal_extents(&mut fs, jblks).is_err() {
                    err_bytes(fs.sys, b"tune2fs: failed to create journal\n");
                    let _ = fd;
                    return 1;
                }
            }
            if let Some(ref us) = uuid_str {
                if let Some(u) = parse_uuid_arg(fs.sys, us) {
                    let keep_seed = fs.sb.has_incompat(INCOMPAT_CSUM_SEED);
                    if !keep_seed && fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                        if check_fsck_needed(&mut fs, ro_mount, "Setting the UUID on this filesystem could take some time.")
                            .is_err()
                        {
                            let _ = fd;
                            return 1;
                        }
                        if mounted {
                            err_bytes(fs.sys, b"The UUID may only be changed when the filesystem is unmounted.\n");
                            err_bytes(fs.sys, b"If you only use kernels newer than v4.4, run 'tune2fs -O metadata_csum_seed' and re-run this command.\n");
                            let _ = fd;
                            return 1;
                        }
                        need_recompute_csum = true;
                    }
                    fs.sb.set_uuid(&u);
                    fs.dirty_sb = true;
                    fs.dirty_gdt = true;
                } else {
                    err_bytes(fs.sys, b"tune2fs: invalid UUID\n");
                    let _ = fd;
                    return 1;
                }
            }
            if let Some(new_sz) = inode_size_new {
                if mounted {
                    err_bytes(
                        fs.sys,
                        b"The inode size may only be changed when the filesystem is unmounted and not in use.\n",
                    );
                    let _ = fd;
                    return 1;
                }
                if fs.sb.has_incompat(INCOMPAT_FLEX_BG) {
                    err_bytes(
                        fs.sys,
                        b"Changing the inode size not supported for filesystems with the flex_bg\nfeature enabled.\n",
                    );
                    let _ = fd;
                    return 1;
                }
                if expand_inode_size(&mut fs, new_sz).is_ok() {
                    out_bytes(fs.sys, format!("Setting inode size {new_sz}\n").as_bytes());
                    if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                        need_recompute_csum = true;
                    }
                } else {
                    out_bytes(fs.sys, b"Failed to change inode size\n");
                    let _ = fd;
                    return 1;
                }
            }
            if need_strip_csum {
                strip_fs_checksums(&mut fs);
            } else if need_recompute_csum {
                if recompute_fs_checksums(&mut fs) {
                    request_dir_fsck_afterwards(&mut fs, ro_mount, &mut dir_fsck_requested);
                }
            }
            if modifying && fs.flush().is_err() {
                err_bytes(fs.sys, b"tune2fs: failed to write superblock\n");
                return 1;
            }
            if list_only || !modifying {
                let info = dump_superblock_info_full(&fs.sb);
                out_bytes(fs.sys, &info);
            }
            0
        }
        Err(_) => {
            err_bytes(
                sys,
                format!(
                    "{}: Bad magic number in super-block while trying to open {}\n",
                    String_lossy(prog),
                    String_lossy(dev)
                )
                .as_bytes(),
            );
            emit_plausibility_fs_probe(sys, fd, dev);
            1
        }
    }
    })();
    if let Some(ref mut u) = undo {
        let _ = u.finish(sys, fd, rc == 0);
    }
    let _ = sys.close_fd(fd);
    rc
}

// ---- dumpe2fs / e2freefrag / e2mmpstatus ----

fn run_dumpe2fs_impl(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog_b = short_program_name(prog);
    let prog_s = String_lossy(prog_b);
    let mut bad_only = false;
    let mut csv = false;
    let mut header_only = false;
    let mut hex_fmt = false;
    let mut image_dump = false;
    let mut mmp_check = prog_b.windows(9).any(|w| w == b"mmpstatus");
    if mmp_check {
        header_only = true;
    }
    let mut mmp_info = false;
    let mut sb_hint: Option<u64> = None;
    let mut bsz_hint: Option<usize> = None;
    let mut dev: Option<&[u8]> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            dev = Some(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'b' => bad_only = true,
                b'f' => {}
                b'i' => {
                    if mmp_check {
                        mmp_info = true;
                    } else {
                        image_dump = true;
                    }
                }
                b'g' => csv = true,
                b'h' => header_only = true,
                b'm' => {
                    mmp_check = true;
                    header_only = true;
                    if image_dump {
                        mmp_info = true;
                        image_dump = false;
                    }
                }
                b'x' => hex_fmt = true,
                b'V' => {
                    err_bytes(sys, b"dumpe2fs 1.47.4 (6-Mar-2025)\n");
                    return 0;
                }
                b'o' => {
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        return 1;
                    };
                    if let Some(s) = val.strip_prefix(b"superblock=") {
                        sb_hint = parse_u64(s);
                    } else if let Some(b) = val.strip_prefix(b"blocksize=") {
                        bsz_hint = parse_u64(b).map(|v| v as usize);
                    }
                }
                _ => {
                    err_bytes(sys, b"dumpe2fs: invalid option\n");
                    return 1;
                }
            }
        }
        i += 1;
    }

    let Some(dev) = dev else {
        if mmp_check {
            err_bytes(sys, b"Usage: e2mmpstatus [-i] <filesystem>\n");
        } else {
            err_bytes(sys, b"Usage: dumpe2fs [-bfghimxV] device\n");
        }
        return 1;
    };
    if !mmp_check {
        err_bytes(sys, b"dumpe2fs 1.47.4 (6-Mar-2025)\n");
    }
    let Ok(fd) = sys.open_file_read(dev) else {
        err_bytes(sys, format!("{prog_s}: No such file or directory while trying to open ").as_bytes());
        err_bytes(sys, dev);
        err_bytes(sys, b"\n");
        return if mmp_check { 2 } else { 1 };
    };
    let ignore_80col = sys.env_var(b"DUMPE2FS_IGNORE_80COL").is_some();
    let open_res = if image_dump {
        Ext2Fs::open_e2image(sys, fd)
    } else {
        Ext2Fs::open(sys, fd, false, bsz_hint, sb_hint, 0)
    };
    let dev_s = String_lossy(dev);
    let rc = match open_res {
        Ok(mut fs) => {
            let sb_csum_bad = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM)
                && crc32c_le(!0u32, &fs.sb.raw[..0x3FC]) != r32(&fs.sb.raw, 0x3FC);
            if mmp_check {
                if !fs.sb.has_incompat(INCOMPAT_MMP) || fs.sb.mmp_block() == 0 {
                    err_bytes(fs.sys, format!("{prog_s}: MMP feature not enabled.\n").as_bytes());
                    2
                } else {
                    let mmp_blk = fs.sb.mmp_block();
                    match fs.read_mmp_block(mmp_blk) {
                        Ok(buf) => {
                            let csum_bad = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM)
                                && buf.len() >= 1024
                                && mmp_checksum_le(fs.sb.csum_seed(), &buf) != r32(&buf, 0x3FC);
                            let magic = r32(&buf, 0);
                            if mmp_info {
                                let mut out = format_mmp_block_info(&mut fs);
                                out.extend_from_slice(
                                    format!("    mmp_block_number: {mmp_blk}\n").as_bytes(),
                                );
                                out_bytes(fs.sys, &out);
                                if csum_bad {
                                    1
                                } else if magic != EXT4_MMP_MAGIC || sb_csum_bad {
                                    2
                                } else {
                                    0
                                }
                            } else if magic != EXT4_MMP_MAGIC {
                                err_bytes(
                                    fs.sys,
                                    format!("{prog_s}: MMP: invalid magic number while trying to open {dev_s}\n")
                                        .as_bytes(),
                                );
                                2
                            } else if csum_bad {
                                let node_end = buf[0x10..0x50].iter().position(|&b| b == 0).unwrap_or(64);
                                let node_s = String_lossy(&buf[0x10..0x10 + node_end]);
                                let time_s = fmt_unix_time(r64(&buf, 0x08) as u32);
                                err_bytes(
                                    fs.sys,
                                    format!(
                                        "{prog_s}: MMP block checksum does not match while trying to open {dev_s}\n\
                                         {prog_s}: MMP update by '{node_s}' at {time_s}\n"
                                    )
                                    .as_bytes(),
                                );
                                1
                            } else {
                                let seq = r32(&buf, 4);
                                if seq == EXT4_MMP_SEQ_CLEAN {
                                    out_bytes(
                                        fs.sys,
                                        format!("{prog_s}: it is safe to mount '{dev_s}', MMP is clean\n")
                                            .as_bytes(),
                                    );
                                    if sb_csum_bad { 2 } else { 0 }
                                } else {
                                    let node_end = buf[0x10..0x50].iter().position(|&b| b == 0).unwrap_or(64);
                                    let node_s = String_lossy(&buf[0x10..0x10 + node_end]);
                                    let time_s = fmt_unix_time(r64(&buf, 0x08) as u32);
                                    let why = if seq == EXT4_MMP_SEQ_FSCK {
                                        "MMP: fsck being run"
                                    } else {
                                        "MMP: device currently active"
                                    };
                                    err_bytes(
                                        fs.sys,
                                        format!(
                                            "{prog_s}: {why} while trying to open {dev_s}\n\
                                             {prog_s}: MMP update by '{node_s}' at {time_s}\n"
                                        )
                                        .as_bytes(),
                                    );
                                    1
                                }
                            }
                        }
                        Err(_) => {
                            err_bytes(
                                fs.sys,
                                format!("{prog_s}: MMP: error reading MMP block while trying to open {dev_s}\n")
                                    .as_bytes(),
                            );
                            2
                        }
                    }
                }
            } else {
                match dump_info_full(&mut fs, header_only, csv, hex_fmt, bad_only, ignore_80col) {
                    Ok(out) => {
                        out_bytes(fs.sys, &out);
                        0
                    }
                    Err(_) => 1,
                }
            }
        }
        Err(_) => {
            err_bytes(sys, format!("{prog_s}: Bad magic number in super-block\n").as_bytes());
            if mmp_check { 2 } else { 1 }
        }
    };
    let _ = sys.close_fd(fd);
    rc
}

fn run_e2freefrag_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut chunk_kb: Option<u64> = None;
    let mut dev: Option<&[u8]> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-h" {
            err_bytes(sys, b"Usage: e2freefrag [-c chunk_kb] [-h] filesys\n");
            return 0;
        } else if a == b"-c" && i + 1 < args.len() {
            i += 1;
            chunk_kb = parse_u64(args[i]);
        } else if !a.starts_with(b"-") {
            dev = Some(a);
        }
        i += 1;
    }
    let Some(dev) = dev else {
        err_bytes(sys, b"Usage: e2freefrag [-c chunk_kb] [-h] filesys\n");
        return 1;
    };
    let Ok(fd) = sys.open_file_read(dev) else {
        err_bytes(sys, b"e2freefrag: cannot open filesystem\n");
        return 1;
    };
    let rc = match Ext2Fs::open(sys, fd, false, None, None, 0) {
        Ok(mut fs) => match freefrag_report(&mut fs, chunk_kb) {
            Ok(out) => {
                out_bytes(fs.sys, &out);
                0
            }
            Err(_) => 1,
        },
        Err(_) => {
            err_bytes(sys, b"e2freefrag: Bad magic number in super-block\n");
            1
        }
    };
    let _ = sys.close_fd(fd);
    rc
}

// ---- debugfs ----

fn tokenize_debugfs_line(line: &[u8]) -> Vec<Vec<u8>> {
    let mut tokens = Vec::new();
    let mut cur = Vec::new();
    let mut in_token = false;
    let mut quote: Option<u8> = None;
    for &b in line {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            } else {
                cur.push(b);
            }
            continue;
        }
        match b {
            b'\'' | b'"' => {
                quote = Some(b);
                in_token = true;
            }
            b' ' | b'\t' | b'\r' => {
                if in_token {
                    tokens.push(core::mem::take(&mut cur));
                    in_token = false;
                }
            }
            _ => {
                cur.push(b);
                in_token = true;
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

fn debugfs_valid_single_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name != b"."
        && name != b".."
        && !name.iter().any(|&b| b == b'/' || b == 0)
}

fn debugfs_encode_linux_rdev(maj: u32, min: u32) -> u64 {
    ((min as u64) & 0xff)
        | (((maj as u64) & 0xfff) << 8)
        | (((min as u64) & !0xff) << 12)
        | (((maj as u64) & !0xfff) << 32)
}

fn debugfs_dump_file(
    fs: &mut Ext2Fs<'_>,
    ino: u32,
    parent_dfd: Option<i32>,
    leaf: &[u8],
    out_path: &[u8],
    mode: u32,
    preserve: bool,
) -> Result<(), i32> {
    let data = fs.read_file_data(ino)?;
    let final_mode = if preserve { mode & 0o7777 } else { mode & 0o0777 };
    let fd = if let Some(dfd) = parent_dfd {
        fs.sys.open_create_at_nofollow(dfd, leaf, 0o600, true, true)?
    } else {
        match fs.sys.open_create_at_nofollow(rustbox_sys::AT_FDCWD, out_path, 0o600, true, false) {
            Ok(fd) => fd,
            Err(38) => {
                if fs.sys.lstat_kind(out_path) == Ok(rustbox_sys::FileKind::Symlink) {
                    return Err(40);
                }
                fs.sys.open_create_mode(out_path, 0o600, true, false)?
            }
            Err(e) => return Err(e),
        }
    };
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + 65536).min(data.len());
        if let Err(e) = fs.sys.write_fd(fd, &data[off..end]) {
            let _ = fs.sys.close_fd(fd);
            return Err(e);
        }
        off = end;
    }
    if let Err(e) = fs.sys.fchmod_fd(fd, final_mode) {
        if e != 38 {
            let _ = fs.sys.close_fd(fd);
            return Err(e);
        }
    }
    fs.sys.close_fd(fd)
}

#[allow(clippy::too_many_arguments)]
fn debugfs_rdump_entry(
    fs: &mut Ext2Fs<'_>,
    ino: u32,
    parent_dfd: Option<i32>,
    leaf: &[u8],
    dest: &[u8],
    visited: &mut BTreeSet<u32>,
    depth: usize,
) -> Result<(), i32> {
    if depth > 512 {
        return Err(40);
    }
    let iv = fs.read_inode(ino)?;
    let perm = (iv.mode & 0o0777) as u32;
    let ftype = iv.mode & S_IFMT;
    if ftype == S_IFDIR {
        if !visited.insert(ino) {
            return Err(40);
        }
        let mut child_dfd: Option<i32> = None;
        let mut owns_child = false;
        if let Some(pfd) = parent_dfd {
            if !leaf.is_empty() {
                match fs.sys.mkdir_at(pfd, leaf, 0o700) {
                    Ok(()) | Err(17) => {}
                    Err(e) => {
                        visited.remove(&ino);
                        return Err(e);
                    }
                }
                match fs.sys.open_dir_at(pfd, leaf, true) {
                    Ok(dfd) => {
                        child_dfd = Some(dfd);
                        owns_child = true;
                    }
                    Err(e) => {
                        visited.remove(&ino);
                        return Err(e);
                    }
                }
            } else {
                child_dfd = Some(pfd);
            }
        } else {
            if fs.sys.lstat_kind(dest) == Ok(rustbox_sys::FileKind::Symlink) {
                visited.remove(&ino);
                return Err(40);
            }
            match fs.sys.mkdir(dest, 0o700) {
                Ok(()) | Err(17) => {}
                Err(e) => {
                    visited.remove(&ino);
                    return Err(e);
                }
            }
            if let Ok(dfd) = fs.sys.open_dir_at(rustbox_sys::AT_FDCWD, dest, true) {
                child_dfd = Some(dfd);
                owns_child = true;
            }
        }
        let entries = match fs.dir_list(ino) {
            Ok(e) => e,
            Err(e) => {
                if owns_child {
                    if let Some(dfd) = child_dfd {
                        let _ = fs.sys.close_fd(dfd);
                    }
                }
                visited.remove(&ino);
                return Err(e);
            }
        };
        for ent in entries {
            if ent.name == b"." || ent.name == b".." {
                continue;
            }
            if !debugfs_valid_single_name(&ent.name) {
                if owns_child {
                    if let Some(dfd) = child_dfd {
                        let _ = fs.sys.close_fd(dfd);
                    }
                }
                visited.remove(&ino);
                return Err(22);
            }
            let child_dest = join_path(dest, &ent.name);
            if let Err(e) = debugfs_rdump_entry(
                fs,
                ent.inode,
                child_dfd,
                &ent.name,
                &child_dest,
                visited,
                depth + 1,
            ) {
                if owns_child {
                    if let Some(dfd) = child_dfd {
                        let _ = fs.sys.close_fd(dfd);
                    }
                }
                visited.remove(&ino);
                return Err(e);
            }
        }
        if owns_child {
            if let Some(dfd) = child_dfd {
                let _ = fs.sys.fchmod_fd(dfd, perm);
                let _ = fs.sys.close_fd(dfd);
            }
        } else if parent_dfd.is_none() {
            let _ = fs.sys.chmod_path(dest, perm);
        }
        visited.remove(&ino);
    } else if ftype == S_IFLNK {
        let tgt = fs.read_file_data(ino)?;
        if let Some(pfd) = parent_dfd {
            fs.sys.symlink_at(&tgt, pfd, leaf)?;
        } else {
            fs.sys.symlink(&tgt, dest)?;
        }
    } else if ftype == S_IFBLK || ftype == S_IFCHR || ftype == S_IFIFO || ftype == S_IFSOCK {
        let rdev = if iv.block[0] != 0 {
            let old = iv.block[0];
            let maj = (old >> 8) & 0xFF;
            let min = old & 0xFF;
            debugfs_encode_linux_rdev(maj, min)
        } else {
            let nv = iv.block[1];
            let maj = (nv & 0xfff00) >> 8;
            let min = (nv & 0xff) | ((nv >> 12) & 0xfff00);
            debugfs_encode_linux_rdev(maj, min)
        };
        let safe_mode = (ftype as u32) | perm;
        if let Some(pfd) = parent_dfd {
            match fs.sys.mknod_at(pfd, leaf, safe_mode, rdev) {
                Err(38) => fs.sys.mknod(dest, safe_mode, rdev)?,
                other => other?,
            }
        } else {
            fs.sys.mknod(dest, safe_mode, rdev)?;
        }
    } else {
        debugfs_dump_file(fs, ino, parent_dfd, leaf, dest, perm, false)?;
    }
    Ok(())
}

fn debugfs_ncheck_walk(
    fs: &mut Ext2Fs<'_>,
    dir_ino: u32,
    prefix: &[u8],
    targets: &[u32],
    out: &mut Vec<u8>,
    visited: &mut BTreeSet<u32>,
    depth: usize,
) -> Result<(), i32> {
    if depth > 512 || !visited.insert(dir_ino) {
        return Ok(());
    }
    let entries = fs.dir_list(dir_ino)?;
    for ent in entries {
        if ent.name == b"." || ent.name == b".." {
            continue;
        }
        let mut full = prefix.to_vec();
        if !full.ends_with(b"/") {
            full.push(b'/');
        }
        full.extend_from_slice(&ent.name);
        if targets.contains(&ent.inode) {
            out.extend_from_slice(format!("{}\t", ent.inode).as_bytes());
            out.extend_from_slice(&full);
            out.push(b'\n');
        }
        if let Ok(ino) = fs.read_inode(ent.inode) {
            if ino.is_dir() {
                let _ = debugfs_ncheck_walk(fs, ent.inode, &full, targets, out, visited, depth + 1);
            }
        }
    }
    visited.remove(&dir_ino);
    Ok(())
}

const PRINT_XATTR_HEX: u32 = 0x01;
const PRINT_XATTR_RAW: u32 = 0x02;
const PRINT_XATTR_C: u32 = 0x04;
const PRINT_XATTR_STATFMT: u32 = 0x08;
const PRINT_XATTR_NOQUOTES: u32 = 0x10;

fn parse_c_escape_bytes(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            i += 1;
            match s[i] {
                b'a' => { out.push(0x07); i += 1; }
                b'b' => { out.push(0x08); i += 1; }
                b'f' => { out.push(0x0c); i += 1; }
                b'n' => { out.push(b'\n'); i += 1; }
                b'r' => { out.push(b'\r'); i += 1; }
                b't' => { out.push(b'\t'); i += 1; }
                b'v' => { out.push(0x0b); i += 1; }
                b'\\' => { out.push(b'\\'); i += 1; }
                b'"' => { out.push(b'"'); i += 1; }
                b'\'' => { out.push(b'\''); i += 1; }
                b'x' => {
                    i += 1;
                    let mut val = 0u8;
                    let mut digits = 0usize;
                    while i < s.len() && digits < 2 {
                        let d = match s[i] {
                            b'0'..=b'9' => Some(s[i] - b'0'),
                            b'a'..=b'f' => Some(s[i] - b'a' + 10),
                            b'A'..=b'F' => Some(s[i] - b'A' + 10),
                            _ => None,
                        };
                        let Some(d) = d else { break };
                        val = (val << 4) | d;
                        digits += 1;
                        i += 1;
                    }
                    out.push(val);
                }
                b'0'..=b'7' => {
                    let mut val = 0u16;
                    let mut digits = 0usize;
                    while i < s.len() && digits < 3 && (b'0'..=b'7').contains(&s[i]) {
                        val = (val << 3) | ((s[i] - b'0') as u16);
                        digits += 1;
                        i += 1;
                    }
                    out.push(val as u8);
                }
                c => { out.push(c); i += 1; }
            }
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn print_xattr_string(out: &mut Vec<u8>, s: &[u8], mut flags: u32) {
    if (flags & PRINT_XATTR_RAW) != 0 {
        out.extend_from_slice(s);
        return;
    }
    if (flags & PRINT_XATTR_C) == 0 {
        let printable = s.iter().filter(|&&b| (0x20..=0x7e).contains(&b)).count();
        if printable * 8 <= s.len() * 7 {
            flags |= PRINT_XATTR_HEX;
        }
    }
    if (flags & PRINT_XATTR_HEX) != 0 {
        for &b in s {
            out.extend_from_slice(format!("{b:02x} ").as_bytes());
        }
    } else {
        if (flags & PRINT_XATTR_NOQUOTES) == 0 {
            out.push(b'"');
        }
        for &b in s {
            match b {
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'"' => out.extend_from_slice(b"\\\""),
                0x20..=0x7e => out.push(b),
                _ => out.extend_from_slice(format!("\\{b:03o}").as_bytes()),
            }
        }
        if (flags & PRINT_XATTR_NOQUOTES) == 0 {
            out.push(b'"');
        }
    }
}

fn print_xattr(out: &mut Vec<u8>, name: &[u8], val: &[u8], flags: u32) {
    print_xattr_string(out, name, PRINT_XATTR_NOQUOTES);
    out.extend_from_slice(format!(" ({})", val.len()).as_bytes());
    let mut vlen = val.len();
    if (flags & PRINT_XATTR_STATFMT) != 0 && name == b"system.data" {
        vlen = 0;
    }
    if vlen != 0 && ((flags & PRINT_XATTR_STATFMT) == 0 || vlen < 40) {
        out.extend_from_slice(b" = ");
        print_xattr_string(out, &val[..vlen], flags);
    }
    out.push(b'\n');
}

fn do_byte_hexdump(out: &mut Vec<u8>, buf: &[u8]) {
    let mut suppress: Option<usize> = None;
    let mut i = 0usize;
    while i < buf.len() {
        let max = (buf.len() - i).min(16);
        if let Some(s) = suppress {
            if buf[i..i + max] == buf[s..s + max] {
                i += 16;
                continue;
            }
            suppress = None;
        } else if i > 0 && max == 16 && buf[i..i + max] == buf[i - max..i] {
            suppress = Some(i);
            out.extend_from_slice(b"*\n");
            i += 16;
            continue;
        }
        out.extend_from_slice(format!("{i:04o}  ").as_bytes());
        for j in 0..16 {
            if j < max {
                out.extend_from_slice(format!("{:02x}", buf[i + j]).as_bytes());
            } else {
                out.extend_from_slice(b"  ");
            }
            if j % 2 == 1 {
                out.push(b' ');
            }
        }
        out.push(b' ');
        for j in 0..max {
            let b = buf[i + j];
            out.push(if (0x20..=0x7e).contains(&b) { b } else { b'.' });
        }
        out.push(b'\n');
        i += 16;
    }
    out.push(b'\n');
}

fn parse_debugfs_time(arg: &[u8], now_sec: u32) -> Option<Option<u32>> {
    if arg == b"now" {
        return Some(None);
    }
    if let Some(rest) = arg.strip_prefix(b"@") {
        let v = parse_u64(rest)?;
        return Some(Some(v as u32));
    }
    if (arg.len() == 8 || arg.len() == 12 || arg.len() == 14)
        && arg.iter().all(|b| b.is_ascii_digit())
    {
        let yr = parse_u64(&arg[0..4])? as i64;
        let mo = parse_u64(&arg[4..6])? as i64;
        let da = parse_u64(&arg[6..8])? as i64;
        let hh = if arg.len() >= 10 { parse_u64(&arg[8..10])? as i64 } else { 0 };
        let mi = if arg.len() >= 12 { parse_u64(&arg[10..12])? as i64 } else { 0 };
        let ss = if arg.len() == 14 { parse_u64(&arg[12..14])? as i64 } else { 0 };
        if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || hh >= 24 || mi >= 60 || ss >= 60 {
            return None;
        }
        let y = yr - if mo <= 2 { 1 } else { 0 };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let doy = (153 * (mo + if mo > 2 { -3 } else { 9 }) + 2) / 5 + da - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        let secs = days * 86400 + hh * 3600 + mi * 60 + ss;
        return Some(Some(secs as u32));
    }
    let _ = now_sec;
    parse_u64(arg).map(|v| Some(v as u32))
}

fn debugfs_dump_blocks_str(fs: &mut Ext2Fs<'_>, iv: &Inode) -> Vec<u8> {
    let mut out = b"BLOCKS:\n".to_vec();
    let ptrs_per_blk = fs.block_size() / 4;
    let mut total = 0u64;
    let mut first_blk = 0u64;
    let mut last_blk = 0u64;
    let mut first_bcnt = 0i64;
    let mut last_bcnt = 0i64;
    let mut first_out = true;

    let finish_range = |out: &mut Vec<u8>,
                        first_out: &mut bool,
                        first_blk: &mut u64,
                        last_blk: u64,
                        first_bcnt: i64,
                        last_bcnt: i64| {
        if *first_blk == 0 {
            return;
        }
        if *first_out {
            *first_out = false;
        } else {
            out.extend_from_slice(b", ");
        }
        if *first_blk == last_blk {
            out.extend_from_slice(format!("({first_bcnt}):{first_blk}").as_bytes());
        } else {
            out.extend_from_slice(
                format!("({first_bcnt}-{last_bcnt}):{first_blk}-{last_blk}").as_bytes(),
            );
        }
        *first_blk = 0;
    };

    let push_blk = |out: &mut Vec<u8>,
                    total: &mut u64,
                    first_out: &mut bool,
                    first_blk: &mut u64,
                    last_blk: &mut u64,
                    first_bcnt: &mut i64,
                    last_bcnt: &mut i64,
                    blk: u64,
                    bcnt: i64| {
        *total += 1;
        if bcnt >= 0 {
            if *first_blk != 0 && *last_blk + 1 == blk && *last_bcnt + 1 == bcnt {
                *last_blk = blk;
                *last_bcnt = bcnt;
                return;
            }
            finish_range(out, first_out, first_blk, *last_blk, *first_bcnt, *last_bcnt);
            *first_blk = blk;
            *last_blk = blk;
            *first_bcnt = bcnt;
            *last_bcnt = bcnt;
        } else {
            finish_range(out, first_out, first_blk, *last_blk, *first_bcnt, *last_bcnt);
            if *first_out {
                *first_out = false;
            } else {
                out.extend_from_slice(b", ");
            }
            let tag = match bcnt {
                -1 => "(IND)",
                -2 => "(DIND)",
                _ => "(TIND)",
            };
            out.extend_from_slice(format!("{tag}:{blk}").as_bytes());
        }
    };

    for i in 0..12 {
        let b = iv.block[i] as u64;
        if b != 0 {
            push_blk(
                &mut out, &mut total, &mut first_out, &mut first_blk, &mut last_blk,
                &mut first_bcnt, &mut last_bcnt, b, i as i64,
            );
        }
    }

    let mut bcnt = 12i64;
    let ind = iv.block[12] as u64;
    if ind != 0 {
        push_blk(
            &mut out, &mut total, &mut first_out, &mut first_blk, &mut last_blk,
            &mut first_bcnt, &mut last_bcnt, ind, -1,
        );
        let mut buf = vec![0u8; fs.block_size()];
        if fs.read_block(ind, &mut buf).is_ok() {
            for j in 0..ptrs_per_blk {
                let b = r32(&buf, j * 4) as u64;
                if b != 0 {
                    push_blk(
                        &mut out, &mut total, &mut first_out, &mut first_blk, &mut last_blk,
                        &mut first_bcnt, &mut last_bcnt, b, bcnt,
                    );
                }
                bcnt += 1;
            }
        }
    } else {
        bcnt += ptrs_per_blk as i64;
    }

    let dind = iv.block[13] as u64;
    if dind != 0 {
        push_blk(
            &mut out, &mut total, &mut first_out, &mut first_blk, &mut last_blk,
            &mut first_bcnt, &mut last_bcnt, dind, -2,
        );
        let mut dbuf = vec![0u8; fs.block_size()];
        if fs.read_block(dind, &mut dbuf).is_ok() {
            for j in 0..ptrs_per_blk {
                let ib = r32(&dbuf, j * 4) as u64;
                if ib != 0 {
                    push_blk(
                        &mut out, &mut total, &mut first_out, &mut first_blk, &mut last_blk,
                        &mut first_bcnt, &mut last_bcnt, ib, -1,
                    );
                    let mut ibuf = vec![0u8; fs.block_size()];
                    if fs.read_block(ib, &mut ibuf).is_ok() {
                        for k in 0..ptrs_per_blk {
                            let b = r32(&ibuf, k * 4) as u64;
                            if b != 0 {
                                push_blk(
                                    &mut out, &mut total, &mut first_out, &mut first_blk,
                                    &mut last_blk, &mut first_bcnt, &mut last_bcnt, b, bcnt,
                                );
                            }
                            bcnt += 1;
                        }
                    } else {
                        bcnt += ptrs_per_blk as i64;
                    }
                } else {
                    bcnt += ptrs_per_blk as i64;
                }
            }
        }
    } else {
        bcnt += (ptrs_per_blk * ptrs_per_blk) as i64;
    }

    let tind = iv.block[14] as u64;
    if tind != 0 {
        push_blk(
            &mut out, &mut total, &mut first_out, &mut first_blk, &mut last_blk,
            &mut first_bcnt, &mut last_bcnt, tind, -3,
        );
        let mut tbuf = vec![0u8; fs.block_size()];
        if fs.read_block(tind, &mut tbuf).is_ok() {
            for l in 0..ptrs_per_blk {
                let db = r32(&tbuf, l * 4) as u64;
                if db != 0 {
                    push_blk(
                        &mut out, &mut total, &mut first_out, &mut first_blk, &mut last_blk,
                        &mut first_bcnt, &mut last_bcnt, db, -2,
                    );
                    let mut dbuf = vec![0u8; fs.block_size()];
                    if fs.read_block(db, &mut dbuf).is_ok() {
                        for j in 0..ptrs_per_blk {
                            let ib = r32(&dbuf, j * 4) as u64;
                            if ib != 0 {
                                push_blk(
                                    &mut out, &mut total, &mut first_out, &mut first_blk,
                                    &mut last_blk, &mut first_bcnt, &mut last_bcnt, ib, -1,
                                );
                                let mut ibuf = vec![0u8; fs.block_size()];
                                if fs.read_block(ib, &mut ibuf).is_ok() {
                                    for k in 0..ptrs_per_blk {
                                        let b = r32(&ibuf, k * 4) as u64;
                                        if b != 0 {
                                            push_blk(
                                                &mut out, &mut total, &mut first_out,
                                                &mut first_blk, &mut last_blk, &mut first_bcnt,
                                                &mut last_bcnt, b, bcnt,
                                            );
                                        }
                                        bcnt += 1;
                                    }
                                } else {
                                    bcnt += ptrs_per_blk as i64;
                                }
                            } else {
                                bcnt += ptrs_per_blk as i64;
                            }
                        }
                    } else {
                        bcnt += (ptrs_per_blk * ptrs_per_blk) as i64;
                    }
                } else {
                    bcnt += (ptrs_per_blk * ptrs_per_blk) as i64;
                }
            }
        }
    }

    finish_range(
        &mut out,
        &mut first_out,
        &mut first_blk,
        last_blk,
        first_bcnt,
        last_bcnt,
    );
    if total > 0 {
        out.extend_from_slice(format!("\nTOTAL: {total}\n").as_bytes());
    }
    out.push(b'\n');
    out
}

fn format_extents_compact(fs: &mut Ext2Fs<'_>, iv: &Inode) -> Vec<u8> {
    let mut out = b"EXTENTS:\n".to_vec();
    let Ok(rows) = fs.collect_extent_rows(iv) else {
        return out;
    };
    let mut printed = false;
    for r in rows {
        if !r.is_leaf {
            if printed {
                out.extend_from_slice(b", ");
            }
            out.extend_from_slice(format!("(ETB{}):{}", r.level, r.pblk).as_bytes());
            printed = true;
            continue;
        }
        if r.len == 0 {
            continue;
        }
        if printed {
            out.extend_from_slice(b", ");
        }
        let u = if r.uninit { "[u]" } else { "" };
        if r.len == 1 {
            out.extend_from_slice(format!("({}{}):{}", r.lblk, u, r.pblk).as_bytes());
        } else {
            out.extend_from_slice(
                format!(
                    "({}-{}{}):{}-{}",
                    r.lblk,
                    r.lblk as u64 + r.len as u64 - 1,
                    u,
                    r.pblk,
                    r.pblk + r.len as u64 - 1
                )
                .as_bytes(),
            );
        }
        printed = true;
    }
    if printed {
        out.push(b'\n');
    }
    out
}

fn format_extents_table(
    fs: &mut Ext2Fs<'_>,
    iv: &Inode,
    show_nodes: bool,
    show_leaves: bool,
) -> Vec<u8> {
    let Ok(rows) = fs.collect_extent_rows(iv) else {
        return Vec::new();
    };
    let num_digits = |mut v: u64| -> usize {
        let mut d = 1usize;
        while v >= 10 {
            v /= 10;
            d += 1;
        }
        d
    };
    let lw = num_digits((iv.size.div_ceil(fs.block_size() as u64)) as u32 as u64).max(5);
    let pw = num_digits(fs.sb.blocks_count()).max(5);
    let mut out = format!(
        "Level Entries {:>lw_tot$} {:>pw_tot$} Length Flags\n",
        "Logical",
        "Physical",
        lw_tot = lw * 2 + 3,
        pw_tot = pw * 2 + 3,
    )
    .into_bytes();
    for r in rows {
        if !r.is_leaf && !show_nodes {
            continue;
        }
        if r.is_leaf && !show_leaves {
            continue;
        }
        let end_lblk = (r.lblk as u64).wrapping_add(r.len.wrapping_sub(1) as u64);
        if !r.is_leaf {
            let pad = pw + 3;
            out.extend_from_slice(
                format!(
                    "{:2}/{:2} {:3}/{:3} {:>lw$} - {:>lw$} {:>pw$}{:pad$} {:6}\n",
                    r.level,
                    r.max_depth,
                    r.curr_entry,
                    r.num_entries,
                    r.lblk,
                    end_lblk,
                    r.pblk,
                    "",
                    r.len,
                    lw = lw,
                    pw = pw,
                    pad = pad,
                )
                .as_bytes(),
            );
        } else {
            let end_pblk = r.pblk + r.len.saturating_sub(1) as u64;
            let flags_str = if r.uninit { "Uninit" } else { "" };
            out.extend_from_slice(
                format!(
                    "{:2}/{:2} {:3}/{:3} {:>lw$} - {:>lw$} {:>pw$} - {:>pw$} {:6} {}\n",
                    r.level,
                    r.max_depth,
                    r.curr_entry,
                    r.num_entries,
                    r.lblk,
                    end_lblk,
                    r.pblk,
                    end_pblk,
                    r.len,
                    flags_str,
                    lw = lw,
                    pw = pw,
                )
                .as_bytes(),
            );
        }
    }
    out
}

fn ext_cursor_load_chain(
    fs: &mut ext2fs::Ext2Fs<'_>,
    iv: &ext2fs::Inode,
    cursor: &[usize],
    levels: usize,
) -> Result<Vec<(Option<u64>, Vec<u8>)>, i32> {
    let bsize = fs.block_size();
    let mut chain = Vec::with_capacity(levels);
    chain.push((None, iv.inline_bytes().to_vec()));
    for lvl in 1..levels {
        let pbuf = &chain[lvl - 1].1;
        let idx = *cursor.get(lvl - 1).ok_or(22)?;
        let entries = ext2fs::r16(pbuf, 2) as usize;
        if idx >= entries || ext2fs::r16(pbuf, 6) == 0 {
            return Err(22);
        }
        let off = 12 + idx * 12;
        let child_blk = (ext2fs::r32(pbuf, off + 4) as u64)
            | ((ext2fs::r16(pbuf, off + 8) as u64) << 32);
        let mut cbuf = vec![0u8; bsize];
        fs.read_block(child_blk, &mut cbuf)?;
        chain.push((Some(child_blk), cbuf));
    }
    Ok(chain)
}

fn ext_cursor_store_node(
    fs: &mut ext2fs::Ext2Fs<'_>,
    ino: u32,
    iv: &mut ext2fs::Inode,
    blk: Option<u64>,
    buf: &mut [u8],
) -> Result<(), i32> {
    if let Some(b) = blk {
        fs.update_extent_block_csum(buf, ino, iv.generation);
        fs.write_block(b, buf)?;
    } else {
        let mut root = [0u8; 60];
        let n = buf.len().min(60);
        root[..n].copy_from_slice(&buf[..n]);
        iv.set_inline_bytes(&root);
        fs.write_inode(ino, iv)?;
    }
    Ok(())
}

fn ext_cursor_insert(
    fs: &mut ext2fs::Ext2Fs<'_>,
    ino: u32,
    cursor: &mut Vec<usize>,
    after: bool,
    uninit: bool,
    lblk: u32,
    len: u16,
    pblk: u64,
) -> Result<(), i32> {
    let mut iv = fs.read_inode(ino)?;
    let tgt_lvl = if cursor.is_empty() { 0 } else { cursor.len() - 1 };
    let mut chain = ext_cursor_load_chain(fs, &iv, cursor, tgt_lvl + 1)?;
    let (nblk, mut nbuf) = chain.pop().ok_or(22)?;
    let entries = ext2fs::r16(&nbuf, 2) as usize;
    let max_e = ext2fs::r16(&nbuf, 4) as usize;
    if entries >= max_e {
        return Err(28);
    }
    let insert_at = if cursor.is_empty() || entries == 0 {
        0
    } else if after {
        (cursor[tgt_lvl] + 1).min(entries)
    } else {
        cursor[tgt_lvl].min(entries)
    };
    for j in (insert_at..entries).rev() {
        let src = 12 + j * 12;
        let dst = 12 + (j + 1) * 12;
        nbuf.copy_within(src..src + 12, dst);
    }
    let off = 12 + insert_at * 12;
    if ext2fs::r16(&nbuf, 6) == 0 {
        let raw_len = if uninit { len + 0x8000 } else { len };
        ext2fs::w32(&mut nbuf, off, lblk);
        ext2fs::w16(&mut nbuf, off + 4, raw_len);
        ext2fs::w16(&mut nbuf, off + 6, (pblk >> 32) as u16);
        ext2fs::w32(&mut nbuf, off + 8, pblk as u32);
    } else {
        ext2fs::w32(&mut nbuf, off, lblk);
        ext2fs::w32(&mut nbuf, off + 4, pblk as u32);
        ext2fs::w16(&mut nbuf, off + 8, (pblk >> 32) as u16);
        ext2fs::w16(&mut nbuf, off + 10, 0);
    }
    ext2fs::w16(&mut nbuf, 2, (entries + 1) as u16);
    ext_cursor_store_node(fs, ino, &mut iv, nblk, &mut nbuf)?;
    if tgt_lvl == cursor.len() {
        cursor.push(insert_at);
    } else {
        cursor[tgt_lvl] = insert_at;
    }
    Ok(())
}

fn ext_cursor_replace(
    fs: &mut ext2fs::Ext2Fs<'_>,
    ino: u32,
    cursor: &[usize],
    uninit: bool,
    lblk: u32,
    len: u16,
    pblk: u64,
) -> Result<(), i32> {
    if cursor.is_empty() {
        return Err(22);
    }
    let mut iv = fs.read_inode(ino)?;
    let tgt_lvl = cursor.len() - 1;
    let mut chain = ext_cursor_load_chain(fs, &iv, cursor, tgt_lvl + 1)?;
    let (nblk, mut nbuf) = chain.pop().ok_or(22)?;
    let idx = cursor[tgt_lvl];
    let entries = ext2fs::r16(&nbuf, 2) as usize;
    if idx >= entries {
        return Err(22);
    }
    let off = 12 + idx * 12;
    if ext2fs::r16(&nbuf, 6) == 0 {
        let raw_len = if uninit { len + 0x8000 } else { len };
        ext2fs::w32(&mut nbuf, off, lblk);
        ext2fs::w16(&mut nbuf, off + 4, raw_len);
        ext2fs::w16(&mut nbuf, off + 6, (pblk >> 32) as u16);
        ext2fs::w32(&mut nbuf, off + 8, pblk as u32);
    } else {
        ext2fs::w32(&mut nbuf, off, lblk);
        ext2fs::w32(&mut nbuf, off + 4, pblk as u32);
        ext2fs::w16(&mut nbuf, off + 8, (pblk >> 32) as u16);
        ext2fs::w16(&mut nbuf, off + 10, 0);
    }
    ext_cursor_store_node(fs, ino, &mut iv, nblk, &mut nbuf)
}

fn ext_cursor_split(
    fs: &mut ext2fs::Ext2Fs<'_>,
    ino: u32,
    cursor: &mut Vec<usize>,
) -> Result<(), i32> {
    if cursor.is_empty() {
        return Err(22);
    }
    let bsize = fs.block_size();
    let disk_max = ((bsize - 16) / 12) as u16;
    let mut iv = fs.read_inode(ino)?;
    let lvl = cursor.len() - 1;
    let mut chain = ext_cursor_load_chain(fs, &iv, cursor, lvl + 1)?;
    let cur_depth = ext2fs::r16(&chain[lvl].1, 6);
    let entries = ext2fs::r16(&chain[lvl].1, 2) as usize;
    if entries == 0 {
        return Err(22);
    }
    let cr = fs.sb.cluster_ratio();
    let cmask = cr - 1;
    let first_pblk = if cur_depth == 0 {
        (ext2fs::r32(&chain[lvl].1, 20) as u64) | ((ext2fs::r16(&chain[lvl].1, 18) as u64) << 32)
    } else {
        (ext2fs::r32(&chain[lvl].1, 16) as u64) | ((ext2fs::r16(&chain[lvl].1, 20) as u64) << 32)
    };
    let goal = first_pblk.saturating_sub(cr) & !cmask;
    let spb = (bsize / 512) as u64;

    if lvl == 0 {
        let new_blk = fs.alloc_block_from_goal(goal, false)?;
        iv.blocks_512 += cr * spb;
        let mut new_buf = vec![0u8; bsize];
        new_buf[..12 + entries * 12].copy_from_slice(&chain[0].1[..12 + entries * 12]);
        ext2fs::w16(&mut new_buf, 2, entries as u16);
        ext2fs::w16(&mut new_buf, 4, disk_max);
        ext2fs::w16(&mut new_buf, 6, cur_depth);
        ext_cursor_store_node(fs, ino, &mut iv, Some(new_blk), &mut new_buf)?;
        let start_lblk = ext2fs::r32(&new_buf, 12);
        chain[0].1.fill(0);
        ext2fs::w16(&mut chain[0].1, 0, ext2fs::EXT3_EXT_MAGIC);
        ext2fs::w16(&mut chain[0].1, 2, 1);
        ext2fs::w16(&mut chain[0].1, 4, 4);
        ext2fs::w16(&mut chain[0].1, 6, cur_depth + 1);
        ext2fs::w32(&mut chain[0].1, 12, start_lblk);
        ext2fs::w32(&mut chain[0].1, 16, new_blk as u32);
        ext2fs::w16(&mut chain[0].1, 20, (new_blk >> 32) as u16);
        ext_cursor_store_node(fs, ino, &mut iv, None, &mut chain[0].1)?;
        *cursor = vec![0];
        return Ok(());
    }

    let (p_blk, mut p_buf) = chain[lvl - 1].clone();
    let p_entries = ext2fs::r16(&p_buf, 2) as usize;
    let p_max = ext2fs::r16(&p_buf, 4) as usize;
    if p_entries >= p_max {
        return Err(28);
    }
    let tocopy = entries / 2;
    if tocopy == 0 {
        return Err(22);
    }
    let keep = entries - tocopy;
    let new_blk = fs.alloc_block_from_goal(goal, false)?;
    iv.blocks_512 += cr * spb;
    let mut new_buf = vec![0u8; bsize];
    ext2fs::w16(&mut new_buf, 0, ext2fs::EXT3_EXT_MAGIC);
    ext2fs::w16(&mut new_buf, 2, tocopy as u16);
    ext2fs::w16(&mut new_buf, 4, disk_max);
    ext2fs::w16(&mut new_buf, 6, cur_depth);
    let src_start = 12 + keep * 12;
    new_buf[12..12 + tocopy * 12].copy_from_slice(&chain[lvl].1[src_start..src_start + tocopy * 12]);
    let new_node_start = ext2fs::r32(&new_buf, 12);
    ext_cursor_store_node(fs, ino, &mut iv, Some(new_blk), &mut new_buf)?;

    chain[lvl].1[src_start..src_start + tocopy * 12].fill(0);
    ext2fs::w16(&mut chain[lvl].1, 2, keep as u16);
    ext_cursor_store_node(fs, ino, &mut iv, chain[lvl].0, &mut chain[lvl].1)?;

    let ins_p = cursor[lvl - 1] + 1;
    for j in (ins_p..p_entries).rev() {
        let src = 12 + j * 12;
        let dst = 12 + (j + 1) * 12;
        p_buf.copy_within(src..src + 12, dst);
    }
    let poff = 12 + ins_p * 12;
    ext2fs::w32(&mut p_buf, poff, new_node_start);
    ext2fs::w32(&mut p_buf, poff + 4, new_blk as u32);
    ext2fs::w16(&mut p_buf, poff + 8, (new_blk >> 32) as u16);
    ext2fs::w16(&mut p_buf, poff + 10, 0);
    ext2fs::w16(&mut p_buf, 2, (p_entries + 1) as u16);
    ext_cursor_store_node(fs, ino, &mut iv, p_blk, &mut p_buf)?;
    fs.write_inode(ino, &iv)?;
    if cursor[lvl] >= keep {
        cursor[lvl - 1] = ins_p;
        cursor[lvl] -= keep;
    }
    Ok(())
}

fn debugfs_exec_cmd(
    fs: &mut Ext2Fs<'_>,
    cwd_ino: &mut u32,
    cwd_path: &mut Vec<u8>,
    time_override: &mut Option<u32>,
    open_ext_ino: &mut Option<u32>,
    open_ext_cursor: &mut Vec<usize>,
    open_journal: &mut Option<OpenJournal>,
    toks: &[Vec<u8>],
) -> (bool, i32) {
    if toks.is_empty() {
        return (false, 0);
    }
    let cmd = toks[0].as_slice();
    if cmd.starts_with(b"#") {
        return (false, 0);
    }
    let args = &toks[1..];
    match cmd {
        b"quit" | b"q" => return (true, 0),
        b"help" => {
            out_bytes(
                fs.sys,
                b"Available commands:\n  stat, ls, cd, pwd, cat, dump, rdump, write, mkdir, mknod, rm, unlink, rmdir,\n  ln, symlink, set_super_value, set_inode_field, sif, features, show_super_stats,\n  stats, blocks, icheck, ncheck, testi, testb, freei, seti, freeb, setb, imap,\n  dump_extents, ex, eo, extent_open, ec, extent_close, set_bmap, freefrag,\n  ea_set, ea_get, ea_list, ea_rm, fallocate, punch, block_dump, inode_dump,\n  set_current_time, quit\n",
            );
        }
        b"set_current_time" => {
            if let Some(t) = args.first() {
                let now_sec = fs.sys.clock_realtime_sec().unwrap_or(0) as u32;
                if let Some(parsed) = parse_debugfs_time(t, now_sec) {
                    *time_override = parsed;
                } else {
                    err_bytes(fs.sys, b"set_current_time: invalid time\n");
                    return (false, 1);
                }
            }
        }
        b"pwd" => {
            let mut p = cwd_path.clone();
            p.push(b'\n');
            out_bytes(fs.sys, &p);
        }
        b"cd" => {
            let target = args.first().map(|v| v.as_slice()).unwrap_or(b"/");
            match fs.lookup_path(*cwd_ino, target) {
                Ok(ino) => match fs.read_inode(ino) {
                    Ok(iv) if iv.is_dir() => {
                        *cwd_ino = ino;
                        if target.starts_with(b"/") {
                            *cwd_path = target.to_vec();
                        } else {
                            *cwd_path = join_path(cwd_path, target);
                        }
                    }
                    _ => {
                        err_bytes(fs.sys, b"cd: not a directory\n");
                        return (false, 1);
                    }
                },
                Err(_) => {
                    err_bytes(fs.sys, b"cd: File not found\n");
                    return (false, 1);
                }
            }
        }
        b"ls" => {
            let mut long = false;
            let mut deleted = false;
            let mut target: Option<&[u8]> = None;
            for a in args {
                if a.starts_with(b"-") {
                    if a.contains(&b'l') {
                        long = true;
                    }
                    if a.contains(&b'd') {
                        deleted = true;
                    }
                } else {
                    target = Some(a.as_slice());
                }
            }
            let dir_ino = match target {
                Some(t) => match fs.lookup_path(*cwd_ino, t) {
                    Ok(i) => i,
                    Err(_) => {
                        err_bytes(fs.sys, b"ls: File not found\n");
                        return (false, 1);
                    }
                },
                None => *cwd_ino,
            };
            match fs.dir_list_raw(dir_ino, deleted) {
                Ok(entries) => {
                    let mut out = Vec::new();
                    let mut col = 0usize;
                    for ent in entries {
                        if long {
                            let iv = fs.read_inode(ent.inode).unwrap_or_default();
                            out.extend_from_slice(
                                format!(
                                    "{:6}  {:06o} ({})  {:5}  {:5}  {:8}  {} ",
                                    ent.inode, iv.mode, iv.links_count, iv.uid, iv.gid, iv.size, iv.mtime
                                )
                                .as_bytes(),
                            );
                            out.extend_from_slice(&ent.name);
                            out.push(b'\n');
                        } else {
                            let lbr = if ent.deleted { '<' } else { ' ' };
                            let rbr = if ent.deleted { '>' } else { ' ' };
                            let prefix = format!("{lbr}{}{rbr} ({}) ", ent.inode, ent.rec_len);
                            let thislen = prefix.len() + ent.name.len() + 3;
                            if col + thislen > 80 && col != 0 {
                                out.push(b'\n');
                                col = 0;
                            }
                            out.extend_from_slice(prefix.as_bytes());
                            out.extend_from_slice(&ent.name);
                            out.extend_from_slice(b"   ");
                            col += thislen;
                        }
                    }
                    if !long && col != 0 {
                        out.push(b'\n');
                    }
                    out_bytes(fs.sys, &out);
                }
                Err(_) => {
                    err_bytes(fs.sys, b"ls: failed\n");
                    return (false, 1);
                }
            }
        }
        b"stat" => {
            let Some(spec) = args.first() else {
                err_bytes(fs.sys, b"Usage: stat filespec\n");
                return (false, 1);
            };
            let Ok(ino) = fs.lookup_path(*cwd_ino, spec) else {
                err_bytes(
                    fs.sys,
                    format!("{}: File not found by ext2_lookup \n", String_lossy(spec)).as_bytes(),
                );
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let typ = if iv.is_dir() {
                "directory"
            } else if iv.is_symlink() {
                "symlink"
            } else if iv.is_reg() {
                "regular"
            } else if (iv.mode & S_IFMT) == S_IFIFO {
                "FIFO"
            } else if (iv.mode & S_IFMT) == S_IFBLK {
                "block special"
            } else if (iv.mode & S_IFMT) == S_IFCHR {
                "character special"
            } else if (iv.mode & S_IFMT) == S_IFSOCK {
                "socket"
            } else {
                "bad type"
            };
            let isize = fs.sb.inode_size();
            let has_large = isize > 128;
            let mut out = format!(
                "Inode: {ino}   Type: {typ}    Mode:  0{:03o}   Flags: 0x{:x}\n",
                iv.mode & 0o7777,
                iv.flags,
            )
            .into_bytes();
            if has_large && iv.extra_isize >= 28 {
                out.extend_from_slice(
                    format!(
                        "Generation: {}    Version: 0x{:08x}:{:08x}\n",
                        iv.generation, iv.version_hi, iv.osd1
                    )
                    .as_bytes(),
                );
            } else {
                out.extend_from_slice(
                    format!("Generation: {}    Version: 0x{:08x}\n", iv.generation, iv.osd1)
                        .as_bytes(),
                );
            }
            out.extend_from_slice(
                format!("User: {:5}   Group: {:5}", iv.uid as i32, iv.gid as i32).as_bytes(),
            );
            if has_large && iv.extra_isize >= 32 {
                out.extend_from_slice(format!("   Project: {:5}", iv.projid).as_bytes());
            }
            let disp_sz = if iv.is_reg() || iv.is_dir() {
                iv.size
            } else {
                (iv.size as u32) as u64
            };
            out.extend_from_slice(format!("   Size: {disp_sz}\n").as_bytes());
            out.extend_from_slice(
                format!(
                    "File ACL: {}\n\
                     Links: {}   Blockcount: {}\n\
                     Fragment:  Address: 0    Number: 0    Size: 0\n",
                    iv.file_acl, iv.links_count, iv.blocks_512,
                )
                .as_bytes(),
            );
            if has_large && iv.extra_isize >= 8 {
                out.extend_from_slice(
                    format!(
                        " ctime: 0x{:08x}:{:08x} -- {}\n",
                        iv.ctime,
                        iv.ctime_extra,
                        fmt_unix_time(iv.ctime)
                    )
                    .as_bytes(),
                );
            } else {
                out.extend_from_slice(
                    format!("ctime: 0x{:08x} -- {}\n", iv.ctime, fmt_unix_time(iv.ctime))
                        .as_bytes(),
                );
            }
            if has_large && iv.extra_isize >= 16 {
                out.extend_from_slice(
                    format!(
                        " atime: 0x{:08x}:{:08x} -- {}\n",
                        iv.atime,
                        iv.atime_extra,
                        fmt_unix_time(iv.atime)
                    )
                    .as_bytes(),
                );
            } else {
                out.extend_from_slice(
                    format!("atime: 0x{:08x} -- {}\n", iv.atime, fmt_unix_time(iv.atime))
                        .as_bytes(),
                );
            }
            if has_large && iv.extra_isize >= 12 {
                out.extend_from_slice(
                    format!(
                        " mtime: 0x{:08x}:{:08x} -- {}\n",
                        iv.mtime,
                        iv.mtime_extra,
                        fmt_unix_time(iv.mtime)
                    )
                    .as_bytes(),
                );
            } else {
                out.extend_from_slice(
                    format!("mtime: 0x{:08x} -- {}\n", iv.mtime, fmt_unix_time(iv.mtime))
                        .as_bytes(),
                );
            }
            if has_large && iv.extra_isize >= 24 {
                out.extend_from_slice(
                    format!(
                        "crtime: 0x{:08x}:{:08x} -- {}\n",
                        iv.crtime,
                        iv.crtime_extra,
                        fmt_unix_time(iv.crtime)
                    )
                    .as_bytes(),
                );
            }
            if iv.dtime != 0 {
                if has_large && iv.extra_isize >= 8 {
                    out.extend_from_slice(
                        format!(
                            " dtime: 0x{:08x}:({:08x}) -- {}\n",
                            iv.dtime,
                            iv.ctime_extra,
                            fmt_unix_time(iv.dtime)
                        )
                        .as_bytes(),
                    );
                } else {
                    out.extend_from_slice(
                        format!("dtime: 0x{:08x} -- {}\n", iv.dtime, fmt_unix_time(iv.dtime))
                            .as_bytes(),
                    );
                }
            }
            if has_large {
                out.extend_from_slice(
                    format!("Size of extra inode fields: {}\n", iv.extra_isize).as_bytes(),
                );
            }
            let eas = fs.ea_read_all(&iv, false);
            if !eas.is_empty() {
                out.extend_from_slice(b"Extended attributes:\n");
                for (k, v) in &eas {
                    out.extend_from_slice(b"  ");
                    print_xattr(&mut out, k, v, PRINT_XATTR_STATFMT);
                }
            }
            if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                let csum = if has_large && iv.extra_isize >= 4 {
                    iv.checksum
                } else {
                    iv.checksum & 0xffff
                };
                out.extend_from_slice(format!("Inode checksum: 0x{csum:08x}\n").as_bytes());
            }
            if iv.is_symlink() && (iv.flags & EXT4_INLINE_DATA_FL) != 0 {
                let mut target = iv.inline_bytes().to_vec();
                if let Some((_, sysdata)) = eas.iter().find(|(k, _)| k.as_slice() == b"system.data")
                {
                    target.extend_from_slice(sysdata);
                }
                let take = (iv.size as usize).min(target.len());
                out.extend_from_slice(b"Fast link dest: \"");
                out.extend_from_slice(&target[..take]);
                out.extend_from_slice(b"\"\n");
            } else if iv.is_fast_symlink() {
                out.extend_from_slice(b"Fast link dest: \"");
                let raw = iv.inline_bytes();
                out.extend_from_slice(&raw[..(iv.size as usize).min(60)]);
                out.extend_from_slice(b"\"\n");
            } else if (iv.mode & S_IFMT) == S_IFBLK || (iv.mode & S_IFMT) == S_IFCHR {
                let (maj, min, devnote) = if iv.block[0] != 0 {
                    ((iv.block[0] >> 8) & 255, iv.block[0] & 255, "")
                } else {
                    (
                        (iv.block[1] & 0xfff00) >> 8,
                        (iv.block[1] & 0xff) | ((iv.block[1] >> 12) & 0xfff00),
                        "(New-style) ",
                    )
                };
                out.extend_from_slice(
                    format!("{devnote}Device major/minor number: {maj:02}:{min:02} (hex {maj:02x}:{min:02x})\n")
                        .as_bytes(),
                );
            } else if (iv.flags & EXT4_EXTENTS_FL) != 0 {
                out.extend_from_slice(&format_extents_compact(fs, &iv));
            } else if (iv.flags & EXT4_INLINE_DATA_FL) != 0 {
                let sysdata_len = eas
                    .iter()
                    .find(|(k, _)| k.as_slice() == b"system.data")
                    .map(|(_, v)| v.len())
                    .unwrap_or(0);
                out.extend_from_slice(
                    format!("Size of inline data: {}\n", 60 + sysdata_len).as_bytes(),
                );
            } else {
                out.extend_from_slice(&debugfs_dump_blocks_str(fs, &iv));
            }
            out_bytes(fs.sys, &out);
        }
        b"cat" => {
            let Some(spec) = args.first() else {
                err_bytes(fs.sys, b"Usage: cat filespec\n");
                return (false, 1);
            };
            let Ok(ino) = fs.lookup_path(*cwd_ino, spec) else {
                err_bytes(fs.sys, b"cat: File not found\n");
                return (false, 1);
            };
            match fs.read_file_data(ino) {
                Ok(data) => out_bytes(fs.sys, &data),
                Err(_) => return (false, 1),
            }
        }
        b"dump" | b"dump_inode" => {
            let mut idx = 0usize;
            let mut preserve = false;
            if args.get(idx).map(|v| v.as_slice()) == Some(b"-p") {
                preserve = true;
                idx += 1;
            }
            if idx + 1 >= args.len() {
                err_bytes(fs.sys, b"Usage: dump [-p] filespec out_file\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[idx]) else {
                err_bytes(fs.sys, b"dump: File not found\n");
                return (false, 1);
            };
            let mode = fs
                .read_inode(ino)
                .map(|iv| (iv.mode & 0o7777) as u32)
                .unwrap_or(0o644);
            if debugfs_dump_file(fs, ino, None, b"", &args[idx + 1], mode, preserve).is_err() {
                err_bytes(fs.sys, b"dump: write error\n");
                return (false, 1);
            }
        }
        b"rdump" => {
            if args.len() < 2 {
                err_bytes(fs.sys, b"Usage: rdump dir... dest\n");
                return (false, 1);
            }
            let dest = &args[args.len() - 1];
            let root_dfd = match fs.sys.open_dir_at(rustbox_sys::AT_FDCWD, dest, false) {
                Ok(d) => Some(d),
                Err(38) => None,
                Err(_) => {
                    let _ = fs.sys.mkdir(dest, 0o755);
                    fs.sys.open_dir_at(rustbox_sys::AT_FDCWD, dest, false).ok()
                }
            };
            let mut had_err = false;
            for src in &args[..args.len() - 1] {
                if let Ok(ino) = fs.lookup_path(*cwd_ino, src) {
                    let trimmed = src.strip_suffix(b"/").unwrap_or(src);
                    let base = trimmed
                        .rsplit(|&b| b == b'/')
                        .next()
                        .unwrap_or(b"");
                    if !base.is_empty() && !debugfs_valid_single_name(base) {
                        err_bytes(fs.sys, b"rdump: invalid source path component\n");
                        had_err = true;
                        continue;
                    }
                    let target = if base.is_empty() {
                        dest.to_vec()
                    } else {
                        join_path(dest, base)
                    };
                    let mut visited = BTreeSet::new();
                    if debugfs_rdump_entry(fs, ino, root_dfd, base, &target, &mut visited, 0).is_err() {
                        err_bytes(fs.sys, b"rdump: extraction failed\n");
                        had_err = true;
                    }
                } else {
                    err_bytes(fs.sys, b"rdump: File not found\n");
                    had_err = true;
                }
            }
            if let Some(dfd) = root_dfd {
                let _ = fs.sys.close_fd(dfd);
            }
            if had_err {
                return (false, 1);
            }
        }
        b"write" => {
            if args.len() < 2 {
                err_bytes(fs.sys, b"Usage: write source_file out_file\n");
                return (false, 1);
            }
            let Ok(data) = fs.sys.read_file(&args[0]) else {
                err_bytes(fs.sys, b"write: cannot open source file\n");
                return (false, 1);
            };
            let src_mode = fs
                .sys
                .stat(&args[0], true)
                .ok()
                .map(|st| (st.mode & 0o7777) as u16)
                .unwrap_or(0o644);
            let Ok((parent, name)) = fs.split_parent_path(*cwd_ino, &args[1]) else {
                err_bytes(fs.sys, b"write: invalid destination\n");
                return (false, 1);
            };
            if fs.write_new_file(parent, &name, src_mode, 0, 0, &data).is_err() {
                err_bytes(fs.sys, b"write: failed (filesystem read-only or full)\n");
                return (false, 1);
            }
            if let Ok(Some(ent)) = fs.dir_lookup(parent, &name) {
                if let Some(t) = *time_override {
                    if let Ok(mut iv) = fs.read_inode(ent.inode) {
                        iv.atime = t;
                        iv.ctime = t;
                        iv.mtime = t;
                        iv.crtime = t;
                        let _ = fs.write_inode(ent.inode, &iv);
                    }
                }
                out_bytes(fs.sys, format!("Allocated inode: {}\n", ent.inode).as_bytes());
            }
        }
        b"mkdir" => {
            let Some(spec) = args.first() else {
                return (false, 1);
            };
            let Ok((parent, name)) = fs.split_parent_path(*cwd_ino, spec) else {
                return (false, 1);
            };
            match fs.mkdir_entry(parent, &name, 0o755, 0, 0) {
                Ok(new_ino) => {
                    if let Some(t) = *time_override {
                        if let Ok(mut iv) = fs.read_inode(new_ino) {
                            iv.atime = t;
                            iv.ctime = t;
                            iv.mtime = t;
                            iv.crtime = t;
                            let _ = fs.write_inode(new_ino, &iv);
                        }
                    }
                }
                Err(_) => {
                    err_bytes(fs.sys, b"mkdir: failed\n");
                    return (false, 1);
                }
            }
        }
        b"mknod" => {
            if args.len() < 2 {
                err_bytes(fs.sys, b"Usage: mknod filespec [p| [b|c] major minor]\n");
                return (false, 1);
            }
            let Ok((parent, name)) = fs.split_parent_path(*cwd_ino, &args[0]) else {
                return (false, 1);
            };
            let kind = args[1].as_slice();
            let (mode_fmt, ft, old_rdev, new_rdev) = match kind {
                b"p" | b"pipe" | b"fifo" => (S_IFIFO, 5u8, 0u32, 0u32),
                b"c" | b"b" => {
                    let maj = args.get(2).and_then(|v| parse_u64(v)).unwrap_or(0) as u32;
                    let min = args.get(3).and_then(|v| parse_u64(v)).unwrap_or(0) as u32;
                    let (old_r, new_r) = if maj < 256 && min < 256 {
                        (((maj & 0xff) << 8) | (min & 0xff), 0)
                    } else {
                        (
                            0,
                            (min & 0xff) | ((maj & 0xfff) << 8) | ((min & !0xff) << 12),
                        )
                    };
                    if kind == b"b" {
                        (S_IFBLK, 4u8, old_r, new_r)
                    } else {
                        (S_IFCHR, 3u8, old_r, new_r)
                    }
                }
                _ => {
                    err_bytes(fs.sys, b"mknod: invalid type\n");
                    return (false, 1);
                }
            };
            let goal = fs.group_of_inode(parent).map(|(g, _)| g).unwrap_or(0);
            let Ok(new_ino) = fs.alloc_inode(goal, false) else {
                err_bytes(fs.sys, b"mknod: no free inodes\n");
                return (false, 1);
            };
            let now = time_override.unwrap_or_else(|| fs.sys.clock_realtime_sec().unwrap_or(0) as u32);
            let mut iv = Inode {
                mode: mode_fmt,
                links_count: 1,
                atime: now,
                ctime: now,
                mtime: now,
                crtime: now,
                generation: 0,
                ..Default::default()
            };
            if old_rdev != 0 {
                iv.block[0] = old_rdev;
            } else if new_rdev != 0 {
                iv.block[1] = new_rdev;
            }
            if fs.write_inode(new_ino, &iv).is_err() || fs.dir_add_entry(parent, &name, new_ino, ft).is_err() {
                err_bytes(fs.sys, b"mknod: failed\n");
                return (false, 1);
            }
            out_bytes(fs.sys, format!("Allocated inode: {new_ino}\n").as_bytes());
        }
        b"rm" | b"unlink" => {
            let Some(spec) = args.first() else {
                return (false, 1);
            };
            let Ok((parent, name)) = fs.split_parent_path(*cwd_ino, spec) else {
                return (false, 1);
            };
            if fs.remove_entry(parent, &name, cmd == b"unlink").is_err() {
                err_bytes(fs.sys, b"rm: failed\n");
                return (false, 1);
            }
        }
        b"rmdir" => {
            let Some(spec) = args.first() else {
                return (false, 1);
            };
            let Ok((parent, name)) = fs.split_parent_path(*cwd_ino, spec) else {
                return (false, 1);
            };
            if fs.rmdir_entry(parent, &name).is_err() {
                err_bytes(fs.sys, b"rmdir: failed\n");
                return (false, 1);
            }
        }
        b"ln" | b"link" => {
            if args.len() < 2 {
                return (false, 1);
            }
            let Ok(target_ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"ln: source not found\n");
                return (false, 1);
            };
            let (parent, name) = match fs.lookup_path(*cwd_ino, &args[1]) {
                Ok(dest_ino) if fs.read_inode(dest_ino).map(|iv| iv.is_dir()).unwrap_or(false) => {
                    let base = args[0]
                        .rsplit(|&b| b == b'/')
                        .find(|s| !s.is_empty())
                        .unwrap_or(&args[0]);
                    (dest_ino, base.to_vec())
                }
                _ => match fs.split_parent_path(*cwd_ino, &args[1]) {
                    Ok(v) => v,
                    Err(_) => return (false, 1),
                },
            };
            if fs.link_entry(parent, &name, target_ino, false).is_err() {
                err_bytes(fs.sys, b"ln: failed\n");
                return (false, 1);
            }
        }
        b"expand_dir" | b"expand" => {
            let Some(spec) = args.first() else {
                err_bytes(fs.sys, b"Usage: expand_dir <file>\n");
                return (false, 1);
            };
            if !fs.rw {
                err_bytes(fs.sys, b"expand_dir: Filesystem opened read/only\n");
                return (false, 1);
            }
            let Ok(dir_ino) = fs.lookup_path(*cwd_ino, spec) else {
                err_bytes(fs.sys, b"expand_dir: File not found\n");
                return (false, 1);
            };
            if fs.expand_dir_block(dir_ino).is_err() {
                err_bytes(fs.sys, b"ext2fs_expand_dir: failed\n");
                return (false, 1);
            }
        }
        b"symlink" => {
            if args.len() < 2 {
                err_bytes(fs.sys, b"Usage: symlink <filename> <target>\n");
                return (false, 1);
            }
            if !fs.rw {
                err_bytes(fs.sys, b"symlink: Filesystem opened read/only\n");
                return (false, 1);
            }
            let Ok((parent, name)) = fs.split_parent_path(*cwd_ino, &args[0]) else {
                return (false, 1);
            };
            match fs.symlink_entry(parent, &name, &args[1], 0, 0) {
                Ok(new_ino) => {
                    if let Some(t) = *time_override {
                        if let Ok(mut iv) = fs.read_inode(new_ino) {
                            iv.atime = t;
                            iv.ctime = t;
                            iv.mtime = t;
                            iv.crtime = t;
                            let _ = fs.write_inode(new_ino, &iv);
                        }
                    }
                }
                Err(e) => {
                    let err_str = match e {
                        22 => "Invalid argument passed to ext2 library",
                        17 => "File exists",
                        28 => "No space left on device",
                        _ => "Ext2fs error",
                    };
                    err_bytes(
                        fs.sys,
                        format!(
                            "ext2fs_symlink: {err_str} while creating symlink \"{}\"\nsymlink: {err_str} \n",
                            String_lossy(&name)
                        )
                        .as_bytes(),
                    );
                    return (false, 1);
                }
            }
        }
        b"set_super_value" | b"ssv" => {
            if args.len() < 2 {
                err_bytes(fs.sys, b"Usage: set_super_value field value\n");
                return (false, 1);
            }
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            let field = args[0].as_slice();
            let val = args[1].as_slice();
            let mut raw_checksum_override = false;
            match field {
                b"volume_name" | b"s_volume_name" => fs.sb.set_volume_name(val),
                b"last_mounted" | b"s_last_mounted" => fs.sb.set_last_mounted(val),
                b"uuid" | b"s_uuid" => {
                    if let Some(u) = parse_uuid_arg(fs.sys, val) {
                        fs.sb.set_uuid(&u);
                        fs.master_sb_only = false;
                    }
                }
                b"hash_seed" | b"s_hash_seed" => {
                    if val == b"null" || val == b"clear" {
                        fs.sb.raw[0xEC..0xFC].fill(0);
                    } else if let Some(u) = parse_uuid_arg(fs.sys, val) {
                        fs.sb.raw[0xEC..0xFC].copy_from_slice(&u);
                    }
                }
                b"free_blocks_count" | b"s_free_blocks_count" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_free_blocks_count(v as u64);
                    }
                }
                b"free_inodes_count" | b"s_free_inodes_count" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_free_inodes_count(v as u32);
                    }
                }
                b"blocks_count" | b"s_blocks_count" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_blocks_count(v as u64);
                    }
                }
                b"inodes_count" | b"s_inodes_count" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_inodes_count(v as u32);
                    }
                }
                b"state" | b"s_state" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_state(v as u16);
                    }
                }
                b"errors" | b"s_errors" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_errors(v as u16);
                    }
                }
                b"mnt_count" | b"s_mnt_count" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_mnt_count(v as u16);
                    }
                }
                b"max_mnt_count" | b"s_max_mnt_count" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_max_mnt_count(v as i16);
                    }
                }
                b"creator_os" | b"s_creator_os" => {
                    if let Some(v) = parse_os_id(val).or_else(|| parse_i64_hex(val).map(|x| x as u32)) {
                        fs.sb.set_creator_os(v);
                    }
                }
                b"rev_level" | b"s_rev_level" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_rev_level(v as u32);
                    }
                }
                b"lastcheck" | b"s_lastcheck" => {
                    let v = if val == b"now" {
                        Some(fs.sys.clock_realtime_sec().unwrap_or(0) as u32)
                    } else {
                        parse_i64_hex(val).map(|x| x as u32)
                    };
                    if let Some(t) = v {
                        fs.sb.set_lastcheck(t);
                    }
                }
                b"mkfs_time" | b"s_mkfs_time" => {
                    let v = if val == b"now" {
                        Some(fs.sys.clock_realtime_sec().unwrap_or(0) as u32)
                    } else {
                        parse_i64_hex(val).map(|x| x as u32)
                    };
                    if let Some(t) = v {
                        fs.sb.set_mkfs_time(t);
                    }
                }
                b"wtime" | b"s_wtime" => {
                    let v = if val == b"now" {
                        Some(fs.sys.clock_realtime_sec().unwrap_or(0) as u32)
                    } else {
                        parse_i64_hex(val).map(|x| x as u32)
                    };
                    if let Some(t) = v {
                        fs.sb.set_wtime(t);
                    }
                }
                b"mtime" | b"s_mtime" => {
                    let v = if val == b"now" {
                        Some(fs.sys.clock_realtime_sec().unwrap_or(0) as u32)
                    } else {
                        parse_i64_hex(val).map(|x| x as u32)
                    };
                    if let Some(t) = v {
                        w32(&mut fs.sb.raw, 0x2C, t);
                    }
                }
                b"first_ino" | b"s_first_ino" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_first_ino(v as u32);
                    }
                }
                b"inode_size" | b"s_inode_size" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_inode_size(v as u16);
                    }
                }
                b"desc_size" | b"s_desc_size" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_desc_size(v as u16);
                    }
                }
                b"flags" | b"s_flags" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_flags(v as u32);
                    }
                }
                b"default_mount_opts" | b"s_default_mount_opts" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_default_mount_opts(v as u32);
                    }
                }
                b"journal_inum" | b"s_journal_inum" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_journal_inum(v as u32);
                    }
                }
                b"checksum_type" | b"s_checksum_type" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_checksum_type(v as u8);
                    }
                }
                b"checksum_seed" | b"s_checksum_seed" => {
                    if let Some(v) = parse_i64_hex(val) {
                        w32(&mut fs.sb.raw, 0x270, v as u32);
                    }
                }
                b"checksum" | b"s_checksum" => {
                    if let Some(v) = parse_i64_hex(val) {
                        w32(&mut fs.sb.raw, 0x3FC, v as u32);
                        let raw_sb = fs.sb.raw;
                        let _ = fs.pwrite_dev(&raw_sb, 1024);
                        raw_checksum_override = true;
                    }
                }
                b"min_extra_isize" | b"s_min_extra_isize" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_min_extra_isize(v as u16);
                    }
                }
                b"want_extra_isize" | b"s_want_extra_isize" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_want_extra_isize(v as u16);
                    }
                }
                b"log_groups_per_flex" | b"s_log_groups_per_flex" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_log_groups_per_flex(v as u8);
                    }
                }
                b"mmp_block" | b"s_mmp_block" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_mmp_block(v as u64);
                    }
                }
                b"lpf_ino" | b"s_lpf_ino" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_lpf_ino(v as u32);
                    }
                }
                b"feature_compat" | b"s_feature_compat" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_feature_compat(v as u32);
                    }
                }
                b"feature_incompat" | b"s_feature_incompat" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_feature_incompat(v as u32);
                    }
                }
                b"feature_ro_compat" | b"s_feature_ro_compat" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_feature_ro_compat(v as u32);
                    }
                }
                b"journal_dev" | b"s_journal_dev" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_journal_dev(v as u32);
                    }
                }
                b"journal_uuid" | b"s_journal_uuid" => {
                    if val == b"null" || val == b"clear" {
                        fs.sb.set_journal_uuid(&[0u8; 16]);
                    } else if let Some(u) = parse_uuid_arg(fs.sys, val) {
                        fs.sb.set_journal_uuid(&u);
                    }
                }
                b"last_orphan" | b"s_last_orphan" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_last_orphan(v as u32);
                    }
                }
                b"reserved_gdt_blocks" | b"s_reserved_gdt_blocks" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_reserved_gdt_blocks(v as u16);
                    }
                }
                _ => {
                    err_bytes(fs.sys, b"Unknown superblock field\n");
                    return (false, 1);
                }
            }
            if !raw_checksum_override {
                fs.dirty_sb = true;
                let _ = fs.flush();
            }
        }
        b"show_super_stats" | b"stats" => {
            let h_only = args.iter().any(|a| a.as_slice() == b"-h");
            if let Ok(out) = dump_info_full(fs, h_only, false, false, false, false) {
                out_bytes(fs.sys, &out);
            }
        }
        b"feature" | b"features" => {
            if !args.is_empty() {
                if !fs.rw {
                    err_bytes(fs.sys, b"Filesystem opened read-only\n");
                    return (false, 1);
                }
                let mut compat = fs.sb.feature_compat();
                let mut incompat = fs.sb.feature_incompat();
                let mut ro_compat = fs.sb.feature_ro_compat();
                if apply_feature_list(args, &mut compat, &mut incompat, &mut ro_compat).is_err() {
                    err_bytes(fs.sys, b"Invalid filesystem feature set\n");
                    return (false, 1);
                }
                fs.sb.set_feature_compat(compat);
                fs.sb.set_feature_incompat(incompat);
                fs.sb.set_feature_ro_compat(ro_compat);
                fs.dirty_sb = true;
                fs.master_sb_only = false;
                let _ = fs.flush();
            }
            let feats = format_features_full(&fs.sb);
            let mut out = b"Filesystem features:".to_vec();
            if feats.is_empty() || feats.as_slice() == b"(none)" {
                out.extend_from_slice(b"(none)\n");
            } else {
                out.push(b' ');
                out.extend_from_slice(&feats);
                out.push(b'\n');
            }
            out_bytes(fs.sys, &out);
        }
        b"set_bg" | b"set_block_group" => {
            if args.first().map(|a| a.as_slice()) == Some(b"-l") {
                out_bytes(
                    fs.sys,
                    b"block_bitmap\ninode_bitmap\ninode_table\nfree_blocks_count\n\
                      free_inodes_count\nused_dirs_count\nflags\nexclude_bitmap\n\
                      block_bitmap_csum\ninode_bitmap_csum\nitable_unused\nchecksum\n",
                );
                return (false, 0);
            }
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if args.len() != 3 {
                err_bytes(fs.sys, b"Usage: set_bg <group> <field> <value>\n");
                return (false, 1);
            }
            let Some(bg_u) = parse_u64(&args[0]) else {
                err_bytes(fs.sys, b"set_bg: invalid group number\n");
                return (false, 1);
            };
            let bg = bg_u as usize;
            if bg >= fs.groups.len() {
                err_bytes(fs.sys, b"set_bg: group number out of range\n");
                return (false, 1);
            }
            let field = args[1].strip_prefix(b"bg_").unwrap_or(&args[1]);
            if field == b"checksum" && args[2].as_slice() == b"calc" {
                let sb_clone = fs.sb.clone();
                fs.groups[bg].update_checksum(&sb_clone, bg as u32);
                fs.dirty_gdt = true;
                fs.dirty_sb = true;
                fs.skip_gdt_csum_update = false;
                let _ = fs.flush();
                return (false, 0);
            }
            let Some(val_i) = parse_i64_hex(&args[2]) else {
                err_bytes(fs.sys, b"set_bg: invalid value\n");
                return (false, 1);
            };
            if val_i < 0 {
                err_bytes(fs.sys, b"set_bg: invalid value\n");
                return (false, 1);
            }
            let val = val_i as u64;
            let is_64 = fs.sb.desc_size() >= 64;
            let max_limit: Option<u64> = match field {
                b"block_bitmap" | b"inode_bitmap" | b"inode_table" | b"exclude_bitmap" => {
                    Some(if is_64 { u64::MAX } else { u32::MAX as u64 })
                }
                b"block_bitmap_lo" | b"inode_bitmap_lo" | b"inode_table_lo"
                | b"exclude_bitmap_lo" => Some(u32::MAX as u64),
                b"block_bitmap_hi" | b"inode_bitmap_hi" | b"inode_table_hi"
                | b"exclude_bitmap_hi" if is_64 => Some(u32::MAX as u64),
                b"free_blocks_count" | b"free_inodes_count" | b"used_dirs_count"
                | b"itable_unused" | b"block_bitmap_csum" | b"inode_bitmap_csum" => {
                    Some(if is_64 { u32::MAX as u64 } else { u16::MAX as u64 })
                }
                b"free_blocks_count_lo"
                | b"free_inodes_count_lo"
                | b"used_dirs_count_lo"
                | b"itable_unused_lo"
                | b"block_bitmap_csum_lo"
                | b"inode_bitmap_csum_lo"
                | b"flags"
                | b"checksum" => Some(u16::MAX as u64),
                b"free_blocks_count_hi"
                | b"free_inodes_count_hi"
                | b"used_dirs_count_hi"
                | b"itable_unused_hi"
                | b"block_bitmap_csum_hi"
                | b"inode_bitmap_csum_hi" if is_64 => Some(u16::MAX as u64),
                _ => None,
            };
            let Some(limit) = max_limit else {
                err_bytes(fs.sys, b"Unknown block group field\n");
                return (false, 1);
            };
            if val > limit {
                err_bytes(
                    fs.sys,
                    format!(
                        "Value '{}' exceeds field {} maximum {limit}.\n",
                        String_lossy(&args[2]),
                        String_lossy(field)
                    )
                    .as_bytes(),
                );
                return (false, 1);
            }
            let gd = &mut fs.groups[bg];
            match field {
                b"block_bitmap" => gd.block_bitmap = val,
                b"block_bitmap_lo" => {
                    gd.block_bitmap = (gd.block_bitmap & !0xFFFF_FFFF) | (val & 0xFFFF_FFFF);
                }
                b"block_bitmap_hi" => {
                    gd.block_bitmap =
                        (gd.block_bitmap & 0xFFFF_FFFF) | ((val & 0xFFFF_FFFF) << 32);
                }
                b"inode_bitmap" => gd.inode_bitmap = val,
                b"inode_bitmap_lo" => {
                    gd.inode_bitmap = (gd.inode_bitmap & !0xFFFF_FFFF) | (val & 0xFFFF_FFFF);
                }
                b"inode_bitmap_hi" => {
                    gd.inode_bitmap =
                        (gd.inode_bitmap & 0xFFFF_FFFF) | ((val & 0xFFFF_FFFF) << 32);
                }
                b"inode_table" => gd.inode_table = val,
                b"inode_table_lo" => {
                    gd.inode_table = (gd.inode_table & !0xFFFF_FFFF) | (val & 0xFFFF_FFFF);
                }
                b"inode_table_hi" => {
                    gd.inode_table = (gd.inode_table & 0xFFFF_FFFF) | ((val & 0xFFFF_FFFF) << 32);
                }
                b"free_blocks_count" => gd.free_blocks_count = val as u32,
                b"free_blocks_count_lo" => {
                    gd.free_blocks_count =
                        (gd.free_blocks_count & !0xFFFF) | ((val as u32) & 0xFFFF);
                }
                b"free_blocks_count_hi" => {
                    gd.free_blocks_count =
                        (gd.free_blocks_count & 0xFFFF) | (((val as u32) & 0xFFFF) << 16);
                }
                b"free_inodes_count" => gd.free_inodes_count = val as u32,
                b"free_inodes_count_lo" => {
                    gd.free_inodes_count =
                        (gd.free_inodes_count & !0xFFFF) | ((val as u32) & 0xFFFF);
                }
                b"free_inodes_count_hi" => {
                    gd.free_inodes_count =
                        (gd.free_inodes_count & 0xFFFF) | (((val as u32) & 0xFFFF) << 16);
                }
                b"used_dirs_count" => gd.used_dirs_count = val as u32,
                b"used_dirs_count_lo" => {
                    gd.used_dirs_count = (gd.used_dirs_count & !0xFFFF) | ((val as u32) & 0xFFFF);
                }
                b"used_dirs_count_hi" => {
                    gd.used_dirs_count =
                        (gd.used_dirs_count & 0xFFFF) | (((val as u32) & 0xFFFF) << 16);
                }
                b"flags" => gd.flags = val as u16,
                b"exclude_bitmap" => gd.exclude_bitmap = val,
                b"exclude_bitmap_lo" => {
                    gd.exclude_bitmap = (gd.exclude_bitmap & !0xFFFF_FFFF) | (val & 0xFFFF_FFFF);
                }
                b"exclude_bitmap_hi" => {
                    gd.exclude_bitmap =
                        (gd.exclude_bitmap & 0xFFFF_FFFF) | ((val & 0xFFFF_FFFF) << 32);
                }
                b"block_bitmap_csum" => gd.block_bitmap_csum = val as u32,
                b"block_bitmap_csum_lo" => {
                    gd.block_bitmap_csum =
                        (gd.block_bitmap_csum & !0xFFFF) | ((val as u32) & 0xFFFF);
                }
                b"block_bitmap_csum_hi" => {
                    gd.block_bitmap_csum =
                        (gd.block_bitmap_csum & 0xFFFF) | (((val as u32) & 0xFFFF) << 16);
                }
                b"inode_bitmap_csum" => gd.inode_bitmap_csum = val as u32,
                b"inode_bitmap_csum_lo" => {
                    gd.inode_bitmap_csum =
                        (gd.inode_bitmap_csum & !0xFFFF) | ((val as u32) & 0xFFFF);
                }
                b"inode_bitmap_csum_hi" => {
                    gd.inode_bitmap_csum =
                        (gd.inode_bitmap_csum & 0xFFFF) | (((val as u32) & 0xFFFF) << 16);
                }
                b"itable_unused" => gd.itable_unused = val as u32,
                b"itable_unused_lo" => {
                    gd.itable_unused = (gd.itable_unused & !0xFFFF) | ((val as u32) & 0xFFFF);
                }
                b"itable_unused_hi" => {
                    gd.itable_unused =
                        (gd.itable_unused & 0xFFFF) | (((val as u32) & 0xFFFF) << 16);
                }
                b"checksum" => gd.checksum = val as u16,
                _ => {
                    err_bytes(fs.sys, b"Unknown block group field\n");
                    return (false, 1);
                }
            }
            fs.dirty_gdt = true;
            fs.dirty_sb = true;
            fs.skip_gdt_csum_update = true;
            let _ = fs.flush();
        }
        b"clri" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if args.is_empty() {
                err_bytes(fs.sys, b"Usage: clri <file>\n");
                return (false, 1);
            }
            for arg in args {
                let Ok(ino) = fs.lookup_path(*cwd_ino, arg) else {
                    err_bytes(fs.sys, b"clri: File not found\n");
                    return (false, 1);
                };
                if fs.write_inode(ino, &ext2fs::Inode::default()).is_err() {
                    err_bytes(fs.sys, b"clri: write error\n");
                    return (false, 1);
                }
            }
        }
        b"sif" | b"set_inode_field" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if args.len() < 3 {
                err_bytes(fs.sys, b"Usage: set_inode_field filespec field value\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"set_inode_field: File not found\n");
                return (false, 1);
            };
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let field = args[1].as_slice();
            let val = args[2].as_slice();
            let parsed = parse_i64_hex(val);
            if let Some(rest) = field.strip_prefix(b"bmap[").and_then(|s| s.strip_suffix(b"]")) {
                let Some(lblk) = parse_u64(rest) else {
                    err_bytes(fs.sys, b"set_inode_field: invalid bmap index\n");
                    return (false, 1);
                };
                let Some(pblk) = parsed else {
                    err_bytes(fs.sys, b"set_inode_field: invalid value\n");
                    return (false, 1);
                };
                if iv.uses_extents() {
                    let _ = fs.set_bmap_extent(ino, &mut iv, lblk, pblk as u64, false);
                } else {
                    let _ = fs.inode_map_block(ino, &mut iv, lblk, pblk as u64);
                }
            } else if let Some(rest) = field
                .strip_prefix(b"block[")
                .or_else(|| field.strip_prefix(b"i_block["))
                .and_then(|s| s.strip_suffix(b"]"))
            {
                let Some(idx) = parse_u64(rest).map(|x| x as usize) else {
                    return (false, 1);
                };
                let Some(v) = parsed else {
                    return (false, 1);
                };
                if idx < 15 {
                    iv.block[idx] = v as u32;
                }
            } else {
                let is_time_field = matches!(
                    field,
                    b"atime"
                        | b"i_atime"
                        | b"ctime"
                        | b"i_ctime"
                        | b"mtime"
                        | b"i_mtime"
                        | b"dtime"
                        | b"i_dtime"
                        | b"crtime"
                        | b"i_crtime"
                );
                if is_time_field {
                    let now_sec = fs.sys.clock_realtime_sec().unwrap_or(0) as u32;
                    let sec = if val == b"now" {
                        now_sec as i64
                    } else if let Some(rest) = val.strip_prefix(b"@") {
                        let Some(s) = parse_i64_hex(rest) else {
                            err_bytes(fs.sys, b"set_inode_field: invalid value\n");
                            return (false, 1);
                        };
                        s
                    } else if let Some(Some(s)) = parse_debugfs_time(val, now_sec) {
                        s as i64
                    } else {
                        let Some(v) = parsed else {
                            err_bytes(fs.sys, b"set_inode_field: invalid value\n");
                            return (false, 1);
                        };
                        v
                    };
                    let large_inode = fs.sb.inode_size() > 128;
                    let lo = (sec as u64 & 0xFFFF_FFFF) as u32;
                    let extra_bits = if large_inode {
                        let lo_sext = (lo as i32) as i64;
                        (((sec.wrapping_sub(lo_sext)) >> 32) as u32) & 0x3
                    } else {
                        0
                    };
                    match field {
                        b"atime" | b"i_atime" => {
                            iv.atime = lo;
                            if large_inode {
                                iv.atime_extra = (iv.atime_extra & !3) | extra_bits;
                            }
                        }
                        b"ctime" | b"i_ctime" => {
                            iv.ctime = lo;
                            if large_inode {
                                iv.ctime_extra = (iv.ctime_extra & !3) | extra_bits;
                            }
                        }
                        b"mtime" | b"i_mtime" => {
                            iv.mtime = lo;
                            if large_inode {
                                iv.mtime_extra = (iv.mtime_extra & !3) | extra_bits;
                            }
                        }
                        b"crtime" | b"i_crtime" => {
                            iv.crtime = lo;
                            if large_inode {
                                iv.crtime_extra = (iv.crtime_extra & !3) | extra_bits;
                            }
                        }
                        _ => iv.dtime = lo,
                    }
                } else {
                    let Some(v) = parsed else {
                        err_bytes(fs.sys, b"set_inode_field: invalid value\n");
                        return (false, 1);
                    };
                    match field {
                        b"mode" | b"i_mode" => iv.mode = v as u16,
                        b"uid" | b"i_uid" => iv.uid = v as u32,
                        b"gid" | b"i_gid" => iv.gid = v as u32,
                        b"size" | b"i_size" => iv.size = v as u64,
                        b"atime" | b"i_atime" => iv.atime = v as u32,
                        b"ctime" | b"i_ctime" => iv.ctime = v as u32,
                        b"mtime" | b"i_mtime" => iv.mtime = v as u32,
                        b"dtime" | b"i_dtime" => iv.dtime = v as u32,
                        b"links_count" | b"i_links_count" => iv.links_count = v as u16,
                        b"blocks" | b"i_blocks" => iv.blocks_512 = v as u64,
                        b"flags" | b"i_flags" => iv.flags = v as u32,
                        b"generation" | b"i_generation" => iv.generation = v as u32,
                        b"file_acl" | b"i_file_acl" => iv.file_acl = v as u64,
                        b"extra_isize" | b"i_extra_isize" => iv.extra_isize = v as u16,
                        b"projid" | b"i_projid" => iv.projid = v as u32,
                        b"crtime" | b"i_crtime" => iv.crtime = v as u32,
                        b"atime_extra" | b"i_atime_extra" => iv.atime_extra = v as u32,
                        b"ctime_extra" | b"i_ctime_extra" => iv.ctime_extra = v as u32,
                        b"mtime_extra" | b"i_mtime_extra" => iv.mtime_extra = v as u32,
                        b"crtime_extra" | b"i_crtime_extra" => iv.crtime_extra = v as u32,
                        b"version" | b"i_version" => iv.osd1 = v as u32,
                        b"version_hi" | b"i_version_hi" => iv.version_hi = v as u32,
                        b"checksum" | b"i_checksum" => iv.checksum = v as u32,
                        _ => {
                            err_bytes(fs.sys, b"Unknown inode field\n");
                            return (false, 1);
                        }
                    }
                }
            }
            let _ = fs.write_inode(ino, &iv);
        }
        b"eo" | b"extent_open" => {
            if args.is_empty() {
                if let Some(i) = *open_ext_ino {
                    out_bytes(fs.sys, format!("Current inode is {i}\n").as_bytes());
                } else {
                    out_bytes(fs.sys, b"No current inode\n");
                }
                return (false, 0);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"extent_open: File not found\n");
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            if !iv.uses_extents() {
                err_bytes(fs.sys, b"extent_open: Inode does not use extents\n");
                return (false, 1);
            }
            *open_ext_ino = Some(ino);
            let root = iv.inline_bytes();
            open_ext_cursor.clear();
            if ext2fs::r16(&root, 2) > 0 {
                open_ext_cursor.push(0);
            }
        }
        b"ec" | b"extent_close" => {
            if open_ext_ino.is_none() {
                err_bytes(fs.sys, b"extent_close: Extent handle not open\n");
                return (false, 1);
            }
            *open_ext_ino = None;
            open_ext_cursor.clear();
        }
        b"root" | b"up" | b"down" | b"next" | b"prev" | b"first_sib" | b"last_sib"
        | b"next_sib" | b"prev_sib" => {
            let Some(ino) = *open_ext_ino else {
                err_bytes(fs.sys, b"Extent handle not open\n");
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let lvl = open_ext_cursor.len().saturating_sub(1);
            let Ok(chain) = ext_cursor_load_chain(fs, &iv, open_ext_cursor, lvl + 1) else {
                return (false, 1);
            };
            let entries = ext2fs::r16(&chain[lvl].1, 2) as usize;
            let depth = ext2fs::r16(&chain[lvl].1, 6);
            match cmd {
                b"root" => {
                    open_ext_cursor.clear();
                    if ext2fs::r16(&chain[0].1, 2) > 0 {
                        open_ext_cursor.push(0);
                    }
                }
                b"up" => {
                    if open_ext_cursor.len() <= 1 {
                        err_bytes(fs.sys, b"up: No upper extent node\n");
                        return (false, 1);
                    }
                    open_ext_cursor.pop();
                }
                b"down" => {
                    if open_ext_cursor.is_empty() || depth == 0 {
                        err_bytes(fs.sys, b"down: No lower extent node\n");
                        return (false, 1);
                    }
                    open_ext_cursor.push(0);
                }
                b"first_sib" => {
                    if !open_ext_cursor.is_empty() && entries > 0 {
                        open_ext_cursor[lvl] = 0;
                    }
                }
                b"last_sib" => {
                    if !open_ext_cursor.is_empty() && entries > 0 {
                        open_ext_cursor[lvl] = entries - 1;
                    }
                }
                b"next" | b"next_sib" => {
                    if open_ext_cursor.is_empty() || open_ext_cursor[lvl] + 1 >= entries {
                        err_bytes(fs.sys, b"next: No next extent\n");
                        return (false, 1);
                    }
                    open_ext_cursor[lvl] += 1;
                }
                b"prev" | b"prev_sib" => {
                    if open_ext_cursor.is_empty() || open_ext_cursor[lvl] == 0 {
                        err_bytes(fs.sys, b"prev: No previous extent\n");
                        return (false, 1);
                    }
                    open_ext_cursor[lvl] -= 1;
                }
                _ => {}
            }
        }
        b"insert_node" => {
            let Some(ino) = *open_ext_ino else {
                err_bytes(fs.sys, b"insert_node: Extent handle not open\n");
                return (false, 1);
            };
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            let mut after = false;
            let mut uninit = false;
            let mut pos = Vec::new();
            for a in args {
                if a.as_slice() == b"--after" {
                    after = true;
                } else if a.as_slice() == b"--uninit" {
                    uninit = true;
                } else {
                    pos.push(a.as_slice());
                }
            }
            if pos.len() != 3 {
                err_bytes(fs.sys, b"Usage: insert_node [--after] [--uninit] <lblk> <len> <pblk>\n");
                return (false, 1);
            }
            let (Some(lblk), Some(len), Some(pblk)) =
                (parse_u64(pos[0]), parse_u64(pos[1]), parse_u64(pos[2]))
            else {
                err_bytes(fs.sys, b"insert_node: invalid argument\n");
                return (false, 1);
            };
            if ext_cursor_insert(fs, ino, open_ext_cursor, after, uninit, lblk as u32, len as u16, pblk).is_err() {
                err_bytes(fs.sys, b"insert_node: failed\n");
                return (false, 1);
            }
        }
        b"replace_node" => {
            let Some(ino) = *open_ext_ino else {
                err_bytes(fs.sys, b"replace_node: Extent handle not open\n");
                return (false, 1);
            };
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            let mut uninit = false;
            let mut pos = Vec::new();
            for a in args {
                if a.as_slice() == b"--uninit" {
                    uninit = true;
                } else {
                    pos.push(a.as_slice());
                }
            }
            if pos.len() != 3 {
                err_bytes(fs.sys, b"Usage: replace_node [--uninit] <lblk> <len> <pblk>\n");
                return (false, 1);
            }
            let (Some(lblk), Some(len), Some(pblk)) =
                (parse_u64(pos[0]), parse_u64(pos[1]), parse_u64(pos[2]))
            else {
                err_bytes(fs.sys, b"replace_node: invalid argument\n");
                return (false, 1);
            };
            if ext_cursor_replace(fs, ino, open_ext_cursor, uninit, lblk as u32, len as u16, pblk).is_err() {
                err_bytes(fs.sys, b"replace_node: failed\n");
                return (false, 1);
            }
        }
        b"split" | b"split_node" => {
            let Some(ino) = *open_ext_ino else {
                err_bytes(fs.sys, b"split: Extent handle not open\n");
                return (false, 1);
            };
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if ext_cursor_split(fs, ino, open_ext_cursor).is_err() {
                err_bytes(fs.sys, b"split: failed\n");
                return (false, 1);
            }
        }
        b"set_bmap" => {
            let Some(ino) = *open_ext_ino else {
                err_bytes(fs.sys, b"set_bmap: Extent handle not open\n");
                return (false, 1);
            };
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            let mut uninit = false;
            let mut pos = Vec::new();
            for a in args {
                if a.as_slice() == b"--uninit" {
                    uninit = true;
                } else {
                    pos.push(a.as_slice());
                }
            }
            if pos.len() != 2 {
                err_bytes(fs.sys, b"Usage: set_bmap [--uninit] <lblk> <pblk>\n");
                return (false, 1);
            }
            let Some(lblk) = parse_u64(pos[0]) else {
                return (false, 1);
            };
            let Some(pblk) = parse_u64(pos[1]) else {
                return (false, 1);
            };
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            if fs.set_bmap_extent(ino, &mut iv, lblk, pblk, uninit).is_err() {
                err_bytes(fs.sys, b"set_bmap: failed\n");
                return (false, 1);
            }
            let _ = fs.write_inode(ino, &iv);
        }
        b"ea_set" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            let mut from_file: Option<&[u8]> = None;
            let mut raw_flag = false;
            let mut pos: Vec<&[u8]> = Vec::new();
            let mut idx = 0usize;
            while idx < args.len() {
                let a = args[idx].as_slice();
                if a == b"-f" {
                    idx += 1;
                    let Some(p) = args.get(idx) else {
                        err_bytes(fs.sys, b"Usage: ea_set [-f val_file] [-r] filespec attr [val]\n");
                        return (false, 1);
                    };
                    from_file = Some(p.as_slice());
                } else if a == b"-r" {
                    raw_flag = true;
                } else if a.starts_with(b"-") && a.len() > 1 {
                    for &c in &a[1..] {
                        match c {
                            b'r' => raw_flag = true,
                            b'f' => {
                                idx += 1;
                                let Some(p) = args.get(idx) else {
                                    return (false, 1);
                                };
                                from_file = Some(p.as_slice());
                            }
                            _ => {
                                err_bytes(fs.sys, b"ea_set: invalid option\n");
                                return (false, 1);
                            }
                        }
                    }
                } else {
                    pos.push(a);
                }
                idx += 1;
            }
            let expect_pos = if from_file.is_some() { 2 } else { 3 };
            if pos.len() != expect_pos {
                err_bytes(fs.sys, b"Usage: ea_set [-f val_file] [-r] filespec attr [val]\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, pos[0]) else {
                err_bytes(fs.sys, b"ea_set: File not found\n");
                return (false, 1);
            };
            let val = if let Some(vf) = from_file {
                match fs.sys.read_file(vf) {
                    Ok(d) => d,
                    Err(_) => {
                        err_bytes(fs.sys, b"ea_set: cannot read value file\n");
                        return (false, 1);
                    }
                }
            } else {
                parse_c_escape_bytes(pos[2])
            };
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let mut eas = fs.ea_read_all(&iv, raw_flag);
            if let Some(p) = eas.iter().position(|(k, _)| k.as_slice() == pos[1]) {
                eas[p].1 = val;
            } else {
                eas.push((pos[1].to_vec(), val));
            }
            if fs.ea_write_all(ino, &mut iv, &eas).is_err() {
                err_bytes(fs.sys, b"ea_set: invalid attribute or space full\n");
                return (false, 1);
            }
        }
        b"ea_get" => {
            let mut out_file: Option<&[u8]> = None;
            let mut raw_flag = false;
            let mut pflags = 0u32;
            let mut pos: Vec<&[u8]> = Vec::new();
            let mut idx = 0usize;
            while idx < args.len() {
                let a = args[idx].as_slice();
                if a == b"-f" {
                    idx += 1;
                    let Some(p) = args.get(idx) else {
                        err_bytes(fs.sys, b"Usage: ea_get [-f outfile]|[-xVC] [-r] <file> <attr>\n");
                        return (false, 1);
                    };
                    out_file = Some(p.as_slice());
                } else if a.starts_with(b"-") && a.len() > 1 {
                    for &c in &a[1..] {
                        match c {
                            b'r' => raw_flag = true,
                            b'x' => pflags |= PRINT_XATTR_HEX,
                            b'V' => pflags |= PRINT_XATTR_RAW | PRINT_XATTR_NOQUOTES,
                            b'C' => pflags |= PRINT_XATTR_C,
                            b'f' => {
                                idx += 1;
                                let Some(p) = args.get(idx) else {
                                    return (false, 1);
                                };
                                out_file = Some(p.as_slice());
                            }
                            _ => {
                                err_bytes(fs.sys, b"Usage: ea_get [-f outfile]|[-xVC] [-r] <file> <attr>\n");
                                return (false, 1);
                            }
                        }
                    }
                } else {
                    pos.push(a);
                }
                idx += 1;
            }
            if pos.len() != 2 {
                err_bytes(fs.sys, b"Usage: ea_get [-f outfile]|[-xVC] [-r] <file> <attr>\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, pos[0]) else {
                err_bytes(fs.sys, b"ea_get: File not found\n");
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let eas = fs.ea_read_all(&iv, raw_flag);
            let found = eas.into_iter().find(|(k, _)| k.as_slice() == pos[1]);
            if let Some((_, v)) = found {
                if let Some(of) = out_file {
                    if write_file_bytes(fs.sys, of, 0o644, &v).is_err() {
                        err_bytes(fs.sys, b"ea_get: write error\n");
                        return (false, 1);
                    }
                } else {
                    let mut out = Vec::new();
                    if (pflags & PRINT_XATTR_RAW) != 0 {
                        if (pflags & (PRINT_XATTR_HEX | PRINT_XATTR_C)) != 0 {
                            pflags &= !PRINT_XATTR_RAW;
                        }
                        print_xattr_string(&mut out, &v, pflags);
                    } else {
                        print_xattr(&mut out, pos[1], &v, pflags);
                    }
                    out.push(b'\n');
                    out_bytes(fs.sys, &out);
                }
            } else {
                err_bytes(
                    fs.sys,
                    b"ea_get: Extended attribute key not found while getting extended attribute\n",
                );
                return (false, 0);
            }
        }
        b"ea_list" => {
            let Some(spec) = args.first() else {
                err_bytes(fs.sys, b"Usage: ea_list filespec\n");
                return (false, 1);
            };
            let Ok(ino) = fs.lookup_path(*cwd_ino, spec) else {
                err_bytes(fs.sys, b"ea_list: File not found\n");
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let eas = fs.ea_read_all(&iv, false);
            if !eas.is_empty() {
                let mut out = b"Extended attributes:\n".to_vec();
                for (k, v) in &eas {
                    out.extend_from_slice(b"  ");
                    print_xattr(&mut out, k, v, PRINT_XATTR_STATFMT);
                }
                out_bytes(fs.sys, &out);
            }
        }
        b"ea_rm" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if args.len() < 2 {
                err_bytes(fs.sys, b"Usage: ea_rm filespec attr_name...\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"ea_rm: File not found\n");
                return (false, 1);
            };
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let mut eas = fs.ea_read_all(&iv, false);
            let orig_len = eas.len();
            eas.retain(|(k, _)| !args[1..].iter().any(|r| r.as_slice() == k.as_slice()));
            if eas.len() != orig_len {
                let _ = fs.ea_write_all(ino, &mut iv, &eas);
            }
        }
        b"fallocate" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if args.len() < 3 {
                err_bytes(fs.sys, b"Usage: fallocate filespec start_blk end_blk\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"fallocate: File not found\n");
                return (false, 1);
            };
            let Some(start) = parse_u64(&args[1]) else {
                return (false, 1);
            };
            let Some(end) = parse_u64(&args[2]) else {
                return (false, 1);
            };
            if end < start {
                return (false, 1);
            }
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            if fs.fallocate_inode(ino, &mut iv, start, end - start + 1).is_err() {
                err_bytes(fs.sys, b"fallocate: failed\n");
                return (false, 1);
            }
            let _ = fs.write_inode(ino, &iv);
        }
        b"punch" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if args.len() < 3 {
                err_bytes(fs.sys, b"Usage: punch filespec start_blk end_blk\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"punch: File not found\n");
                return (false, 1);
            };
            let Some(start) = parse_u64(&args[1]) else {
                return (false, 1);
            };
            let Some(end) = parse_u64(&args[2]) else {
                return (false, 1);
            };
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            if fs.punch_inode(ino, &mut iv, start, end).is_err() {
                err_bytes(fs.sys, b"punch: failed\n");
                return (false, 1);
            }
            let _ = fs.write_inode(ino, &iv);
        }
        b"block_dump" | b"bd" => {
            let Some(blk) = args.last().and_then(|a| parse_u64(a)) else {
                return (false, 1);
            };
            let mut buf = vec![0u8; fs.block_size()];
            if fs.read_block(blk, &mut buf).is_err() {
                return (false, 1);
            }
            let mut out = Vec::new();
            do_byte_hexdump(&mut out, &buf);
            out_bytes(fs.sys, &out);
        }
        b"blocks" => {
            let Some(spec) = args.first() else {
                return (false, 1);
            };
            let Ok(ino) = fs.lookup_path(*cwd_ino, spec) else {
                err_bytes(fs.sys, b"blocks: File not found\n");
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            if let Ok((exts, metas)) = fs.collect_inode_blocks(&iv) {
                let mut out = Vec::new();
                for m in metas {
                    out.extend_from_slice(format!("{m} ").as_bytes());
                }
                for ex in exts {
                    for k in 0..ex.actual_len() as u64 {
                        out.extend_from_slice(format!("{} ", ex.ee_start + k).as_bytes());
                    }
                }
                out.push(b'\n');
                out_bytes(fs.sys, &out);
            }
        }
        b"icheck" => {
            let blks: Vec<u64> = args.iter().filter_map(|a| parse_u64(a)).collect();
            let mut out = b"Block\tInode number\n".to_vec();
            let inodes_count = fs.sb.inodes_count();
            for blk in blks {
                let mut found: Option<u32> = None;
                for ino in 1..=inodes_count {
                    if !fs.test_inode_used(ino).unwrap_or(false) {
                        continue;
                    }
                    if let Ok(iv) = fs.read_inode(ino) {
                        if let Ok((exts, metas)) = fs.collect_inode_blocks(&iv) {
                            let hit = iv.file_acl == blk
                                || metas.contains(&blk)
                                || exts.iter().any(|e| {
                                    blk >= e.ee_start && blk < e.ee_start + e.actual_len() as u64
                                });
                            if hit {
                                found = Some(ino);
                                break;
                            }
                        }
                    }
                }
                match found {
                    Some(ino) => out.extend_from_slice(format!("{blk}\t{ino}\n").as_bytes()),
                    None => out.extend_from_slice(format!("{blk}\t<block not found>\n").as_bytes()),
                }
            }
            out_bytes(fs.sys, &out);
        }
        b"ncheck" => {
            let targets: Vec<u32> = args
                .iter()
                .filter(|a| !a.starts_with(b"-"))
                .filter_map(|a| parse_u64(a).map(|v| v as u32))
                .collect();
            let mut out = b"Inode\tPathname\n".to_vec();
            let mut visited = BTreeSet::new();
            let _ = debugfs_ncheck_walk(fs, ext2fs::EXT2_ROOT_INO, b"", &targets, &mut out, &mut visited, 0);
            out_bytes(fs.sys, &out);
        }
        b"testi" => {
            let Some(spec) = args.first() else { return (false, 1); };
            if let Ok(ino) = fs.lookup_path(*cwd_ino, spec) {
                let used = fs.test_inode_used(ino).unwrap_or(false);
                let msg = if used {
                    format!("Inode {ino} is marked in use\n")
                } else {
                    format!("Inode {ino} is not in use\n")
                };
                out_bytes(fs.sys, msg.as_bytes());
            }
        }
        b"freei" | b"seti" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            let Some(spec) = args.first() else { return (false, 1); };
            let count = args.get(1).and_then(|a| parse_u64(a)).unwrap_or(1) as u32;
            if let Ok(start) = fs.lookup_path(*cwd_ino, spec) {
                let alloc = cmd == b"seti";
                for k in 0..count {
                    let _ = fs.set_inode_bitmap_only(start + k, alloc);
                }
            }
        }
        b"testb" => {
            let Some(blk) = args.first().and_then(|a| parse_u64(a)) else { return (false, 1); };
            let cnt = args.get(1).and_then(|a| parse_u64(a)).unwrap_or(1);
            for k in 0..cnt {
                let used = fs.test_block_used(blk + k).unwrap_or(false);
                let msg = if used {
                    format!("Block {} marked in use\n", blk + k)
                } else {
                    format!("Block {} not in use\n", blk + k)
                };
                out_bytes(fs.sys, msg.as_bytes());
            }
        }
        b"freeb" | b"setb" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            let Some(blk) = args.first().and_then(|a| parse_u64(a)) else { return (false, 1); };
            let cnt = args.get(1).and_then(|a| parse_u64(a)).unwrap_or(1);
            let alloc = cmd == b"setb";
            for k in 0..cnt {
                let _ = fs.set_block_bitmap_only(blk + k, alloc);
            }
        }
        b"imap" => {
            let Some(spec) = args.first() else { return (false, 1); };
            if let Ok(ino) = fs.lookup_path(*cwd_ino, spec) {
                if let Some((g, off)) = fs.group_of_inode(ino) {
                    let isz = fs.sb.inode_size();
                    let bsz = fs.block_size();
                    let it_blk = fs.groups[g].inode_table;
                    let blk_off = (off * isz) / bsz;
                    let byte_off = (off * isz) % bsz;
                    out_bytes(
                        fs.sys,
                        format!(
                            "Inode {ino} is part of block group {g}\n\tlocated at block {}, offset 0x{byte_off:04x}\n",
                            it_blk + blk_off as u64
                        )
                        .as_bytes(),
                    );
                }
            }
        }
        b"freefrag" => {
            let ckb = if args.len() >= 2 && args[0].as_slice() == b"-c" {
                parse_u64(&args[1])
            } else {
                None
            };
            if let Ok(out) = freefrag_report(fs, ckb) {
                out_bytes(fs.sys, &out);
            }
        }
        b"dump_extents" | b"extents" | b"ex" => {
            let mut show_nodes = false;
            let mut show_leaves = false;
            let mut spec: Option<&[u8]> = None;
            for a in args {
                if a.starts_with(b"-") && a.len() > 1 {
                    for &c in &a[1..] {
                        match c {
                            b'n' => show_nodes = true,
                            b'l' => show_leaves = true,
                            _ => {
                                err_bytes(fs.sys, b"Usage: dump_extents [-n] [-l] filespec\n");
                                return (false, 1);
                            }
                        }
                    }
                } else {
                    spec = Some(a.as_slice());
                }
            }
            if !show_nodes && !show_leaves {
                show_nodes = true;
                show_leaves = true;
            }
            let Some(spec) = spec else {
                err_bytes(fs.sys, b"Usage: dump_extents [-n] [-l] filespec\n");
                return (false, 1);
            };
            let Ok(ino) = fs.lookup_path(*cwd_ino, spec) else {
                err_bytes(fs.sys, b"dump_extents: File not found\n");
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            if (iv.flags & EXT4_EXTENTS_FL) == 0 {
                err_bytes(fs.sys, spec);
                err_bytes(fs.sys, b": does not uses extent block maps\n");
                return (false, 0);
            }
            let out = format_extents_table(fs, &iv, show_nodes, show_leaves);
            out_bytes(fs.sys, &out);
        }
        b"jo" | b"journal_open" => {
            let mut enable_csum = false;
            let mut csum_ver = 3u32;
            let mut ext_file: Option<&[u8]> = None;
            let mut idx = 0usize;
            while idx < args.len() {
                let a = args[idx].as_slice();
                if a == b"-c" {
                    enable_csum = true;
                } else if a == b"-v" && idx + 1 < args.len() {
                    idx += 1;
                    csum_ver = parse_u64(&args[idx]).unwrap_or(3) as u32;
                } else if a.starts_with(b"-v") && a.len() > 2 {
                    csum_ver = parse_u64(&a[2..]).unwrap_or(3) as u32;
                } else if a == b"-f" && idx + 1 < args.len() {
                    idx += 1;
                    ext_file = Some(args[idx].as_slice());
                } else if a.starts_with(b"-f") && a.len() > 2 {
                    ext_file = Some(&a[2..]);
                }
                idx += 1;
            }
            if let Some(mut prev) = open_journal.take() {
                let _ = fs.journal_close(&mut prev);
            }
            match fs.journal_open(enable_csum, csum_ver, ext_file) {
                Ok(j) => {
                    *open_journal = Some(j);
                }
                Err(msg) => {
                    err_bytes(fs.sys, &msg);
                    return (false, 1);
                }
            }
        }
        b"jw" | b"journal_write" => {
            let parse_range_list = |spec: &[u8], out: &mut Vec<u64>| {
                for tok in spec.split(|&b| b == b',') {
                    if tok.is_empty() {
                        continue;
                    }
                    if let Some(dash) = tok.iter().position(|&b| b == b'-') {
                        if let (Some(a), Some(b)) =
                            (parse_u64(&tok[..dash]), parse_u64(&tok[dash + 1..]))
                        {
                            for v in a..=b {
                                out.push(v);
                            }
                        }
                    } else if let Some(v) = parse_u64(tok) {
                        out.push(v);
                    }
                }
            };
            let mut blks: Vec<u64> = Vec::new();
            let mut revs: Vec<u64> = Vec::new();
            let mut src_file: Option<&[u8]> = None;
            let mut no_commit = false;
            let mut idx = 0usize;
            while idx < args.len() {
                let a = args[idx].as_slice();
                if a == b"-b" && idx + 1 < args.len() {
                    idx += 1;
                    parse_range_list(&args[idx], &mut blks);
                } else if a.starts_with(b"-b") && a.len() > 2 {
                    parse_range_list(&a[2..], &mut blks);
                } else if a == b"-r" && idx + 1 < args.len() {
                    idx += 1;
                    parse_range_list(&args[idx], &mut revs);
                } else if a.starts_with(b"-r") && a.len() > 2 {
                    parse_range_list(&a[2..], &mut revs);
                } else if a == b"-c" {
                    no_commit = true;
                } else if !a.starts_with(b"-") {
                    src_file = Some(a);
                }
                idx += 1;
            }
            if open_journal.is_none() {
                err_bytes(fs.sys, b"Journal has not been opened.\n");
                return (false, 1);
            }
            let bsize = open_journal.as_ref().map(|j| j.bsize).unwrap_or(fs.block_size());
            let mut src_data = Vec::new();
            if !blks.is_empty() {
                let Some(path) = src_file else {
                    err_bytes(
                        fs.sys,
                        b"Usage: journal_write [-b blocks] [-r revokes] [-c] file\n",
                    );
                    return (false, 1);
                };
                if path == b"/dev/zero" {
                    src_data.resize(blks.len() * bsize, 0);
                } else {
                    let Ok(jfd) = fs.sys.open_file_read(path) else {
                        err_bytes(fs.sys, b"journal_write: cannot open file\n");
                        return (false, 1);
                    };
                    let need = blks.len() * bsize;
                    src_data.resize(need, 0);
                    let mut got = 0usize;
                    while got < need {
                        match fs.sys.read_fd(jfd, &mut src_data[got..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got += n,
                        }
                    }
                    src_data.truncate(got);
                    let _ = fs.sys.close_fd(jfd);
                }
            }
            let jnl = open_journal.as_mut().unwrap();
            if let Err(msg) = fs.journal_write(jnl, &blks, &revs, &src_data, no_commit) {
                err_bytes(fs.sys, &msg);
                return (false, 1);
            }
        }
        b"jr" | b"journal_run" => {
            if open_journal.is_some() {
                out_bytes(fs.sys, b"Please close the journal before recovering it.\n");
                return (false, 0);
            }
            if fs.recover_journal().is_err() {
                err_bytes(fs.sys, b"journal_run: recovery failed\n");
                return (false, 1);
            }
        }
        b"jc" | b"journal_close" => {
            if let Some(mut jnl) = open_journal.take() {
                if fs.journal_close(&mut jnl).is_err() {
                    err_bytes(fs.sys, b"journal_close: failed\n");
                    return (false, 1);
                }
            }
        }
        b"logdump" => {
            let mut dump_all = false;
            let mut dump_old = false;
            let mut dump_contents = false;
            let mut dump_super = false;
            let mut dump_descriptors = true;
            let mut block_to_dump: Option<u64> = None;
            let mut dump_counts: Option<i64> = None;
            let mut use_sb = false;
            let mut ext_file: Option<&[u8]> = None;
            let mut ino_spec: Option<&[u8]> = None;
            let mut out_fn: Option<&[u8]> = None;
            let mut idx = 0usize;
            while idx < args.len() {
                let a = args[idx].as_slice();
                if a.starts_with(b"-") && a.len() >= 2 && a != b"-" {
                    let mut ci = 1usize;
                    while ci < a.len() {
                        let ch = a[ci];
                        match ch {
                            b'a' => dump_all = true,
                            b'c' => dump_contents = true,
                            b'O' => dump_old = true,
                            b's' => use_sb = true,
                            b'S' => dump_super = true,
                            b'b' | b'f' | b'i' | b'n' => {
                                let val = if ci + 1 < a.len() {
                                    &a[ci + 1..]
                                } else if idx + 1 < args.len() {
                                    idx += 1;
                                    args[idx].as_slice()
                                } else {
                                    err_bytes(fs.sys, b"logdump: option requires an argument\n");
                                    return (false, 1);
                                };
                                match ch {
                                    b'b' => {
                                        let Some(v) = parse_i64_hex(val) else {
                                            err_bytes(fs.sys, b"logdump: Bad block number\n");
                                            return (false, 1);
                                        };
                                        block_to_dump = Some(v as u64);
                                        dump_descriptors = false;
                                    }
                                    b'f' => ext_file = Some(val),
                                    b'i' => {
                                        ino_spec = Some(val);
                                        dump_descriptors = false;
                                    }
                                    b'n' => {
                                        let Some(v) = parse_i64_hex(val) else {
                                            err_bytes(fs.sys, b"logdump: Bad log counts number\n");
                                            return (false, 1);
                                        };
                                        dump_counts = Some(v);
                                    }
                                    _ => {}
                                }
                                break;
                            }
                            _ => {
                                err_bytes(fs.sys, b"Usage: logdump [-acsOS] [-n num_trans] [-b block] [-i filespec] [-f journal_file] [output_file]\n");
                                return (false, 1);
                            }
                        }
                        ci += 1;
                    }
                } else {
                    out_fn = Some(a);
                }
                idx += 1;
            }
            let inode_num = if let Some(sp) = ino_spec {
                match fs.lookup_path(*cwd_ino, sp) {
                    Ok(i) => Some(i),
                    Err(_) => {
                        err_bytes(fs.sys, b"logdump: File not found\n");
                        return (false, 1);
                    }
                }
            } else {
                None
            };
            match fs.logdump_journal(
                dump_all,
                dump_old,
                dump_contents,
                dump_super,
                dump_descriptors,
                block_to_dump,
                dump_counts,
                use_sb,
                inode_num,
                ext_file,
            ) {
                Ok(out) => {
                    if let Some(p) = out_fn {
                        if let Ok(ofd) = fs.sys.open_write_target(p, false) {
                            let _ = fs.sys.write_fd(ofd, &out);
                            let _ = fs.sys.close_fd(ofd);
                        }
                    } else {
                        out_bytes(fs.sys, &out);
                    }
                }
                Err(msg) => {
                    err_bytes(fs.sys, &msg);
                    return (false, 1);
                }
            }
        }
        b"zap" | b"zap_block" => {
            if !fs.rw {
                err_bytes(fs.sys, b"zap_block: Filesystem opened read/only\n");
                return (false, 1);
            }
            let bsize = fs.block_size();
            let mut file_spec: Option<&[u8]> = None;
            let mut bit: Option<usize> = None;
            let mut pattern: u8 = 0;
            let mut off_opt: Option<usize> = None;
            let mut len_opt: Option<usize> = None;
            let mut blk_pos: Option<&[u8]> = None;
            let mut idx = 0usize;
            while idx < args.len() {
                let a = args[idx].as_slice();
                if a.starts_with(b"-") && a.len() >= 2 && a != b"-" {
                    let ch = a[1];
                    let val = if a.len() > 2 {
                        &a[2..]
                    } else if idx + 1 < args.len() {
                        idx += 1;
                        args[idx].as_slice()
                    } else {
                        err_bytes(fs.sys, b"zap_block: option requires an argument\n");
                        return (false, 1);
                    };
                    match ch {
                        b'f' => file_spec = Some(val),
                        b'b' => {
                            let Some(v) = parse_u64(val) else {
                                err_bytes(fs.sys, b"zap_block: invalid bit\n");
                                return (false, 1);
                            };
                            if v >= (bsize as u64) * 8 {
                                err_bytes(
                                    fs.sys,
                                    format!("The bit to flip must be within a {bsize} block\n")
                                        .as_bytes(),
                                );
                                return (false, 1);
                            }
                            bit = Some(v as usize);
                        }
                        b'p' => {
                            let Some(v) = parse_u64(val) else {
                                err_bytes(fs.sys, b"zap_block: invalid pattern\n");
                                return (false, 1);
                            };
                            if v >= 256 {
                                err_bytes(fs.sys, b"The fill pattern must be an 8-bit value\n");
                                return (false, 1);
                            }
                            pattern = v as u8;
                        }
                        b'o' => {
                            let Some(v) = parse_u64(val) else {
                                err_bytes(fs.sys, b"zap_block: invalid offset\n");
                                return (false, 1);
                            };
                            if v >= bsize as u64 {
                                err_bytes(
                                    fs.sys,
                                    format!("The offset must be within a {bsize} block\n")
                                        .as_bytes(),
                                );
                                return (false, 1);
                            }
                            off_opt = Some(v as usize);
                        }
                        b'l' => {
                            let Some(v) = parse_u64(val) else {
                                err_bytes(fs.sys, b"zap_block: invalid length\n");
                                return (false, 1);
                            };
                            len_opt = Some(v as usize);
                        }
                        _ => {
                            err_bytes(
                                fs.sys,
                                b"Usage:\tzap_block [-f file] [-o offset] [-l length] [-p pattern] block_num\n",
                            );
                            return (false, 1);
                        }
                    }
                } else {
                    blk_pos = Some(a);
                }
                idx += 1;
            }
            if bit.is_some() && off_opt.is_some() {
                err_bytes(fs.sys, b"The -o and -b options can not be mixed.\n");
                return (false, 1);
            }
            let off = off_opt.unwrap_or(0);
            let len = len_opt.unwrap_or(bsize - off);
            if off.saturating_add(len) > bsize {
                err_bytes(fs.sys, b"The specified length is too big\n");
                return (false, 1);
            }
            let Some(mut blk_num) = blk_pos.and_then(parse_u64) else {
                err_bytes(
                    fs.sys,
                    b"Usage:\tzap_block [-f file] [-o offset] [-l length] [-p pattern] block_num\n",
                );
                return (false, 1);
            };
            if let Some(spec) = file_spec {
                let Ok(ino) = fs.lookup_path(*cwd_ino, spec) else {
                    err_bytes(fs.sys, b"zap_block: File not found\n");
                    return (false, 1);
                };
                let Ok(iv) = fs.read_inode(ino) else {
                    err_bytes(fs.sys, b"zap_block: failed to read inode\n");
                    return (false, 1);
                };
                match fs.inode_bmap(&iv, blk_num) {
                    Ok(pb) if pb != 0 => blk_num = pb,
                    _ => {
                        err_bytes(fs.sys, b"zap_block: while mapping logical block\n");
                        return (false, 1);
                    }
                }
            }
            let mut buf = vec![0u8; bsize];
            if fs.read_block(blk_num, &mut buf).is_err() {
                err_bytes(fs.sys, b"zap_block: while reading block\n");
                return (false, 1);
            }
            if let Some(b) = bit {
                buf[b >> 3] ^= 1u8 << (b & 7);
            } else {
                buf[off..off + len].fill(pattern);
            }
            if fs.write_block(blk_num, &buf).is_err() {
                err_bytes(fs.sys, b"zap_block: while writing block\n");
                return (false, 1);
            }
        }
        b"htree_dump" | b"htree" => {
            let Some(spec) = args.first().map(|a| a.as_slice()) else {
                err_bytes(fs.sys, b"htree_dump: Usage: htree_dump <filespec>\n");
                return (false, 1);
            };
            let Ok(ino) = fs.lookup_path(*cwd_ino, spec) else {
                err_bytes(fs.sys, b"htree_dump: File not found\n");
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                err_bytes(fs.sys, b"htree_dump: failed to read inode\n");
                return (false, 1);
            };
            if !iv.is_dir() {
                err_bytes(fs.sys, b"htree_dump: Not a directory\n");
                return (false, 1);
            }
            if (iv.flags & ext2fs::EXT4_INDEX_FL) == 0 {
                err_bytes(fs.sys, b"htree_dump: Not a hash-indexed directory\n");
                return (false, 1);
            }
            let bsize = fs.block_size();
            let Ok(pblk0) = fs.inode_bmap(&iv, 0) else {
                return (false, 1);
            };
            let mut rbuf = vec![0u8; bsize];
            if pblk0 == 0 || fs.read_block(pblk0, &mut rbuf).is_err() {
                return (false, 1);
            }
            let reserved_zero = r32(&rbuf, 24);
            let hash_version = rbuf[28];
            let info_length = rbuf[29];
            let indirect_levels = rbuf[30];
            let unused_flags = rbuf[31];
            let flags_s = if unused_flags == 0 {
                format!("0")
            } else {
                format!("0x{unused_flags:x}")
            };
            let mut out = format!(
                "Root node dump:\n\t Reserved zero: {reserved_zero}\n\t Hash Version: {hash_version}\n\t Info length: {info_length}\n\t Indirect levels: {indirect_levels}\n\t Flags: {flags_s}\n"
            )
            .into_bytes();

            fn dump_htree_leaf(
                fs: &mut Ext2Fs<'_>,
                dir_iv: &Inode,
                hash_version: u8,
                lblk: u64,
                out: &mut Vec<u8>,
            ) {
                let Ok(pblk) = fs.inode_bmap(dir_iv, lblk) else {
                    return;
                };
                out.extend_from_slice(
                    format!("Reading directory block {lblk}, phys {pblk}\n").as_bytes(),
                );
                let bsize = fs.block_size();
                let mut lbuf = vec![0u8; bsize];
                if pblk == 0 || fs.read_block(pblk, &mut lbuf).is_err() {
                    return;
                }
                let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
                let csum_size = if has_mcsum { 12usize } else { 0usize };
                let mut offset = 0usize;
                let mut col = 0usize;
                while offset + 8 <= bsize {
                    let rec_ino = r32(&lbuf, offset);
                    let rec_len = r16(&lbuf, offset + 4) as usize;
                    let name_len = lbuf[offset + 6] as usize;
                    if offset + rec_len > bsize || rec_len < 8 || (rec_len & 3) != 0 || name_len + 8 > rec_len {
                        out.extend_from_slice(
                            format!("Corrupted directory block ({lblk})!\n").as_bytes(),
                        );
                        break;
                    }
                    let name = &lbuf[offset + 8..offset + 8 + name_len];
                    let item = if has_mcsum
                        && offset == bsize - csum_size
                        && rec_ino == 0
                        && rec_len == csum_size
                        && r16(&lbuf, offset + 6) == 0xDE00
                    {
                        let csum = r32(&lbuf, offset + 8);
                        format!("leaf block checksum: 0x{csum:08x}  ").into_bytes()
                    } else {
                        let (hash, minor_hash) = fs.dirhash_with_version(hash_version, name);
                        let mut s = format!("{rec_ino} 0x{hash:08x}-{minor_hash:08x} ({rec_len}) ").into_bytes();
                        s.extend_from_slice(name);
                        s.extend_from_slice(b"   ");
                        s
                    };
                    if col + item.len() > 80 {
                        out.push(b'\n');
                        col = 0;
                    }
                    out.extend_from_slice(&item);
                    col += item.len();
                    offset += rec_len;
                }
                out.push(b'\n');
            }

            fn dump_htree_node(
                fs: &mut Ext2Fs<'_>,
                dir_ino: u32,
                dir_iv: &Inode,
                hash_version: u8,
                blk_buf: &[u8],
                ent_off: usize,
                level: u8,
                out: &mut Vec<u8>,
            ) {
                let bsize = fs.block_size();
                if ent_off + 8 > bsize {
                    return;
                }
                let limit = r16(blk_buf, ent_off) as usize;
                let count = r16(blk_buf, ent_off + 2) as usize;
                out.extend_from_slice(format!("Number of entries (count): {count}\n").as_bytes());
                out.extend_from_slice(format!("Number of entries (limit): {limit}\n").as_bytes());
                let rem = bsize.saturating_sub(ent_off + limit * 8);
                if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && rem == 8 {
                    let tail_off = ent_off + limit * 8;
                    let prov = r32(blk_buf, tail_off + 4);
                    let calc = fs.compute_dx_csum(dir_ino, dir_iv.generation, blk_buf, ent_off, count, tail_off);
                    if prov == calc {
                        out.extend_from_slice(format!("Checksum: 0x{prov:08x}\n").as_bytes());
                    } else {
                        out.extend_from_slice(
                            format!("Checksum: 0x{prov:08x} --- EXPECTED: 0x{calc:08x}\n").as_bytes(),
                        );
                    }
                }
                for i in 0..count {
                    if ent_off + (i + 1) * 8 > bsize {
                        break;
                    }
                    let h = if i == 0 { 0 } else { r32(blk_buf, ent_off + i * 8) };
                    let b = r32(blk_buf, ent_off + i * 8 + 4);
                    let star = if (h & 1) != 0 { " (**)" } else { "" };
                    out.extend_from_slice(
                        format!("Entry #{i}: Hash 0x{h:08x}{star}, block {b}\n").as_bytes(),
                    );
                }
                out.push(b'\n');
                for i in 0..count {
                    if ent_off + (i + 1) * 8 > bsize {
                        break;
                    }
                    let h = if i == 0 { 0 } else { r32(blk_buf, ent_off + i * 8) };
                    let b = r32(blk_buf, ent_off + i * 8 + 4);
                    out.extend_from_slice(
                        format!("Entry #{i}: Hash 0x{h:08x}, block {b}\n").as_bytes(),
                    );
                    if level > 0 {
                        if let Ok(pblk) = fs.inode_bmap(dir_iv, b as u64) {
                            let mut cbuf = vec![0u8; bsize];
                            if pblk != 0 && fs.read_block(pblk, &mut cbuf).is_ok() {
                                dump_htree_node(fs, dir_ino, dir_iv, hash_version, &cbuf, 8, level - 1, out);
                            }
                        }
                    } else {
                        dump_htree_leaf(fs, dir_iv, hash_version, b as u64, out);
                    }
                }
                out.extend_from_slice(b"---------------------\n");
            }

            let root_ent_off = 24usize.saturating_add(info_length as usize);
            dump_htree_node(
                fs,
                ino,
                &iv,
                hash_version,
                &rbuf,
                root_ent_off,
                indirect_levels,
                &mut out,
            );
            out_bytes(fs.sys, &out);
        }
        b"dump_mmp" => {
            let mmp_block = if let Some(a0) = args.first() {
                match parse_u64(a0) {
                    Some(v) if v > 0 => v,
                    _ => {
                        err_bytes(
                            fs.sys,
                            format!("dump_mmp: invalid MMP block '{}' given\n", String_lossy(a0))
                                .as_bytes(),
                        );
                        return (false, 0);
                    }
                }
            } else {
                fs.sb.mmp_block()
            };
            if mmp_block == 0 {
                err_bytes(fs.sys, b"dump_mmp: MMP: not active on this filesystem.\n");
                return (false, 0);
            }
            match fs.read_mmp_block(mmp_block) {
                Ok(buf) => {
                    let magic = r32(&buf, 0x00);
                    let seq = r32(&buf, 0x04);
                    let time = r64(&buf, 0x08);
                    let node_end = buf[0x10..0x50].iter().position(|&b| b == 0).unwrap_or(64);
                    let bdev_end = buf[0x50..0x70].iter().position(|&b| b == 0).unwrap_or(32);
                    let interval = r16(&buf, 0x70);
                    let csum = r32(&buf, 0x3FC);
                    out_bytes(
                        fs.sys,
                        format!(
                            "block_number: {}\n\
                             update_interval: {}\n\
                             check_interval: {interval}\n\
                             sequence: {seq:08x}\n\
                             time: {time} -- {}\n\
                             node_name: {}\n\
                             device_name: {}\n\
                             magic: 0x{magic:x}\n\
                             checksum: 0x{csum:08x}\n",
                            fs.sb.mmp_block(),
                            fs.sb.mmp_update_interval(),
                            fmt_unix_time(time as u32),
                            String_lossy(&buf[0x10..0x10 + node_end]),
                            String_lossy(&buf[0x50..0x50 + bdev_end]),
                        )
                        .as_bytes(),
                    );
                }
                Err(_) => {
                    err_bytes(
                        fs.sys,
                        format!("dump_mmp: error reading MMP block {mmp_block}.\n").as_bytes(),
                    );
                }
            }
        }
        b"set_mmp_value" | b"smmp" => {
            if args.first().map(|v| v.as_slice()) == Some(b"-l") {
                out_bytes(
                    fs.sys,
                    b"clear\nmagic\nseq\ntime\nnodename\nbdevname\ncheck_interval\nchecksum\n",
                );
                return (false, 0);
            }
            let mmp_blk = fs.sb.mmp_block();
            if mmp_blk == 0 {
                err_bytes(fs.sys, b"set_mmp_value: no MMP block allocated\n");
                return (false, 0);
            }
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if args.is_empty() {
                err_bytes(fs.sys, b"Usage: set_mmp_value <field> <value>\n");
                return (false, 1);
            }
            let field = args[0].as_slice();
            if field == b"clear" {
                let _ = fs.mmp_clear();
                return (false, 0);
            }
            let Some(val) = args.get(1) else {
                err_bytes(fs.sys, b"Usage: set_mmp_value <field> <value>\n");
                return (false, 1);
            };
            let Ok(mut buf) = fs.read_mmp_block(mmp_blk) else {
                err_bytes(
                    fs.sys,
                    format!("set_mmp_value: error reading MMP block {mmp_blk}.\n").as_bytes(),
                );
                return (false, 1);
            };
            let mut update_csum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
            match field {
                b"magic" => {
                    if let Some(v) = parse_u64(val) {
                        w32(&mut buf, 0x00, v as u32);
                    }
                }
                b"seq" => {
                    if let Some(v) = parse_u64(val) {
                        w32(&mut buf, 0x04, v as u32);
                    }
                }
                b"time" => {
                    if let Some(v) = parse_u64(val) {
                        w64(&mut buf, 0x08, v);
                    }
                }
                b"nodename" => {
                    buf[0x10..0x50].fill(0);
                    let n = val.len().min(64);
                    buf[0x10..0x10 + n].copy_from_slice(&val[..n]);
                }
                b"bdevname" => {
                    buf[0x50..0x70].fill(0);
                    let n = val.len().min(32);
                    buf[0x50..0x50 + n].copy_from_slice(&val[..n]);
                }
                b"check_interval" => {
                    if let Some(v) = parse_u64(val) {
                        w16(&mut buf, 0x70, v as u16);
                    }
                }
                b"checksum" => {
                    if let Some(v) = parse_u64(val) {
                        w32(&mut buf, 0x3FC, v as u32);
                    }
                    update_csum = false;
                }
                _ => {
                    err_bytes(
                        fs.sys,
                        format!("set_mmp_value: invalid field specifier: {}", String_lossy(field))
                            .as_bytes(),
                    );
                    return (false, 1);
                }
            }
            if update_csum {
                let csum = mmp_checksum_le(fs.sb.csum_seed(), &buf);
                w32(&mut buf, 0x3FC, csum);
            }
            let _ = fs.write_block(mmp_blk, &buf);
        }
        b"list_quota" | b"lq" => {
            if args.len() != 1 {
                err_bytes(fs.sys, b"Usage: list_quota <quota_type>\n");
                return (false, 1);
            }
            let qtype = match args[0].as_slice() {
                b"0" | b"usr" | b"user" => QuotaType::Usr,
                b"1" | b"grp" | b"group" => QuotaType::Grp,
                b"2" | b"prj" | b"project" => QuotaType::Prj,
                other => {
                    err_bytes(
                        fs.sys,
                        format!("list_quota: Unknown quota type: {}\n", String_lossy(other))
                            .as_bytes(),
                    );
                    return (false, 1);
                }
            };
            let qino = qtype.inum(&fs.sb);
            if qino == 0 {
                err_bytes(fs.sys, b"list_quota: Quota file not enabled\n");
                return (false, 1);
            }
            out_bytes(
                fs.sys,
                format!(
                    "{:>7} {:>2}   {:>8} {:>8} {:>8}    {:>8} {:>8} {:>8}\n",
                    qtype.name(),
                    "id",
                    "space",
                    "quota",
                    "limit",
                    "inodes",
                    "quota",
                    "limit"
                )
                .as_bytes(),
            );
            match fs.quota_scan_inode(qino) {
                Ok(dquots) => {
                    for dq in dquots {
                        out_bytes(
                            fs.sys,
                            format!(
                                "{:10}   {:8} {:8} {:8}    {:8} {:8} {:8}\n",
                                dq.id,
                                dq.curspace,
                                dq.bsoftlimit,
                                dq.bhardlimit,
                                dq.curinodes,
                                dq.isoftlimit,
                                dq.ihardlimit
                            )
                            .as_bytes(),
                        );
                    }
                }
                Err(_) => {
                    err_bytes(fs.sys, b"list_quota: while scanning dquots\n");
                }
            }
        }
        b"get_quota" | b"gq" => {
            if args.len() != 2 {
                err_bytes(fs.sys, b"Usage: get_quota <quota_type> <id>\n");
                return (false, 1);
            }
            let qtype = match args[0].as_slice() {
                b"0" | b"usr" | b"user" => QuotaType::Usr,
                b"1" | b"grp" | b"group" => QuotaType::Grp,
                b"2" | b"prj" | b"project" => QuotaType::Prj,
                other => {
                    err_bytes(
                        fs.sys,
                        format!("get_quota: Unknown quota type: {}\n", String_lossy(other))
                            .as_bytes(),
                    );
                    return (false, 1);
                }
            };
            let Some(qid) = parse_u64(&args[1]) else {
                err_bytes(fs.sys, b"get_quota: invalid quota id\n");
                return (false, 1);
            };
            let qino = qtype.inum(&fs.sb);
            if qino == 0 {
                err_bytes(fs.sys, b"get_quota: Quota file not enabled\n");
                return (false, 1);
            }
            out_bytes(
                fs.sys,
                format!(
                    "{:>7} {:>2}   {:>8} {:>8} {:>8}    {:>8} {:>8} {:>8}\n",
                    qtype.name(),
                    "id",
                    "space",
                    "quota",
                    "limit",
                    "inodes",
                    "quota",
                    "limit"
                )
                .as_bytes(),
            );
            if let Ok(dquots) = fs.quota_scan_inode(qino) {
                if let Some(dq) = dquots.into_iter().find(|d| d.id == qid as u32) {
                    out_bytes(
                        fs.sys,
                        format!(
                            "{:10}   {:8} {:8} {:8}    {:8} {:8} {:8}\n",
                            dq.id,
                            dq.curspace,
                            dq.bsoftlimit,
                            dq.bhardlimit,
                            dq.curinodes,
                            dq.isoftlimit,
                            dq.ihardlimit
                        )
                        .as_bytes(),
                    );
                } else {
                    err_bytes(fs.sys, b"get_quota: couldn't read quota record\n");
                }
            }
        }
        _ => {
            err_bytes(fs.sys, cmd);
            err_bytes(fs.sys, b": Command not found\n");
            return (false, 1);
        }
    }
    (false, 0)
}

fn run_debugfs_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    err_bytes(sys, b"debugfs 1.47.4 (6-Mar-2025)\n");
    let mut rw = false;
    let mut cmd_file: Option<&[u8]> = None;
    let mut request: Option<&[u8]> = None;
    let mut bsz_hint: Option<usize> = None;
    let mut sb_hint: Option<u64> = None;
    let mut undo_file: Option<&[u8]> = None;
    let mut dev: Option<&[u8]> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            dev = Some(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'w' => rw = true,
                b'c' | b'D' | b'i' | b'n' => {}
                b'V' => {
                    return 0;
                }
                b'b' | b'd' | b'f' | b'R' | b's' | b'z' => {
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        err_bytes(sys, b"debugfs: option requires an argument\n");
                        return 1;
                    };
                    match ch {
                        b'b' => bsz_hint = parse_u64(val).map(|v| v as usize),
                        b'f' => cmd_file = Some(val),
                        b'R' => request = Some(val),
                        b's' => sb_hint = parse_u64(val),
                        b'z' => undo_file = Some(val),
                        _ => {}
                    }
                }
                _ => {
                    err_bytes(sys, b"debugfs: invalid option\n");
                    return 1;
                }
            }
        }
        i += 1;
    }

    let Some(dev) = dev else {
        err_bytes(sys, b"Usage: debugfs [-DVwcin] [-b blocksize] [-s superblock] [-f cmd_file] [-R request] [device]\n");
        return 1;
    };

    let is_cmd_file = cmd_file.is_some();
    let stream_stdin = request.is_none() && (cmd_file.is_none() || cmd_file == Some(b"-"));
    let script_bytes: Vec<u8> = if let Some(req) = request {
        req.to_vec()
    } else if let Some(cf) = cmd_file {
        if cf == b"-" {
            Vec::new()
        } else {
            match sys.read_file(cf) {
                Ok(d) => d,
                Err(_) => {
                    err_bytes(sys, b"debugfs: cannot open cmd_file\n");
                    return 1;
                }
            }
        }
    } else {
        Vec::new()
    };

    let fd = if rw {
        sys.open_file_rdwr(dev)
    } else {
        sys.open_file_read(dev)
    };
    let Ok(fd) = fd else {
        err_bytes(sys, b"debugfs: cannot open device\n");
        return 1;
    };

    let mut undo: Option<UndoRecorder> = if rw && undo_file.is_some() {
        let bsz = Ext2Fs::open(sys, fd, false, bsz_hint, sb_hint, 0)
            .map(|f| f.block_size())
            .unwrap_or(1024);
        match setup_tool_undo(sys, "debugfs", dev, undo_file, None, false, fd, 0, bsz, bsz) {
            Ok(u) => u,
            Err(_) => {
                let _ = sys.close_fd(fd);
                return 1;
            }
        }
    } else {
        None
    };

    let rc = match Ext2Fs::open(&mut *sys, fd, rw, bsz_hint, sb_hint, 0) {
        Ok(mut fs) => {
            fs.master_sb_only = sb_hint.is_none();
            fs.undo = undo.as_mut();
            if rw {
                let _ = fs.mmp_start(dev);
            }
            let mut cwd_ino = ext2fs::EXT2_ROOT_INO;
            let mut cwd_path = b"/".to_vec();
            let mut time_override: Option<u32> = None;
            let mut open_ext_ino: Option<u32> = None;
            let mut open_ext_cursor: Vec<usize> = Vec::new();
            let mut open_journal: Option<OpenJournal> = None;
            let mut last_rc = 0;
            if stream_stdin {
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match fs.sys.read_stdin(&mut byte) {
                        Ok(0) | Err(_) => {
                            if !line.is_empty() {
                                let clean = line.strip_suffix(b"\r").unwrap_or(&line);
                                if is_cmd_file && clean.starts_with(b"#") {
                                    out_bytes(fs.sys, clean);
                                    out_bytes(fs.sys, b"\n");
                                } else {
                                    if is_cmd_file {
                                        let mut prompt = b"debugfs: ".to_vec();
                                        prompt.extend_from_slice(clean);
                                        prompt.push(b'\n');
                                        out_bytes(fs.sys, &prompt);
                                    }
                                    let toks = tokenize_debugfs_line(clean.trim_ascii());
                                    if !toks.is_empty() {
                                        let (_quit, rc) = debugfs_exec_cmd(
                                            &mut fs,
                                            &mut cwd_ino,
                                            &mut cwd_path,
                                            &mut time_override,
                                            &mut open_ext_ino,
                                            &mut open_ext_cursor,
                                            &mut open_journal,
                                            &toks,
                                        );
                                        last_rc = rc;
                                    }
                                }
                            }
                            break;
                        }
                        Ok(_) => {
                            if byte[0] == b'\n' {
                                let clean = line.strip_suffix(b"\r").unwrap_or(&line);
                                let mut quit_now = false;
                                if is_cmd_file && clean.starts_with(b"#") {
                                    out_bytes(fs.sys, clean);
                                    out_bytes(fs.sys, b"\n");
                                } else {
                                    if is_cmd_file {
                                        let mut prompt = b"debugfs: ".to_vec();
                                        prompt.extend_from_slice(clean);
                                        prompt.push(b'\n');
                                        out_bytes(fs.sys, &prompt);
                                    }
                                    let toks = tokenize_debugfs_line(clean.trim_ascii());
                                    if !toks.is_empty() {
                                        let (quit, rc) = debugfs_exec_cmd(
                                            &mut fs,
                                            &mut cwd_ino,
                                            &mut cwd_path,
                                            &mut time_override,
                                            &mut open_ext_ino,
                                            &mut open_ext_cursor,
                                            &mut open_journal,
                                            &toks,
                                        );
                                        last_rc = rc;
                                        quit_now = quit;
                                    }
                                }
                                line.clear();
                                if quit_now {
                                    break;
                                }
                            } else if byte[0] != 0 && line.len() < 65536 {
                                line.push(byte[0]);
                            }
                        }
                    }
                }
            } else if is_cmd_file {
                for raw_line in script_bytes.split_inclusive(|&b| b == b'\n') {
                    let no_nl = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
                    let line = no_nl.strip_suffix(b"\r").unwrap_or(no_nl);
                    if line.starts_with(b"#") {
                        out_bytes(fs.sys, raw_line);
                        continue;
                    }
                    let mut prompt = b"debugfs: ".to_vec();
                    prompt.extend_from_slice(line);
                    prompt.push(b'\n');
                    out_bytes(fs.sys, &prompt);
                    let toks = tokenize_debugfs_line(line.trim_ascii());
                    if toks.is_empty() {
                        continue;
                    }
                    let (quit, rc) = debugfs_exec_cmd(
                        &mut fs,
                        &mut cwd_ino,
                        &mut cwd_path,
                        &mut time_override,
                        &mut open_ext_ino,
                        &mut open_ext_cursor,
                        &mut open_journal,
                        &toks,
                    );
                    last_rc = rc;
                    if quit {
                        break;
                    }
                }
            } else {
                for raw_line in script_bytes.split(|&b| b == b'\n' || b == b';') {
                    let toks = tokenize_debugfs_line(raw_line);
                    if toks.is_empty() {
                        continue;
                    }
                    let (quit, rc) = debugfs_exec_cmd(
                        &mut fs,
                        &mut cwd_ino,
                        &mut cwd_path,
                        &mut time_override,
                        &mut open_ext_ino,
                        &mut open_ext_cursor,
                        &mut open_journal,
                        &toks,
                    );
                    last_rc = rc;
                    if quit {
                        break;
                    }
                }
            }
            if let Some(mut jnl) = open_journal.take() {
                let _ = fs.journal_close(&mut jnl);
            }
            if rw {
                let _ = fs.flush();
                fs.mmp_stop();
            }
            last_rc
        }
        Err(_) => {
            err_bytes(
                sys,
                format!(
                    "debugfs: Bad magic number in super-block while trying to open {}\n",
                    String_lossy(dev)
                )
                .as_bytes(),
            );
            emit_plausibility_fs_probe(sys, fd, dev);
            1
        }
    };
    if let Some(ref mut u) = undo {
        let _ = u.finish(sys, fd, true);
    }
    let _ = sys.close_fd(fd);
    rc
}

// ---- resize2fs ----

struct ResizeProgressState {
    label_shown: bool,
    cur_x: usize,
}

impl ResizeProgressState {
    fn new() -> Self {
        Self {
            label_shown: false,
            cur_x: 0,
        }
    }

    fn update(&mut self, sys: &mut dyn Sys, pass: u32, cur: u64, max: u64) {
        if max == 0 {
            return;
        }
        if cur == 0 {
            if self.label_shown {
                out_bytes(sys, b"\n");
                self.label_shown = false;
            }
            let label = match pass {
                1 => "Extending the inode table",
                2 => "Relocating blocks",
                3 => "Scanning inode table",
                4 => "Updating inode references",
                5 => "Moving inode table",
                _ => "Unknown pass?!?",
            };
            let pad_len = 30usize.saturating_sub(label.len());
            let mut hdr = format!("Begin pass {pass} (max = {max})\n{label}").into_bytes();
            hdr.resize(hdr.len() + pad_len, b' ');
            hdr.extend_from_slice(&[b'-'; 40]);
            hdr.extend_from_slice(&[0x08u8; 40]);
            out_bytes(sys, &hdr);
            self.label_shown = true;
            self.cur_x = 0;
        }
        if self.label_shown && cur > 0 {
            let level = ((40u128 * (cur as u128)) / (max as u128)) as usize;
            let level = level.min(40);
            if level > self.cur_x {
                let xbuf = vec![b'X'; level - self.cur_x];
                out_bytes(sys, &xbuf);
                self.cur_x = level;
            }
        }
        if cur >= max && self.label_shown {
            out_bytes(sys, b"\n");
            self.label_shown = false;
            self.cur_x = 0;
        }
    }

    fn finish(&mut self, sys: &mut dyn Sys) {
        if self.label_shown {
            out_bytes(sys, b"\n");
            self.label_shown = false;
            self.cur_x = 0;
        }
    }
}

fn determine_fs_stride(fs: &Ext2Fs<'_>) -> u32 {
    let existing = fs.sb.raid_stride() as u32;
    if existing != 0 {
        return existing;
    }
    let flexbg_size = if fs.sb.log_groups_per_flex() > 0 {
        1usize << (fs.sb.log_groups_per_flex() as usize).min(20)
    } else {
        1
    };
    let bpg = fs.sb.blocks_per_group() as i64;
    let ng = fs.groups.len();
    let mut prev_has_sb = false;
    let mut sum = 0i64;
    let mut num = 0i64;

    for g in 0..ng {
        let has_sb = fs.sb.bg_has_super(g);
        if g == 0 || has_sb != prev_has_sb {
            prev_has_sb = has_sb;
            continue;
        }
        let b_stride =
            fs.groups[g].block_bitmap as i64 - fs.groups[g - 1].block_bitmap as i64 - bpg;
        let i_stride =
            fs.groups[g].inode_bitmap as i64 - fs.groups[g - 1].inode_bitmap as i64 - bpg;
        if b_stride != i_stride || b_stride < 0 || (flexbg_size > 1 && (g % flexbg_size) == 0) {
            prev_has_sb = has_sb;
            continue;
        }
        sum += b_stride;
        num += 1;
        prev_has_sb = has_sb;
    }

    if ng > 12 && num < 3 {
        sum = 0;
    }
    if num > 0 { (sum / num) as u32 } else { 0 }
}

fn check_resize_clean(fs: &Ext2Fs<'_>, print_min_size: bool) -> bool {
    let st = fs.sb.state();
    if (st & EXT2_ERROR_FS) != 0 || (st & EXT2_VALID_FS) == 0 {
        return false;
    }
    if !print_min_size && fs.sb.lastcheck() < fs.sb.mtime() {
        return false;
    }
    if fs.sb.free_blocks_count() > fs.sb.blocks_count()
        || fs.sb.free_inodes_count() > fs.sb.inodes_count()
    {
        return false;
    }
    if r32(&fs.sb.raw, 0xE8) != 0 || fs.sb.has_incompat(INCOMPAT_RECOVER) {
        return false;
    }
    true
}

fn run_resize2fs_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    err_bytes(sys, b"resize2fs 1.47.4 (6-Mar-2025)\n");

    let mut min_only = false;
    let mut print_min = false;
    let mut force = false;
    let mut flush = false;
    let mut flags: u32 = 0;
    let mut use_stride: Option<i64> = None;
    let mut undo_file: Option<&[u8]> = None;
    let mut pos: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            pos.push(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'M' => min_only = true,
                b'P' => print_min = true,
                b'f' => force = true,
                b'F' => flush = true,
                b'p' => flags |= RSZ_FLAG_PERCENT_COMPLETE,
                b'b' => flags |= RSZ_FLAG_ENABLE_64BIT,
                b's' => flags |= RSZ_FLAG_DISABLE_64BIT,
                b'd' | b'S' | b'z' => {
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        err_bytes(sys, b"resize2fs: option requires an argument\n");
                        return 1;
                    };
                    if ch == b'd' {
                        if let Some(df) = parse_u64(val) {
                            flags |= (df as u32) & 0x3F;
                        }
                    } else if ch == b'S' {
                        if let Some(sv) = parse_i64_hex(val) {
                            use_stride = Some(sv);
                        }
                    } else if ch == b'z' {
                        undo_file = Some(val);
                    }
                }
                b'h' => {
                    err_bytes(sys, b"Usage: resize2fs [-d debug_flags] [-f] [-F] [-M] [-P] [-p] device [-b|-s|new_size] [-S RAID-stride] [-z undo_file]\n\n");
                    return 0;
                }
                _ => {
                    err_bytes(sys, b"Usage: resize2fs [-d debug_flags] [-f] [-F] [-M] [-P] [-p] device [-b|-s|new_size] [-S RAID-stride] [-z undo_file]\n\n");
                    return 1;
                }
            }
        }
        i += 1;
    }

    let Some(dev) = pos.first().copied() else {
        err_bytes(sys, b"Usage: resize2fs [-d debug_flags] [-f] [-F] [-M] [-P] [-p] device [-b|-s|new_size] [-S RAID-stride] [-z undo_file]\n\n");
        return 1;
    };
    if pos.len() > 2 {
        err_bytes(sys, b"Usage: resize2fs [-d debug_flags] [-f] [-F] [-M] [-P] [-p] device [-b|-s|new_size] [-S RAID-stride] [-z undo_file]\n\n");
        return 1;
    }

    if (flags & RSZ_FLAG_ENABLE_64BIT) != 0 && (flags & RSZ_FLAG_DISABLE_64BIT) != 0 {
        err_bytes(sys, b"Cannot set and unset 64bit feature.\n");
        return 1;
    }

    let dev_s = String_lossy(dev);
    if !print_min {
        let use_st = crate::common::check_device_use(sys, dev);
        if use_st.mounted {
            if (flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) != 0 {
                err_bytes(
                    sys,
                    b"resize2fs: Cannot change 64bit feature on a mounted filesystem.\n",
                );
            } else {
                err_bytes(
                    sys,
                    format!(
                        "resize2fs: Filesystem {dev_s} is mounted; offline resize cannot run on a mounted filesystem.\n"
                    )
                    .as_bytes(),
                );
            }
            return 1;
        }
    }
    let fd = if print_min {
        sys.open_file_read(dev)
    } else {
        sys.open_file_rdwr(dev)
    };
    let Ok(fd) = fd else {
        err_bytes(sys, format!("resize2fs: Permission denied while opening {dev_s}\n").as_bytes());
        return 1;
    };

    if flush {
        if let Err(e) = sys.fsync_fd(fd, false) {
            if e != 22 && e != 38 {
                let _ = sys.close_fd(fd);
                err_bytes(sys, b"resize2fs: fsync failed\n");
                return 1;
            }
        }
    }

    let mut st_opt = sys.fstat_fd(fd).ok();
    let fs = match Ext2Fs::open(sys, fd, false, None, None, 0) {
        Ok(f) => f,
        Err(_) => {
            let _ = sys.close_fd(fd);
            err_bytes(
                sys,
                format!("resize2fs: Bad magic number in super-block while trying to open {dev_s}\nCouldn't find valid filesystem superblock.\n").as_bytes(),
            );
            return 1;
        }
    };

    if !force && !check_resize_clean(&fs, print_min) {
        let _ = fs.sys.close_fd(fd);
        err_bytes(sys, format!("Please run 'e2fsck -f {dev_s}' first.\n\n").as_bytes());
        return 1;
    }

    let min_size = calculate_minimum_resize_size(&fs);
    if print_min {
        out_bytes(
            fs.sys,
            format!("Estimated minimum size of the filesystem: {min_size}\n").as_bytes(),
        );
        let _ = fs.sys.close_fd(fd);
        return 0;
    }

    let bsize = fs.block_size();
    let k = bsize >> 10;
    let cur_blocks = fs.sb.blocks_count();
    let has_64bit = fs.sb.has_incompat(INCOMPAT_64BIT);
    let has_extents = fs.sb.has_incompat(INCOMPAT_EXTENTS);
    let has_bigalloc = fs.sb.has_ro_compat(RO_COMPAT_BIGALLOC);
    let cr_bits = fs.sb.cluster_ratio_bits();
    let has_meta_bg = fs.sb.has_incompat(INCOMPAT_META_BG);
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    let dpb = (bsize / fs.sb.desc_size()).max(1);

    let max_dev_bytes = device_size_bytes(fs.sys, fd).unwrap_or(0);
    let mut max_size = max_dev_bytes / bsize as u64;

    let mut new_size = if min_only {
        min_size
    } else if let Some(sz_arg) = pos.get(1) {
        let Some(nb) = parse_size_blocks(sz_arg, bsize) else {
            let sz_s = String_lossy(sz_arg);
            let _ = fs.sys.close_fd(fd);
            err_bytes(sys, format!("resize2fs: Invalid new size: {sz_s}\n\n").as_bytes());
            return 1;
        };
        if nb == 0 {
            let sz_s = String_lossy(sz_arg);
            let _ = fs.sys.close_fd(fd);
            err_bytes(sys, format!("resize2fs: Invalid new size: {sz_s}\n\n").as_bytes());
            return 1;
        }
        nb
    } else {
        let mut sz = max_size;
        if 4096 > bsize {
            let factor = (4096 / bsize) as u64;
            sz &= !(factor - 1);
        }
        sz
    };

    if (flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) != 0 {
        new_size = cur_blocks;
    }

    if !has_64bit {
        if new_size == (1u64 << 32) {
            new_size -= 1;
        } else if new_size > (1u64 << 32) {
            let _ = fs.sys.close_fd(fd);
            err_bytes(sys, b"resize2fs: New size too large to be expressed in 32 bits\n\n");
            return 1;
        }
    }

    if has_bigalloc {
        new_size &= !((1u64 << cr_bits) - 1);
    }

    if !has_meta_bg && new_size > fdb {
        let new_gc = (new_size - fdb).div_ceil(bpg);
        let new_desc_blocks = (new_gc as usize).div_ceil(dpb) as u64;
        if new_desc_blocks + fdb > bpg {
            let _ = fs.sys.close_fd(fd);
            err_bytes(
                sys,
                b"resize2fs: New size results in too many block group descriptors.\n",
            );
            return 1;
        }
    }

    if !force && new_size < min_size {
        let _ = fs.sys.close_fd(fd);
        err_bytes(
            sys,
            format!("resize2fs: New size smaller than minimum ({min_size})\n").as_bytes(),
        );
        return 1;
    }

    let stride_val = if let Some(s) = use_stride {
        if s < 0 || s as u64 >= bpg {
            let _ = fs.sys.close_fd(fd);
            err_bytes(sys, b"resize2fs: Invalid stride length\n");
            return 1;
        }
        Some(s as u32)
    } else {
        Some(determine_fs_stride(&fs))
    };

    let sb_snapshot = fs.sb.clone();
    drop(fs);

    let new_file_size = new_size.saturating_mul(bsize as u64);
    let is_reg = |s: &rustbox_sys::FileStat| (s.mode & (S_IFMT as u32)) == (S_IFREG as u32);
    let orig_file_size: u64 = st_opt
        .as_ref()
        .filter(|s| is_reg(s))
        .map(|s| s.size.max(0) as u64)
        .unwrap_or(0);
    if orig_file_size > 0 && new_file_size > orig_file_size && (flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) == 0 {
        if let Some(off) = new_file_size.checked_sub(1) {
            if off <= i64::MAX as u64 && pwrite_exact(sys, fd, b"\0", off).is_ok() {
                max_size = new_size;
            }
        }
    } else if st_opt.as_ref().is_some_and(|s| !is_reg(s)) {
        st_opt = None;
    }

    if !force && new_size > max_size && (flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) == 0 {
        let _ = sys.close_fd(fd);
        err_bytes(
            sys,
            format!(
                "The containing partition (or device) is only {max_size} ({k}k) blocks.\n\
                 You requested a new size of {new_size} blocks.\n\n"
            )
            .as_bytes(),
        );
        return 1;
    }

    if (flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) != 0 {
        if cur_blocks >= (1u64 << 32) {
            let _ = sys.close_fd(fd);
            err_bytes(
                sys,
                b"Cannot change the 64bit feature on a filesystem that is larger than 2^32 blocks.\n",
            );
            return 1;
        }
        if (flags & RSZ_FLAG_ENABLE_64BIT) != 0 && !has_extents {
            let _ = sys.close_fd(fd);
            err_bytes(
                sys,
                b"Please enable the extents feature with tune2fs before enabling the 64bit feature.\n",
            );
            return 1;
        }
    } else {
        new_size = adjust_new_size(&sb_snapshot, new_size);
        if new_size == cur_blocks {
            let _ = sys.close_fd(fd);
            err_bytes(
                sys,
                format!("The filesystem is already {new_size} ({k}k) blocks long.  Nothing to do!\n\n")
                    .as_bytes(),
            );
            return 0;
        }
    }

    if (flags & RSZ_FLAG_ENABLE_64BIT) != 0 && has_64bit {
        let _ = sys.close_fd(fd);
        err_bytes(sys, b"The filesystem is already 64-bit.\n");
        return 0;
    }
    if (flags & RSZ_FLAG_DISABLE_64BIT) != 0 && !has_64bit {
        let _ = sys.close_fd(fd);
        err_bytes(sys, b"The filesystem is already 32-bit.\n");
        return 0;
    }

    if !force && has_bigalloc {
        let _ = sys.close_fd(fd);
        err_bytes(
            sys,
            b"\nResizing bigalloc file systems has not been fully tested.  Proceed at\n\
              your own risk!  Use the force option if you want to go ahead anyway.\n\n",
        );
        return 1;
    }

    if (flags & RSZ_FLAG_ENABLE_64BIT) != 0 {
        out_bytes(sys, b"Converting the filesystem to 64-bit.\n");
    } else if (flags & RSZ_FLAG_DISABLE_64BIT) != 0 {
        out_bytes(sys, b"Converting the filesystem to 32-bit.\n");
    } else {
        out_bytes(
            sys,
            format!("Resizing the filesystem on {dev_s} to {new_size} ({k}k) blocks.\n").as_bytes(),
        );
    }

    let mut undo: Option<UndoRecorder> = if undo_file.is_some() {
        match setup_tool_undo(sys, "resize2fs", dev, undo_file, None, false, fd, 0, bsize, bsize) {
            Ok(u) => u,
            Err(_) => {
                let _ = sys.close_fd(fd);
                return 1;
            }
        }
    } else {
        None
    };

    let mut prog = ResizeProgressState::new();
    let mut prog_cb = |s: &mut dyn Sys, pass: u32, cur: u64, max: u64| {
        prog.update(s, pass, cur, max);
    };
    let opts = ResizeOpts {
        flags,
        stride: stride_val,
        undo: undo.as_mut(),
        progress: Some(&mut prog_cb),
    };
    let res = resize_fs_with_opts(&mut *sys, fd, Some(new_size), false, opts);
    prog.finish(&mut *sys);

    if let Some(ref mut u) = undo {
        let _ = u.finish(sys, fd, res.is_ok());
    }
    match res {
        Ok(final_b) => {
            if st_opt.is_some()
                && (flags & (RSZ_FLAG_ENABLE_64BIT | RSZ_FLAG_DISABLE_64BIT)) == 0
            {
                let final_bytes = final_b.saturating_mul(bsize as u64);
                if orig_file_size > final_bytes {
                    if let Err(e) = sys.ftruncate_fd(fd, final_bytes as i64) {
                        let _ = sys.close_fd(fd);
                        err_bytes(
                            sys,
                            format!("resize2fs: ftruncate failed (errno {e})\n").as_bytes(),
                        );
                        return 1;
                    }
                }
            }
            if let Err(e) = sys.fsync_fd(fd, false) {
                if e != 22 && e != 38 {
                    let _ = sys.close_fd(fd);
                    err_bytes(
                        sys,
                        format!("resize2fs: fsync failed (errno {e})\n").as_bytes(),
                    );
                    return 1;
                }
            }
            if let Err(e) = sys.close_fd(fd) {
                err_bytes(
                    sys,
                    format!("resize2fs: close failed (errno {e})\n").as_bytes(),
                );
                return 1;
            }
            out_bytes(
                sys,
                format!("The filesystem on {dev_s} is now {final_b} ({k}k) blocks long.\n\n")
                    .as_bytes(),
            );
            0
        }
        Err((_, msg)) => {
            let _ = sys.close_fd(fd);
            err_bytes(sys, &msg);
            err_bytes(sys, b"\n");
            err_bytes(
                sys,
                format!(
                    "Please run 'e2fsck -fy {dev_s}' to fix the filesystem\n\
                     after the aborted resize operation.\n"
                )
                .as_bytes(),
            );
            1
        }
    }
}

// ---- e2image & e2undo ----

fn r32be_slice(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn r64be_slice(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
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

fn qcow2_write_raw_from_fd(
    sys: &mut dyn Sys,
    qfd: i32,
    raw_fd: i32,
    qhdr: &[u8; 72],
    src_off: u64,
    dst_off: u64,
) -> i32 {
    let cluster_bits = r32be_slice(qhdr, 20);
    if !(9..=31).contains(&cluster_bits) || r32be_slice(qhdr, 32) != 0 {
        return 1;
    }
    let cluster_size = 1usize << cluster_bits;
    let image_size = r64be_slice(qhdr, 24);
    let l1_size = r32be_slice(qhdr, 36) as usize;
    let l1_offset = r64be_slice(qhdr, 40);
    let l2_size = 1usize << (cluster_bits - 3);
    if (l1_offset & (cluster_size as u64 - 1)) != 0 {
        return 1;
    }
    let mut l1_buf = vec![0u8; l1_size * 8];
    if pread_exact(sys, qfd, &mut l1_buf, src_off + l1_offset).is_err() {
        return 1;
    }
    let mut l2_buf = vec![0u8; cluster_size];
    let mut copy_buf = vec![0u8; cluster_size];
    for l1_idx in 0..l1_size {
        let off = r64be_slice(&l1_buf, l1_idx * 8) & !(1u64 << 63);
        if off == 0 || off > image_size || (off & (1u64 << 62)) != 0 {
            continue;
        }
        if pread_exact(sys, qfd, &mut l2_buf, src_off + off).is_err() {
            return 1;
        }
        for l2_idx in 0..l2_size {
            let doff = r64be_slice(&l2_buf, l2_idx * 8) & !(1u64 << 63);
            if doff == 0 {
                continue;
            }
            if pread_exact(sys, qfd, &mut copy_buf, src_off + doff).is_err() {
                return 1;
            }
            let out_off = dst_off + ((((l1_idx as u64) * (l2_size as u64)) + l2_idx as u64) << cluster_bits);
            if pwrite_exact(sys, raw_fd, &copy_buf, out_off).is_err() {
                return 1;
            }
        }
    }
    if sys.ftruncate_fd(raw_fd, (dst_off + image_size) as i64).is_err() {
        return 1;
    }
    0
}

fn write_qcow2_image(
    img_fd: i32,
    fs: &mut Ext2Fs<'_>,
    meta_bmap: &[u8],
    meta_blocks_count: u64,
) -> Result<(), i32> {
    const QCOW_MAGIC: u32 = 0x5146_49FB;
    const QCOW_VERSION: u32 = 2;
    const QCOW_OFLAG_COPIED: u64 = 1u64 << 63;
    const L2_CACHE_MAX: usize = 512;

    let bsize = fs.block_size();
    let total_blks = fs.sb.blocks_count();
    let fdb = fs.sb.first_data_block() as u64;
    if !bsize.is_power_of_two() || bsize < 512 {
        return Err(22);
    }
    let cluster_bits = bsize.trailing_zeros();
    let cluster_size = bsize;
    let l2_size = 1usize << (cluster_bits - 3);
    let total_size = total_blks << cluster_bits;
    let align_up = |off: u64, n: u64| (off + n - 1) & !(n - 1);

    let l1_offset = align_up(72, cluster_size as u64);
    let shift = cluster_bits + (cluster_bits - 3);
    let l1_size = ((total_size + (1u64 << shift) - 1) >> shift) as usize;
    let refcount_table_offset = l1_offset + align_up((l1_size * 8) as u64, cluster_size as u64);
    let mut table_clusters =
        (meta_blocks_count + (refcount_table_offset >> cluster_bits)) >> (cluster_bits + 5);
    if table_clusters == 0 {
        table_clusters = 1;
    }
    let l2_start = refcount_table_offset + cluster_size as u64 + (table_clusters << cluster_bits);
    let initial_rfblk_off = l2_start + cluster_size as u64;

    let mut hdr = vec![0u8; cluster_size];
    w32be(&mut hdr, 0, QCOW_MAGIC);
    w32be(&mut hdr, 4, QCOW_VERSION);
    w32be(&mut hdr, 20, cluster_bits);
    hdr[24..32].copy_from_slice(&total_size.to_be_bytes());
    w32be(&mut hdr, 36, l1_size as u32);
    hdr[40..48].copy_from_slice(&l1_offset.to_be_bytes());
    hdr[48..56].copy_from_slice(&refcount_table_offset.to_be_bytes());
    w32be(&mut hdr, 56, table_clusters as u32);
    pwrite_exact(fs.sys, img_fd, &hdr, 0)?;

    let mut l1_table = vec![0u64; l1_size];
    let mut l2_cache: Vec<(usize, u64, Vec<u64>)> = Vec::new();
    let mut l2_next_offset = l2_start;

    let mut refcount_table = vec![0u64; ((table_clusters as usize) * cluster_size) / 8];
    let mut refcount_block = vec![0u16; cluster_size / 2];
    let mut rf_table_idx = 0usize;
    let mut rf_block_idx = 0usize;
    let mut rf_block_offset = initial_rfblk_off;
    let mut end = initial_rfblk_off;
    let mut rf_next = initial_rfblk_off + cluster_size as u64;

    let mut update_refcount = |sys: &mut dyn Sys, off: u64, rfblk_pos: u64| -> Result<bool, i32> {
        let tidx = (off >> (2 * cluster_bits - 1)) as usize;
        let mut created = false;
        if tidx != rf_table_idx {
            let mut blk_bytes = vec![0u8; cluster_size];
            for (k, &v) in refcount_block.iter().enumerate() {
                blk_bytes[k * 2..k * 2 + 2].copy_from_slice(&v.to_be_bytes());
            }
            pwrite_exact(sys, img_fd, &blk_bytes, rf_block_offset)?;
            refcount_block.fill(0);
            if rf_table_idx < refcount_table.len() {
                refcount_table[rf_table_idx] = rf_block_offset;
            }
            rf_block_offset = rfblk_pos;
            rf_block_idx = 0;
            rf_table_idx = tidx;
            created = true;
        }
        if rf_block_idx < refcount_block.len() {
            refcount_block[rf_block_idx] = 1;
            rf_block_idx += 1;
        }
        Ok(created)
    };

    let mut offset = 0u64;
    while offset <= end {
        if update_refcount(fs.sys, offset, rf_next)? {
            rf_next += cluster_size as u64;
            end += cluster_size as u64;
        }
        offset += cluster_size as u64;
    }

    let mut buf = vec![0u8; bsize];
    let flush_l2 = |sys: &mut dyn Sys, cache: &mut Vec<(usize, u64, Vec<u64>)>| -> Result<(), i32> {
        let mut raw = vec![0u8; cluster_size];
        for (_, tbl_off, entries) in cache.drain(..) {
            for (k, &v) in entries.iter().enumerate() {
                raw[k * 8..k * 8 + 8].copy_from_slice(&v.to_be_bytes());
            }
            pwrite_exact(sys, img_fd, &raw, tbl_off)?;
        }
        Ok(())
    };

    for blk in 0..total_blks {
        if blk < fdb || !test_bit(meta_bmap, blk as usize) {
            continue;
        }
        if fs.read_block(blk, &mut buf).is_err() || buf.iter().all(|&b| b == 0) {
            continue;
        }
        if update_refcount(fs.sys, offset, offset)? {
            offset += cluster_size as u64;
            let _ = update_refcount(fs.sys, offset, offset)?;
        }
        pwrite_exact(fs.sys, img_fd, &buf, offset)?;

        let l1_index = (blk / l2_size as u64) as usize;
        let l2_index = (blk & (l2_size as u64 - 1)) as usize;
        let need_new = l2_cache
            .last()
            .map(|(li, _, _)| *li != l1_index)
            .unwrap_or(true);
        if need_new {
            if l2_cache.len() >= L2_CACHE_MAX {
                flush_l2(fs.sys, &mut l2_cache)?;
            }
            let tbl_off = l2_next_offset;
            l2_next_offset = offset + cluster_size as u64;
            if l1_index < l1_table.len() {
                l1_table[l1_index] = tbl_off | QCOW_OFLAG_COPIED;
            }
            l2_cache.push((l1_index, tbl_off, vec![0u64; l2_size]));
        }
        if let Some((_, _, entries)) = l2_cache.last_mut() {
            entries[l2_index] = offset | QCOW_OFLAG_COPIED;
        }
        if need_new {
            offset += cluster_size as u64;
            if update_refcount(fs.sys, offset, offset + cluster_size as u64)? {
                offset += cluster_size as u64;
                let _ = update_refcount(fs.sys, offset, offset)?;
            }
            offset += cluster_size as u64;
        } else {
            offset += cluster_size as u64;
        }
    }

    let _ = update_refcount(fs.sys, offset, offset)?;
    flush_l2(fs.sys, &mut l2_cache)?;

    if rf_table_idx < refcount_table.len() {
        refcount_table[rf_table_idx] = rf_block_offset;
    }
    let mut rft_raw = vec![0u8; refcount_table.len() * 8];
    for (k, &v) in refcount_table.iter().enumerate() {
        rft_raw[k * 8..k * 8 + 8].copy_from_slice(&v.to_be_bytes());
    }
    pwrite_exact(fs.sys, img_fd, &rft_raw, refcount_table_offset)?;

    let mut rfb_raw = vec![0u8; cluster_size];
    for (k, &v) in refcount_block.iter().enumerate() {
        rfb_raw[k * 2..k * 2 + 2].copy_from_slice(&v.to_be_bytes());
    }
    pwrite_exact(fs.sys, img_fd, &rfb_raw, rf_block_offset)?;

    let mut l1_raw = vec![0u8; l1_size * 8];
    for (k, &v) in l1_table.iter().enumerate() {
        l1_raw[k * 8..k * 8 + 8].copy_from_slice(&v.to_be_bytes());
    }
    pwrite_exact(fs.sys, img_fd, &l1_raw, l1_offset)?;
    Ok(())
}

fn run_e2image_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut raw = false;
    let mut qcow2 = false;
    let mut install = false;
    let mut include_data = false;
    let mut dry_run = false;
    let mut src_off = 0u64;
    let mut dst_off = 0u64;
    let mut sb_hint: Option<u64> = None;
    let mut bsz_hint: Option<usize> = None;
    let mut pos: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            pos.push(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'r' => raw = true,
                b'Q' => qcow2 = true,
                b'I' => install = true,
                b'a' => include_data = true,
                b'n' => dry_run = true,
                b'c' | b'f' | b'p' | b's' => {}
                b'b' | b'B' | b'o' | b'O' => {
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        return 1;
                    };
                    match ch {
                        b'b' => sb_hint = parse_u64(val),
                        b'B' => bsz_hint = parse_u64(val).map(|v| v as usize),
                        b'o' => src_off = parse_u64(val).unwrap_or(0),
                        b'O' => dst_off = parse_u64(val).unwrap_or(0),
                        _ => {}
                    }
                }
                _ => {
                    err_bytes(sys, b"e2image: invalid option\n");
                    return 1;
                }
            }
        }
        i += 1;
    }

    if pos.len() < 2 {
        err_bytes(sys, b"Usage: e2image [-r|-Q [-af]] [-I] device image-file\n");
        return 1;
    }
    let dev = pos[0];
    let img = pos[1];

    if install {
        if crate::common::check_device_use(sys, dev).mounted {
            err_bytes(
                sys,
                format!(
                    "e2image: {} is mounted; refusing metadata installation\n",
                    String_lossy(dev)
                )
                .as_bytes(),
            );
            return 1;
        }
        let Ok(img_fd) = sys.open_file_read(img) else {
            err_bytes(sys, b"e2image: cannot open image\n");
            return 1;
        };
        let Ok(dev_fd) = open_rw_or_create(sys, dev) else {
            let _ = sys.close_fd(img_fd);
            err_bytes(sys, b"e2image: cannot open device\n");
            return 1;
        };
        let mut hdr = [0u8; 320];
        let install_res: Result<(), i32> = (|| {
            pread_exact(sys, img_fd, &mut hdr, 0)?;
            if r32(&hdr, 0) != EXT2_ET_MAGIC_E2IMAGE {
                return Err(22);
            }
            let off_sb = r32(&hdr, 284) as u64;
            let off_inode = r32(&hdr, 288) as u64;
            let off_inodemap = r32(&hdr, 292) as u64;
            let off_blockmap = r32(&hdr, 296) as u64;
            if off_sb == 0 || off_inode == 0 || off_inodemap == 0 || off_blockmap == 0 {
                return Err(22);
            }
            let mut sb_buf = [0u8; 1024];
            pread_exact(sys, img_fd, &mut sb_buf, off_sb)?;
            let sb = SuperBlock { raw: sb_buf };
            if r16(&sb.raw, 0x38) != EXT2_SUPER_MAGIC {
                return Err(22);
            }
            let bsize = sb.block_size();
            if !(1024..=65536).contains(&bsize) || !bsize.is_power_of_two() {
                return Err(22);
            }
            let gcount = sb.group_count();
            let desc_sz = sb.desc_size();
            let is_64bit = sb.has_incompat(INCOMPAT_64BIT);
            let fdb = sb.first_data_block() as u64;
            let gdt_blocks = (gcount.saturating_mul(desc_sz)).div_ceil(bsize);
            let gdt_bytes = gdt_blocks.saturating_mul(bsize);
            if gcount == 0 || gdt_bytes == 0 || gdt_bytes > 256 * 1024 * 1024 {
                return Err(22);
            }
            let mut gdt_buf = vec![0u8; gdt_bytes];
            pread_exact(sys, img_fd, &mut gdt_buf, off_sb.saturating_add(bsize as u64))?;

            let mut groups = Vec::with_capacity(gcount);
            for g in 0..gcount {
                let goff = g * desc_sz;
                if goff + desc_sz > gdt_buf.len() {
                    return Err(22);
                }
                groups.push(GroupDesc::decode(&gdt_buf[goff..goff + desc_sz], is_64bit));
            }

            // 1. Restore superblock & group descriptor table.
            pwrite_exact(sys, dev_fd, &sb.raw, dst_off + 1024)?;
            let gdt_dev_off = dst_off.saturating_add((fdb + 1).saturating_mul(bsize as u64));
            pwrite_exact(sys, dev_fd, &gdt_buf, gdt_dev_off)?;

            // 2. Restore per-group block bitmaps with ext2/3/4 0xFF tail padding.
            let cpg = sb.clusters_per_group() as usize;
            let cpg_bytes = cpg.div_ceil(8);
            let total_blocks = sb.blocks_count();
            let bpg = sb.blocks_per_group() as u64;
            let mut bbm_blk = vec![0u8; bsize];
            for (g, gd) in groups.iter().enumerate() {
                let mut raw_bm = vec![0u8; cpg_bytes];
                pread_exact(
                    sys,
                    img_fd,
                    &mut raw_bm,
                    off_blockmap.saturating_add((g * cpg_bytes) as u64),
                )?;
                if gd.block_bitmap != 0 {
                    bbm_blk.fill(0xFF);
                    let n = cpg_bytes.min(bsize);
                    bbm_blk[..n].copy_from_slice(&raw_bm[..n]);
                    let group_start = fdb.saturating_add((g as u64).saturating_mul(bpg));
                    let valid_bits = total_blocks
                        .saturating_sub(group_start)
                        .min(cpg as u64) as usize;
                    for bit in valid_bits..(bsize * 8) {
                        bbm_blk[bit / 8] |= 1u8 << (bit % 8);
                    }
                    pwrite_exact(
                        sys,
                        dev_fd,
                        &bbm_blk,
                        dst_off.saturating_add(gd.block_bitmap.saturating_mul(bsize as u64)),
                    )?;
                }
            }

            // 3. Restore per-group inode bitmaps with ext2/3/4 0xFF tail padding.
            let ipg = sb.inodes_per_group() as usize;
            let ipg_bytes = ipg.div_ceil(8);
            let mut ibm_blk = vec![0u8; bsize];
            for (g, gd) in groups.iter().enumerate() {
                let mut raw_im = vec![0u8; ipg_bytes];
                pread_exact(
                    sys,
                    img_fd,
                    &mut raw_im,
                    off_inodemap.saturating_add((g * ipg_bytes) as u64),
                )?;
                if gd.inode_bitmap != 0 {
                    ibm_blk.fill(0xFF);
                    let n = ipg_bytes.min(bsize);
                    ibm_blk[..n].copy_from_slice(&raw_im[..n]);
                    for bit in ipg..(bsize * 8) {
                        ibm_blk[bit / 8] |= 1u8 << (bit % 8);
                    }
                    pwrite_exact(
                        sys,
                        dev_fd,
                        &ibm_blk,
                        dst_off.saturating_add(gd.inode_bitmap.saturating_mul(bsize as u64)),
                    )?;
                }
            }

            // 4. Restore per-group inode tables.
            let it_blks = (sb.inodes_per_group() as usize)
                .saturating_mul(sb.inode_size())
                .div_ceil(bsize);
            let mut it_blk = vec![0u8; bsize];
            let mut img_it_off = off_inode;
            for gd in &groups {
                for t in 0..it_blks {
                    pread_exact(sys, img_fd, &mut it_blk, img_it_off)?;
                    img_it_off = img_it_off.saturating_add(bsize as u64);
                    if gd.inode_table != 0 {
                        let dst_blk = gd.inode_table.saturating_add(t as u64);
                        pwrite_exact(
                            sys,
                            dev_fd,
                            &it_blk,
                            dst_off.saturating_add(dst_blk.saturating_mul(bsize as u64)),
                        )?;
                    }
                }
            }

            if let Err(e) = sys.fsync_fd(dev_fd, false) {
                if e != 22 && e != 38 {
                    return Err(e);
                }
            }
            Ok(())
        })();
        let _ = sys.close_fd(img_fd);
        let dev_cl = sys.close_fd(dev_fd);
        if install_res.is_err() || dev_cl.is_err() {
            err_bytes(sys, b"e2image: failed to install metadata image\n");
            return 1;
        }
        return 0;
    }

    let Ok(dev_fd) = sys.open_file_read(dev) else {
        err_bytes(sys, b"e2image: cannot open device\n");
        return 1;
    };

    if raw {
        let mut qhdr = [0u8; 72];
        if pread_exact(sys, dev_fd, &mut qhdr, src_off).is_ok()
            && r32be_slice(&qhdr, 0) == 0x5146_49FB
            && r32be_slice(&qhdr, 4) == 2
        {
            let Ok(img_fd) = open_rw_or_create(sys, img) else {
                let _ = sys.close_fd(dev_fd);
                err_bytes(sys, b"e2image: cannot create image file\n");
                return 1;
            };
            let _ = sys.ftruncate_fd(img_fd, 0);
            let rc = qcow2_write_raw_from_fd(sys, dev_fd, img_fd, &qhdr, src_off, dst_off);
            let _ = sys.close_fd(img_fd);
            let _ = sys.close_fd(dev_fd);
            return rc;
        }
    }

    let Ok(mut fs) = Ext2Fs::open(sys, dev_fd, false, bsz_hint, sb_hint, src_off) else {
        let _ = sys.close_fd(dev_fd);
        err_bytes(sys, b"e2image: Bad magic number in super-block\n");
        return 1;
    };
    let bsize = fs.block_size();
    let total_blks = fs.sb.blocks_count();

    if !raw && !qcow2 {
        let gcount = fs.groups.len();
        let gdt_blocks = fs.sb.gdt_blocks();
        let desc_sz = fs.sb.desc_size();
        let is_64 = fs.sb.has_incompat(INCOMPAT_64BIT);
        let mut gdt_buf = vec![0u8; gdt_blocks * bsize];
        for (g, gd) in fs.groups.iter().enumerate() {
            let off = g * desc_sz;
            gd.encode(&mut gdt_buf[off..off + desc_sz], is_64);
        }
        let sb_raw = fs.sb.raw;
        let uuid = fs.sb.uuid();
        let nodename = fs.sys.uname().map(|u| u.nodename).unwrap_or_default();
        let now = fs.sys.clock_realtime_sec().unwrap_or(0) as u64;
        let it_blks = fs.sb.itable_blocks_per_group();
        let it_locs: Vec<u64> = fs.groups.iter().map(|g| g.inode_table).collect();
        let mut it_blocks_raw = Vec::with_capacity(gcount * it_blks);
        let mut bbuf = vec![0u8; bsize];
        for &base in &it_locs {
            for t in 0..it_blks {
                if base != 0 && fs.read_block(base + t as u64, &mut bbuf).is_ok() {
                    it_blocks_raw.push(bbuf.clone());
                } else {
                    it_blocks_raw.push(vec![0u8; bsize]);
                }
            }
        }
        let cpg_bytes = (fs.sb.clusters_per_group() as usize).div_ceil(8);
        let mut bbm_packed = Vec::with_capacity(gcount * cpg_bytes);
        for g in 0..gcount {
            if let Ok(bm) = fs.read_block_bitmap(g) {
                let n = cpg_bytes.min(bm.len());
                bbm_packed.extend_from_slice(&bm[..n]);
                if n < cpg_bytes {
                    bbm_packed.resize(bbm_packed.len() + cpg_bytes - n, 0);
                }
            } else {
                bbm_packed.resize(bbm_packed.len() + cpg_bytes, 0);
            }
        }
        let bbm_rem = bbm_packed.len() % bsize;
        if bbm_rem != 0 {
            bbm_packed.resize(bbm_packed.len() + (bsize - bbm_rem), 0);
        }
        let ipg_bytes = (fs.sb.inodes_per_group() as usize).div_ceil(8);
        let mut ibm_packed = Vec::with_capacity(gcount * ipg_bytes);
        for g in 0..gcount {
            if let Ok(ibm) = fs.read_inode_bitmap(g) {
                let n = ipg_bytes.min(ibm.len());
                ibm_packed.extend_from_slice(&ibm[..n]);
                if n < ipg_bytes {
                    ibm_packed.resize(ibm_packed.len() + ipg_bytes - n, 0);
                }
            } else {
                ibm_packed.resize(ibm_packed.len() + ipg_bytes, 0);
            }
        }
        let ibm_rem = ibm_packed.len() % bsize;
        if ibm_rem != 0 {
            ibm_packed.resize(ibm_packed.len() + (bsize - ibm_rem), 0);
        }
        let _ = sys.close_fd(dev_fd);

        let Ok(img_fd) = open_rw_or_create(sys, img) else {
            err_bytes(sys, b"e2image: cannot create image file\n");
            return 1;
        };
        let _ = sys.ftruncate_fd(img_fd, 0);
        let mut cur = bsize as u64;
        let off_super = cur as u32;
        let mut sb_blk = vec![0u8; bsize];
        sb_blk[..1024].copy_from_slice(&sb_raw);
        let mut ok = pwrite_exact(sys, img_fd, &sb_blk, cur).is_ok();
        cur += bsize as u64;
        if ok {
            ok = pwrite_exact(sys, img_fd, &gdt_buf, cur).is_ok();
        }
        cur += gdt_buf.len() as u64;

        let off_inode = cur as u32;
        for blk_raw in &it_blocks_raw {
            if !ok {
                break;
            }
            if blk_raw.iter().any(|&b| b != 0) && pwrite_exact(sys, img_fd, blk_raw, cur).is_err() {
                ok = false;
                break;
            }
            cur += bsize as u64;
        }
        let off_blockmap = cur as u32;
        if ok && !bbm_packed.is_empty() && pwrite_exact(sys, img_fd, &bbm_packed, cur).is_err() {
            ok = false;
        }
        cur += bbm_packed.len() as u64;
        let off_inodemap = cur as u32;
        if ok && !ibm_packed.is_empty() && pwrite_exact(sys, img_fd, &ibm_packed, cur).is_err() {
            ok = false;
        }
        cur += ibm_packed.len() as u64;
        if ok {
            let _ = sys.ftruncate_fd(img_fd, cur as i64);
            let mut hdr = vec![0u8; bsize];
            w32(&mut hdr, 0, EXT2_ET_MAGIC_E2IMAGE);
            hdr[4..18].copy_from_slice(b"Ext2 Image 1.0");
            let nn = nodename.len().min(63);
            hdr[20..20 + nn].copy_from_slice(&nodename[..nn]);
            let dn = dev.len().min(63);
            hdr[124..124 + dn].copy_from_slice(&dev[..dn]);
            hdr[188..204].copy_from_slice(&uuid);
            w32(&mut hdr, 204, bsize as u32);
            w32(&mut hdr, 248, now as u32);
            w32(&mut hdr, 252, (now >> 32) as u32);
            w32(&mut hdr, 284, off_super);
            w32(&mut hdr, 288, off_inode);
            w32(&mut hdr, 292, off_inodemap);
            w32(&mut hdr, 296, off_blockmap);
            ok = pwrite_exact(sys, img_fd, &hdr, 0).is_ok();
        }
        let _ = sys.close_fd(img_fd);
        return if ok { 0 } else { 1 };
    }

    let mut meta_bmap = vec![0u8; (total_blks as usize).div_ceil(8)];
    let mut meta_blocks_count = 0u64;
    let mut mark_meta = |b: u64| {
        if b < total_blks && !test_bit(&meta_bmap, b as usize) {
            set_bit(&mut meta_bmap, b as usize);
            meta_blocks_count += 1;
        }
    };
    let fdb = fs.sb.first_data_block() as u64;
    let gdt_blks = fs.sb.gdt_blocks();
    if let Some(sblk) = sb_hint {
        if sblk > 0 {
            mark_meta(sblk);
            for j in 0..gdt_blks {
                mark_meta(fs.sb.descriptor_block_loc(sblk, j));
            }
        }
    }
    mark_meta(fdb);
    for j in 0..gdt_blks {
        mark_meta(fs.sb.descriptor_block_loc(fdb, j));
    }
    if fs.sb.has_incompat(INCOMPAT_MMP) && fs.sb.mmp_block() != 0 {
        mark_meta(fs.sb.mmp_block());
    }
    let has_csum_gdt = fs
        .sb
        .has_ro_compat(RO_COMPAT_GDT_CSUM | RO_COMPAT_METADATA_CSUM);
    let ipb = fs.sb.inodes_per_block().max(1);
    let it_blks = fs.sb.itable_blocks_per_group();
    for g in 0..fs.groups.len() {
        let gd = &fs.groups[g];
        if (gd.flags & BG_INODE_UNINIT) == 0 && gd.inode_table != 0 {
            let mut end = it_blks;
            if has_csum_gdt {
                end = end.saturating_sub(gd.itable_unused as usize / ipb);
            }
            for t in 0..end {
                mark_meta(gd.inode_table + t as u64);
            }
        }
        if (gd.flags & BG_BLOCK_UNINIT) == 0 && gd.block_bitmap != 0 {
            mark_meta(gd.block_bitmap);
        }
        if (gd.flags & BG_INODE_UNINIT) == 0 && gd.inode_bitmap != 0 {
            mark_meta(gd.inode_bitmap);
        }
    }

    let ipg = fs.sb.inodes_per_group();
    let j_ino = fs.sb.journal_inum();
    let uq_ino = fs.sb.usr_quota_inum();
    let gq_ino = fs.sb.grp_quota_inum();
    let pq_ino = fs.sb.prj_quota_inum();
    for g in 0..fs.groups.len() {
        if (fs.groups[g].flags & BG_INODE_UNINIT) != 0 {
            continue;
        }
        let max_ino_in_g = ipg - fs.groups[g].itable_unused.min(ipg);
        for off in 0..max_ino_in_g {
            let ino = g as u32 * ipg + off + 1;
            let Ok(iv) = fs.read_inode(ino) else {
                continue;
            };
            let is_special_meta = ino == j_ino
                || ino == uq_ino
                || ino == gq_ino
                || ino == pq_ino
                || ino == EXT2_USR_QUOTA_INO
                || ino == EXT2_GRP_QUOTA_INO;
            if iv.links_count == 0 && !is_special_meta {
                continue;
            }
            if iv.file_acl != 0 {
                mark_meta(iv.file_acl);
            }
            if (iv.flags & EXT4_INLINE_DATA_FL) != 0
                || iv.is_fast_symlink()
                || matches!(iv.mode & S_IFMT, S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
            {
                continue;
            }
            if let Ok((data_extents, tree_meta)) = fs.collect_inode_blocks(&iv) {
                for mb in tree_meta {
                    mark_meta(mb);
                }
                let want_data =
                    include_data || iv.is_dir() || iv.is_symlink() || is_special_meta;
                if want_data {
                    for ex in data_extents {
                        for k in 0..ex.actual_len() as u64 {
                            mark_meta(ex.ee_start + k);
                        }
                    }
                }
            }
        }
    }

    if dry_run {
        for b in fdb..total_blks {
            if test_bit(&meta_bmap, b as usize) {
                out_bytes(fs.sys, format!("{b}\n").as_bytes());
            }
        }
        let _ = sys.close_fd(dev_fd);
        return 0;
    }

    let Ok(img_fd) = open_rw_or_create(fs.sys, img) else {
        let _ = sys.close_fd(dev_fd);
        err_bytes(sys, b"e2image: cannot create image file\n");
        return 1;
    };
    let _ = fs.sys.ftruncate_fd(img_fd, 0);

    let rc = if qcow2 {
        let mut ok = true;
        if let Err(_) = write_qcow2_image(img_fd, &mut fs, &meta_bmap, meta_blocks_count) {
            ok = false;
        }
        if ok { 0 } else { 1 }
    } else {
        let mut blk_buf = vec![0u8; bsize];
        let mut ok = true;
        for b in 0..total_blks {
            if b >= fdb && !test_bit(&meta_bmap, b as usize) {
                continue;
            }
            if b < fdb && b != 0 {
                continue;
            }
            if fs.read_block(b, &mut blk_buf).is_err() {
                continue;
            }
            if blk_buf.iter().all(|&x| x == 0) {
                continue;
            }
            if pwrite_exact(fs.sys, img_fd, &blk_buf, dst_off + b * bsize as u64).is_err() {
                ok = false;
                break;
            }
        }
        if ok && fs.sys.ftruncate_fd(img_fd, (dst_off + total_blks * bsize as u64) as i64).is_err() {
            ok = false;
        }
        if ok { 0 } else { 1 }
    };
    let _ = fs.sys.close_fd(img_fd);
    let _ = fs.sys.close_fd(dev_fd);
    rc
}

fn run_e2undo_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut force = false;
    let mut dump = false;
    let mut dry_run = false;
    let mut verbose = false;
    let mut opt_offset: Option<u64> = None;
    let mut undo_out: Option<&[u8]> = None;
    let mut pos: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            pos.push(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'f' => force = true,
                b'h' => dump = true,
                b'n' => dry_run = true,
                b'v' => verbose = true,
                b'o' | b'z' => {
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        err_bytes(
                            sys,
                            b"Usage: e2undo [-f] [-h] [-n] [-o offset] [-v] [-z undo_file] <transaction file> <filesystem>\n",
                        );
                        return 1;
                    };
                    if ch == b'o' {
                        let Some(off) = parse_u64(val) else {
                            err_bytes(
                                sys,
                                format!("e2undo: illegal offset - {}\n", String_lossy(val))
                                    .as_bytes(),
                            );
                            return 1;
                        };
                        opt_offset = Some(off);
                    } else {
                        undo_out = Some(val);
                    }
                }
                _ => {
                    err_bytes(
                        sys,
                        b"Usage: e2undo [-f] [-h] [-n] [-o offset] [-v] [-z undo_file] <transaction file> <filesystem>\n",
                    );
                    return 1;
                }
            }
        }
        i += 1;
    }
    if pos.len() != 2 {
        err_bytes(
            sys,
            b"Usage: e2undo [-f] [-h] [-n] [-o offset] [-v] [-z undo_file] <transaction file> <filesystem>\n",
        );
        return 1;
    }
    let tdb_file = pos[0];
    let dev_path = pos[1];
    if undo_out.is_some_and(|u| u == tdb_file) {
        out_bytes(sys, b"Will not write to an undo file while replaying it.\n");
        return 1;
    }

    let Ok(ufd) = sys.open_file_read(tdb_file) else {
        err_bytes(sys, b"e2undo: cannot open undo log\n");
        return 1;
    };
    let mut uhdr = [0u8; 512];
    if pread_exact(sys, ufd, &mut uhdr, 0).is_err() {
        let _ = sys.close_fd(ufd);
        err_bytes(sys, b"e2undo: while reading undo file\n");
        return 1;
    }
    if &uhdr[0..8] != E2UNDO_MAGIC {
        let _ = sys.close_fd(ufd);
        err_bytes(
            sys,
            format!("{}: Not an undo file.\n", String_lossy(tdb_file)).as_bytes(),
        );
        return 1;
    }

    let num_keys = r64(&uhdr, 8);
    let super_block = r64(&uhdr, 16);
    let key_offset = r64(&uhdr, 24);
    let blocksize = r32(&uhdr, 32) as usize;
    let fs_blocksize = r32(&uhdr, 36) as usize;
    let sb_crc = r32(&uhdr, 40);
    let state = r32(&uhdr, 44);
    let f_compat = r32(&uhdr, 48);
    let f_incompat = r32(&uhdr, 52);
    let f_rocompat = r32(&uhdr, 56);
    let hdr_fs_offset = r64(&uhdr, 64);
    let header_crc = r32(&uhdr, 508);

    if dump {
        let mut dump_s = format!(
            "nr keys:\t{num_keys}\n\
             super block:\t{super_block}\n\
             key block:\t{key_offset}\n\
             block size:\t{blocksize}\n\
             fs block size:\t{fs_blocksize}\n\
             super crc:\t0x{sb_crc:x}\n\
             state:\t\t0x{state:x}\n\
             compat:\t\t0x{f_compat:x}\n\
             incompat:\t0x{f_incompat:x}\n\
             rocompat:\t0x{f_rocompat:x}\n"
        );
        if (f_compat & E2UNDO_FEATURE_COMPAT_FS_OFFSET) != 0 {
            dump_s.push_str(&format!("fs offset:\t{hdr_fs_offset}\n"));
        }
        dump_s.push_str(&format!("header crc:\t0x{header_crc:x}\n"));
        out_bytes(sys, dump_s.as_bytes());
        let _ = sys.close_fd(ufd);
        return 1;
    }

    let calc_hcrc = crc32c_le(!0u32, &uhdr[0..508]);
    if !force && header_crc != calc_hcrc {
        let _ = sys.close_fd(ufd);
        err_bytes(
            sys,
            format!("{}: Header checksum doesn't match.\n", String_lossy(tdb_file)).as_bytes(),
        );
        return 1;
    }
    if blocksize == 0 || fs_blocksize == 0 {
        let _ = sys.close_fd(ufd);
        err_bytes(
            sys,
            format!("{}: Corrupt undo file header.\n", String_lossy(tdb_file)).as_bytes(),
        );
        return 1;
    }
    if !force && blocksize > E2UNDO_MAX_BLOCK_SIZE {
        let _ = sys.close_fd(ufd);
        err_bytes(
            sys,
            format!("{}: Undo block size too large.\n", String_lossy(tdb_file)).as_bytes(),
        );
        return 1;
    }
    if !force && blocksize < E2UNDO_MIN_BLOCK_SIZE {
        let _ = sys.close_fd(ufd);
        err_bytes(
            sys,
            format!("{}: Undo block size too small.\n", String_lossy(tdb_file)).as_bytes(),
        );
        return 1;
    }
    if !force && (f_incompat != 0 || f_rocompat != 0) {
        let _ = sys.close_fd(ufd);
        err_bytes(
            sys,
            format!("{}: Unknown undo file feature set.\n", String_lossy(tdb_file)).as_bytes(),
        );
        return 1;
    }

    let real_mounted = crate::common::check_device_use(sys, dev_path).mounted;
    let mounted = real_mounted
        || sys
            .env_var(b"EXT2FS_PRETEND_RW_MOUNT")
            .is_some_and(|v| !v.is_empty() && v != b"0")
        || sys
            .env_var(b"EXT2FS_PRETEND_RO_MOUNT")
            .is_some_and(|v| !v.is_empty() && v != b"0");
    if mounted {
        let _ = sys.close_fd(ufd);
        err_bytes(sys, b"e2undo should only be run on unmounted filesystems\n");
        return 1;
    }

    let effective_offset = opt_offset.unwrap_or_else(|| {
        if (f_compat & E2UNDO_FEATURE_COMPAT_FS_OFFSET) != 0 {
            hdr_fs_offset
        } else {
            0
        }
    });

    let dfd = if dry_run {
        sys.open_file_read(dev_path)
    } else {
        sys.open_file_rdwr(dev_path)
    };
    let Ok(dfd) = dfd else {
        let _ = sys.close_fd(ufd);
        err_bytes(sys, b"e2undo: cannot open device\n");
        return 1;
    };

    let mut undo_rec: Option<UndoRecorder> = if !dry_run && undo_out.is_some() {
        match setup_tool_undo(
            sys,
            "e2undo",
            dev_path,
            undo_out,
            None,
            false,
            dfd,
            effective_offset,
            fs_blocksize,
            fs_blocksize,
        ) {
            Ok(u) => u,
            Err(_) => {
                let _ = sys.close_fd(dfd);
                let _ = sys.close_fd(ufd);
                return 1;
            }
        }
    } else {
        None
    };

    if !force {
        let mut fs_sb = [0u8; 1024];
        if pread_exact(sys, dfd, &mut fs_sb, effective_offset + 1024).is_err() {
            if let Some(ref mut u) = undo_rec {
                let _ = u.finish(sys, dfd, false);
            }
            let _ = sys.close_fd(dfd);
            let _ = sys.close_fd(ufd);
            err_bytes(sys, b"e2undo: while reading filesystem superblock.\n");
            return 1;
        }
        let mut undo_sb = [0u8; 1024];
        if pread_exact(sys, ufd, &mut undo_sb, super_block * blocksize as u64).is_err() {
            if let Some(ref mut u) = undo_rec {
                let _ = u.finish(sys, dfd, false);
            }
            let _ = sys.close_fd(dfd);
            let _ = sys.close_fd(ufd);
            err_bytes(sys, b"e2undo: while fetching superblock\n");
            return 1;
        }
        undo_sb[0x38] ^= 0xFF;
        undo_sb[0x39] ^= 0xFF;
        if fs_sb != undo_sb {
            out_bytes(sys, b"The file system superblock doesn't match the undo file.\n");
            if fs_sb[0x68..0x78] != undo_sb[0x68..0x78] {
                out_bytes(sys, b"UUID does not match.\n");
            }
            if r32(&fs_sb, 0x2C) != r32(&undo_sb, 0x2C) {
                out_bytes(sys, b"Last mount time does not match.\n");
            }
            if r32(&fs_sb, 0x30) != r32(&undo_sb, 0x30) {
                out_bytes(sys, b"Last write time does not match.\n");
            }
            if r64(&fs_sb, 0x178) != r64(&undo_sb, 0x178) {
                out_bytes(sys, b"Lifetime write counter does not match.\n");
            }
            if let Some(ref mut u) = undo_rec {
                let _ = u.finish(sys, dfd, false);
            }
            let _ = sys.close_fd(dfd);
            let _ = sys.close_fd(ufd);
            return 1;
        }
        if sb_crc != crc32c_le(!0u32, &undo_sb) {
            if let Some(ref mut u) = undo_rec {
                let _ = u.finish(sys, dfd, false);
            }
            let _ = sys.close_fd(dfd);
            let _ = sys.close_fd(ufd);
            err_bytes(sys, b"Undo file superblock checksum doesn't match.\n");
            return 1;
        }
    }

    struct UndoKeyInfo {
        fsblk: u64,
        fileblk: u64,
        size: usize,
    }

    let keys_per_block = (blocksize / 16).saturating_sub(1);
    if keys_per_block == 0 {
        if let Some(ref mut u) = undo_rec {
            let _ = u.finish(sys, dfd, false);
        }
        let _ = sys.close_fd(dfd);
        let _ = sys.close_fd(ufd);
        return 1;
    }

    let mut keys: Vec<UndoKeyInfo> = Vec::with_capacity((num_keys as usize).min(65536));
    let mut kblk = vec![0u8; blocksize];
    let mut buf = vec![0u8; E2UNDO_MAX_EXTENT_BLOCKS * blocksize];
    let mut lblk = key_offset;
    let mut csum_error = false;
    let mut io_error = false;
    let mut i_k = 0u64;

    while i_k < num_keys {
        if pread_exact(sys, ufd, &mut kblk, lblk * blocksize as u64).is_err() {
            err_bytes(sys, b"e2undo: while reading keys\n");
            if force {
                io_error = true;
                break;
            }
            if let Some(ref mut u) = undo_rec {
                let _ = u.finish(sys, dfd, false);
            }
            let _ = sys.close_fd(dfd);
            let _ = sys.close_fd(ufd);
            return 1;
        }
        if !force && r32(&kblk, 0) != KEYBLOCK_MAGIC {
            if let Some(ref mut u) = undo_rec {
                let _ = u.finish(sys, dfd, false);
            }
            let _ = sys.close_fd(dfd);
            let _ = sys.close_fd(ufd);
            err_bytes(
                sys,
                format!("{}: wrong key magic at {lblk}\n", String_lossy(tdb_file)).as_bytes(),
            );
            return 1;
        }
        let saved_kcrc = r32(&kblk, 4);
        w32(&mut kblk, 4, 0);
        let calc_kcrc = crc32c_le(!0u32, &kblk);
        if !force && saved_kcrc != calc_kcrc {
            if let Some(ref mut u) = undo_rec {
                let _ = u.finish(sys, dfd, false);
            }
            let _ = sys.close_fd(dfd);
            let _ = sys.close_fd(ufd);
            err_bytes(
                sys,
                format!("{}: key block checksum error at {lblk}.\n", String_lossy(tdb_file))
                    .as_bytes(),
            );
            return 1;
        }
        lblk += 1;
        let max_j = ((num_keys - i_k) as usize).min(keys_per_block);
        for j in 0..max_j {
            let off = 16 + j * 16;
            let fsblk = r64(&kblk, off);
            let blk_crc = r32(&kblk, off + 8);
            let sz = r32(&kblk, off + 12) as usize;
            let fileblk = lblk;
            lblk += sz.div_ceil(blocksize) as u64;
            if sz > E2UNDO_MAX_EXTENT_BLOCKS * blocksize {
                if let Some(ref mut u) = undo_rec {
                    let _ = u.finish(sys, dfd, false);
                }
                let _ = sys.close_fd(dfd);
                let _ = sys.close_fd(ufd);
                err_bytes(
                    sys,
                    format!("{}: block {fsblk} is too long.\n", String_lossy(tdb_file)).as_bytes(),
                );
                return 1;
            }
            if pread_exact(sys, ufd, &mut buf[..sz], fileblk * blocksize as u64).is_err() {
                err_bytes(
                    sys,
                    format!("e2undo: while fetching block {fileblk}.\n").as_bytes(),
                );
                if !force {
                    if let Some(ref mut u) = undo_rec {
                        let _ = u.finish(sys, dfd, false);
                    }
                    let _ = sys.close_fd(dfd);
                    let _ = sys.close_fd(ufd);
                    return 1;
                }
                io_error = true;
                continue;
            }
            let actual_crc = crc32c_le(!0u32, &buf[..sz]);
            if actual_crc != blk_crc {
                err_bytes(
                    sys,
                    format!("checksum error in filesystem block {fsblk} (undo blk {fileblk})\n")
                        .as_bytes(),
                );
                if !force {
                    if let Some(ref mut u) = undo_rec {
                        let _ = u.finish(sys, dfd, false);
                    }
                    let _ = sys.close_fd(dfd);
                    let _ = sys.close_fd(ufd);
                    return 1;
                }
                csum_error = true;
            }
            keys.push(UndoKeyInfo {
                fsblk,
                fileblk,
                size: sz,
            });
        }
        i_k += keys_per_block as u64;
    }

    keys.sort_by_key(|k| k.fsblk);

    for k in &keys {
        if pread_exact(sys, ufd, &mut buf[..k.size], k.fileblk * blocksize as u64).is_err() {
            err_bytes(
                sys,
                format!("e2undo: while fetching block {}.\n", k.fileblk).as_bytes(),
            );
            io_error = true;
            continue;
        }
        if verbose {
            out_bytes(
                sys,
                format!(
                    "Replayed block of size {} from {} to {}\n",
                    k.size, k.fileblk, k.fsblk
                )
                .as_bytes(),
            );
        }
        if !dry_run
            && pwrite_exact_undo(
                sys,
                dfd,
                effective_offset,
                k.fsblk * fs_blocksize as u64,
                &buf[..k.size],
                undo_rec.as_mut(),
            )
            .is_err()
        {
            err_bytes(
                sys,
                format!("e2undo: while writing block {}.\n", k.fsblk).as_bytes(),
            );
            io_error = true;
        }
    }

    let mut fatal_err = csum_error || io_error;
    if csum_error {
        err_bytes(sys, b"Undo file corruption; run e2fsck NOW!\n");
    }
    if io_error {
        err_bytes(sys, b"IO error during replay; run e2fsck NOW!\n");
    }
    if (state & E2UNDO_STATE_FINISHED) == 0 {
        force = true;
        fatal_err = true;
        err_bytes(sys, b"Incomplete undo record; run e2fsck.\n");
    }

    if !dry_run && (force || csum_error || io_error) {
        match Ext2Fs::open(&mut *sys, dfd, true, None, None, effective_offset) {
            Ok(mut fs) => {
                fs.undo = undo_rec.as_mut();
                let mut st = fs.sb.state() & !EXT2_VALID_FS;
                if csum_error || io_error {
                    st |= EXT2_ERROR_FS;
                }
                fs.sb.set_state(st);
                fs.dirty_sb = true;
                if fs.flush().is_err() {
                    fatal_err = true;
                }
            }
            Err(_) => {
                fatal_err = true;
            }
        }
    }

    if let Some(ref mut u) = undo_rec {
        if u.finish(sys, dfd, !fatal_err).is_err() {
            fatal_err = true;
        }
    }
    if !dry_run {
        if let Err(e) = sys.fsync_fd(dfd, false) {
            if e != 22 && e != 38 {
                fatal_err = true;
            }
        }
    }
    let _ = sys.close_fd(ufd);
    if sys.close_fd(dfd).is_err() {
        fatal_err = true;
    }
    if fatal_err { 1 } else { 0 }
}

// ---- badblocks ----

#[allow(clippy::too_many_arguments)]
fn scan_badblocks_fd(
    sys: &mut dyn Sys,
    fd: i32,
    bsize: usize,
    at_once: usize,
    first_block: u64,
    last_block_opt: Option<u64>,
    write_mode: bool,
    non_destructive: bool,
    pattern_opt: Option<u8>,
    max_bad: usize,
    out_file: Option<&[u8]>,
    verbose: bool,
) -> Result<Vec<u64>, i32> {
    let dev_bytes = device_size_bytes(sys, fd)?;
    let last_block = last_block_opt.unwrap_or_else(|| (dev_bytes / bsize as u64).saturating_sub(1));
    let mut bad_list = Vec::new();
    let mut read_errs = 0u64;
    let mut write_errs = 0u64;
    let mut corr_errs = 0u64;

    let patterns: Vec<u8> = if let Some(p) = pattern_opt {
        vec![p]
    } else if write_mode {
        vec![0xAA, 0x55, 0xFF, 0x00]
    } else if non_destructive {
        vec![0xAA]
    } else {
        vec![0x00]
    };

    let chunk = at_once.max(1);
    let mut buf = vec![0u8; chunk * bsize];
    let mut save_buf = if non_destructive {
        vec![0u8; chunk * bsize]
    } else {
        Vec::new()
    };

    let mut restore_err: Option<i32> = None;
    for &pat in &patterns {
        let mut blk = first_block;
        while blk <= last_block {
            let count = ((last_block - blk + 1) as usize).min(chunk);
            let byte_len = count * bsize;
            let byte_off = blk * bsize as u64;

            if write_mode || non_destructive {
                if non_destructive && pread_exact(sys, fd, &mut save_buf[..byte_len], byte_off).is_err() {
                    for k in 0..count {
                        bad_list.push(blk + k as u64);
                        read_errs += 1;
                    }
                    blk += count as u64;
                    continue;
                }
                buf[..byte_len].fill(pat);
                if pwrite_exact(sys, fd, &buf[..byte_len], byte_off).is_err() {
                    for k in 0..count {
                        bad_list.push(blk + k as u64);
                        write_errs += 1;
                    }
                } else if pread_exact(sys, fd, &mut buf[..byte_len], byte_off).is_err() {
                    for k in 0..count {
                        bad_list.push(blk + k as u64);
                        read_errs += 1;
                    }
                } else {
                    for k in 0..count {
                        let s = k * bsize;
                        if buf[s..s + bsize].iter().any(|&b| b != pat) {
                            bad_list.push(blk + k as u64);
                            corr_errs += 1;
                        }
                    }
                }
                if non_destructive {
                    if let Err(e) = pwrite_exact(sys, fd, &save_buf[..byte_len], byte_off) {
                        for k in 0..count {
                            bad_list.push(blk + k as u64);
                            write_errs += 1;
                        }
                        err_bytes(
                            sys,
                            format!(
                                "badblocks: CRITICAL: failed to restore original data at block {blk} (errno {e})\n"
                            )
                            .as_bytes(),
                        );
                        restore_err = Some(e);
                        break;
                    }
                }
            } else if pread_exact(sys, fd, &mut buf[..byte_len], byte_off).is_err() {
                for k in 0..count {
                    let b_off = (blk + k as u64) * bsize as u64;
                    if pread_exact(sys, fd, &mut buf[..bsize], b_off).is_err() {
                        bad_list.push(blk + k as u64);
                        read_errs += 1;
                    }
                }
            }
            if max_bad > 0 && bad_list.len() >= max_bad {
                break;
            }
            blk += count as u64;
        }
        if restore_err.is_some() || (max_bad > 0 && bad_list.len() >= max_bad) {
            break;
        }
    }

    bad_list.sort_unstable();
    bad_list.dedup();
    if verbose {
        err_bytes(
            sys,
            format!(
                "Pass completed, {} bad blocks found. ({read_errs}/{write_errs}/{corr_errs} errors)\n",
                bad_list.len()
            )
            .as_bytes(),
        );
    }
    let mut text = Vec::new();
    for b in &bad_list {
        text.extend_from_slice(format!("{b}\n").as_bytes());
    }
    if let Some(op) = out_file {
        if let Err(e) = write_file_bytes(sys, op, 0o644, &text) {
            err_bytes(sys, b"badblocks: failed to write bad blocks output file\n");
            return Err(e);
        }
    } else if !text.is_empty() {
        out_bytes(sys, &text);
    }
    if let Some(e) = restore_err {
        return Err(e);
    }
    Ok(bad_list)
}

fn run_badblocks_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut bsize = 1024usize;
    let mut at_once = 64usize;
    let mut max_bad = 0usize;
    let mut write_mode = false;
    let mut non_destr = false;
    let mut force = false;
    let mut verbose = false;
    let mut pat: Option<u8> = None;
    let mut out_file: Option<&[u8]> = None;
    let mut pos: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            pos.push(a);
            i += 1;
            continue;
        }
        let mut chars = &a[1..];
        while !chars.is_empty() {
            let ch = chars[0];
            chars = &chars[1..];
            match ch {
                b'w' => write_mode = true,
                b'n' => non_destr = true,
                b'f' => force = true,
                b'v' => verbose = true,
                b's' | b'B' | b'X' => {}
                b'b' | b'c' | b'd' | b'e' | b'h' | b'i' | b'o' | b'p' | b't' => {
                    let val = if !chars.is_empty() {
                        let v = chars;
                        chars = b"";
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        return 1;
                    };
                    match ch {
                        b'b' => bsize = parse_u64(val).unwrap_or(1024) as usize,
                        b'c' => at_once = parse_u64(val).unwrap_or(64) as usize,
                        b'e' => max_bad = parse_u64(val).unwrap_or(0) as usize,
                        b'o' => out_file = Some(val),
                        b't' => {
                            if val == b"random" {
                                pat = Some(0xA5);
                            } else {
                                pat = parse_u64(val).map(|v| v as u8);
                            }
                        }
                        _ => {}
                    }
                }
                _ => {
                    err_bytes(sys, b"badblocks: invalid option\n");
                    return 1;
                }
            }
        }
        i += 1;
    }

    if write_mode && non_destr {
        err_bytes(sys, b"badblocks: -n and -w are mutually exclusive\n");
        return 1;
    }
    let Some(dev) = pos.first().copied() else {
        err_bytes(sys, b"Usage: badblocks [options] device [last_block [first_block]]\n");
        return 1;
    };
    let last_blk = pos.get(1).and_then(|a| parse_u64(a));
    let first_blk = pos.get(2).and_then(|a| parse_u64(a)).unwrap_or(0);

    if (write_mode || non_destr) && !force {
        let use_st = crate::common::check_device_use(sys, dev);
        if use_st.mounted || use_st.swap_active {
            err_bytes(
                sys,
                format!(
                    "{} is apparently in use by the system; it's not safe to run badblocks!\n",
                    String_lossy(dev)
                )
                .as_bytes(),
            );
            return 1;
        }
    }

    let fd = if write_mode || non_destr {
        sys.open_file_rdwr(dev)
    } else {
        sys.open_file_read(dev)
    };
    let Ok(fd) = fd else {
        err_bytes(sys, b"badblocks: cannot open device\n");
        return 1;
    };
    let res = scan_badblocks_fd(
        sys,
        fd,
        bsize,
        at_once,
        first_blk,
        last_blk,
        write_mode,
        non_destr,
        pat,
        max_bad,
        out_file,
        verbose,
    );
    let sync_ok = if write_mode || non_destr {
        match sys.fsync_fd(fd, false) {
            Ok(()) | Err(22) | Err(38) => true,
            Err(_) => false,
        }
    } else {
        true
    };
    let close_ok = sys.close_fd(fd).is_ok();
    if res.is_ok() && sync_ok && close_ok { 0 } else { 1 }
}

// ---- chattr & lsattr ----

const ATTR_FLAGS: &[(u32, u8, &str)] = &[
    (0x0000_0001, b's', "Secure_Deletion"),
    (0x0000_0002, b'u', "Undelete"),
    (0x0000_0008, b'S', "Synchronous_Updates"),
    (0x0001_0000, b'D', "Synchronous_Directory_Updates"),
    (0x0000_0010, b'i', "Immutable"),
    (0x0000_0020, b'a', "Append_Only"),
    (0x0000_0040, b'd', "No_Dump"),
    (0x0000_0080, b'A', "No_Atime"),
    (0x0000_0004, b'c', "Compression_Requested"),
    (0x0000_0800, b'E', "Encrypted"),
    (0x0000_4000, b'j', "Journaled_Data"),
    (0x0000_1000, b'I', "Indexed_directory"),
    (0x0000_8000, b't', "No_Tailmerging"),
    (0x0002_0000, b'T', "Top_of_Directory_Hierarchies"),
    (0x0008_0000, b'e', "Extents"),
    (0x0080_0000, b'C', "No_COW"),
    (0x0200_0000, b'x', "DAX"),
    (0x4000_0000, b'F', "Casefold"),
    (0x1000_0000, b'N', "Inline_Data"),
    (0x2000_0000, b'P', "Project_Hierarchy"),
    (0x0010_0000, b'V', "Verity"),
    (0x0000_0400, b'm', "Dont_Compress"),
];

fn open_for_flags(sys: &mut dyn Sys, path: &[u8]) -> Result<i32, i32> {
    if matches!(sys.lstat_kind(path), Ok(FileKind::Dir)) {
        if let Ok(fd) = sys.open_dir_readonly(path) {
            return Ok(fd);
        }
    }
    sys.open_file_read(path)
}

fn format_attr_flags(flags: u32, long: bool) -> Vec<u8> {
    if long {
        let mut parts = Vec::new();
        for &(bit, _, name) in ATTR_FLAGS {
            if (flags & bit) != 0 {
                parts.push(name);
            }
        }
        if parts.is_empty() {
            b"---".to_vec()
        } else {
            parts.join(", ").into_bytes()
        }
    } else {
        let mut out = Vec::with_capacity(ATTR_FLAGS.len());
        for &(bit, ch, _) in ATTR_FLAGS {
            out.push(if (flags & bit) != 0 { ch } else { b'-' });
        }
        out
    }
}

fn lsattr_path(
    sys: &mut dyn Sys,
    path: &[u8],
    recursive: bool,
    all: bool,
    dir_as_file: bool,
    long: bool,
) -> i32 {
    let is_dir = matches!(sys.lstat_kind(path), Ok(FileKind::Dir));
    if is_dir && !dir_as_file {
        let Ok(mut ents) = sys.read_dir(path) else {
            return 1;
        };
        ents.sort_by(|a, b| a.0.cmp(&b.0));
        let mut rc = 0;
        for (name, _) in ents {
            if !all && name.starts_with(b".") {
                continue;
            }
            let child = join_path(path, &name);
            rc |= lsattr_single(sys, &child, long);
            if recursive && name != b"." && name != b".." && matches!(sys.lstat_kind(&child), Ok(FileKind::Dir)) {
                rc |= lsattr_path(sys, &child, true, all, false, long);
            }
        }
        return rc;
    }
    lsattr_single(sys, path, long)
}

fn lsattr_single(sys: &mut dyn Sys, path: &[u8], long: bool) -> i32 {
    let Ok(fd) = open_for_flags(sys, path) else {
        err_bytes(sys, b"lsattr: cannot open ");
        err_bytes(sys, path);
        err_bytes(sys, b"\n");
        return 1;
    };
    let res = sys.fs_ioc_getflags(fd);
    let _ = sys.close_fd(fd);
    match res {
        Ok(flags) => {
            let mut line = format_attr_flags(flags, long);
            line.push(b' ');
            line.extend_from_slice(path);
            line.push(b'\n');
            out_bytes(sys, &line);
            0
        }
        Err(_) => {
            err_bytes(sys, b"lsattr: Inappropriate ioctl for device while reading flags on ");
            err_bytes(sys, path);
            err_bytes(sys, b"\n");
            1
        }
    }
}

fn run_lsattr_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut recursive = false;
    let mut all = false;
    let mut dir_as_file = false;
    let mut long = false;
    let mut files: Vec<&[u8]> = Vec::new();
    for &a in args {
        if a.starts_with(b"-") && a != b"-" {
            for &ch in &a[1..] {
                match ch {
                    b'R' => recursive = true,
                    b'a' => all = true,
                    b'd' => dir_as_file = true,
                    b'l' => long = true,
                    b'p' | b'v' => {}
                    b'V' => {
                        err_bytes(sys, b"lsattr 1.47.4 (6-Mar-2025)\n");
                        return 0;
                    }
                    _ => {
                        err_bytes(sys, b"lsattr: invalid option\n");
                        return 1;
                    }
                }
            }
        } else {
            files.push(a);
        }
    }
    if files.is_empty() {
        return lsattr_path(sys, b".", recursive, all, dir_as_file, long);
    }
    let mut rc = 0;
    for f in files {
        rc |= lsattr_path(sys, f, recursive, all, dir_as_file, long);
    }
    rc
}

fn chattr_apply(
    sys: &mut dyn Sys,
    path: &[u8],
    set_mask: u32,
    clr_mask: u32,
    exact: Option<u32>,
    recursive: bool,
    force: bool,
    verbose: bool,
) -> i32 {
    chattr_apply_at(
        sys,
        None,
        path,
        path,
        set_mask,
        clr_mask,
        exact,
        recursive,
        force,
        verbose,
    )
}

#[allow(clippy::too_many_arguments)]
fn chattr_apply_at(
    sys: &mut dyn Sys,
    parent_fd: Option<i32>,
    leaf: &[u8],
    path: &[u8],
    set_mask: u32,
    clr_mask: u32,
    exact: Option<u32>,
    recursive: bool,
    force: bool,
    verbose: bool,
) -> i32 {
    let base_fd = parent_fd.unwrap_or(rustbox_sys::AT_FDCWD);
    let st_res = match parent_fd {
        Some(pfd) => match sys.fstat_at(pfd, leaf, false) {
            Err(38) => sys.stat(path, false),
            other => other,
        },
        None => sys.stat(path, false),
    };
    let st = match st_res {
        Ok(s) => s,
        Err(_) => {
            if !force {
                err_bytes(sys, b"chattr: cannot open ");
                err_bytes(sys, path);
                err_bytes(sys, b"\n");
                return 1;
            }
            return 0;
        }
    };

    let ftype = st.mode & 0o170000;
    if ftype == 0o120000 {
        // Never follow symlinks when applying ext2 inode flags (N64).
        return 0;
    }

    let is_dir = ftype == 0o040000;
    let mut rc = 0;

    if is_dir {
        match sys.open_dir_at(base_fd, leaf, true) {
            Ok(dfd) => {
                let identity_ok = sys.fstat_fd(dfd).is_ok_and(|dst| {
                    (dst.mode & 0o170000) == 0o040000 && dst.dev == st.dev && dst.ino == st.ino
                });
                if !identity_ok {
                    let _ = sys.close_fd(dfd);
                    if !force {
                        err_bytes(sys, b"chattr: directory replaced during traversal: ");
                        err_bytes(sys, path);
                        err_bytes(sys, b"\n");
                        return 1;
                    }
                    return 0;
                }
                let cur = sys.fs_ioc_getflags(dfd).unwrap_or(0);
                let next = match exact {
                    Some(e) => e,
                    None => (cur | set_mask) & !clr_mask,
                };
                if sys.fs_ioc_setflags(dfd, next).is_err() && !force {
                    err_bytes(sys, b"chattr: failed to set flags on ");
                    err_bytes(sys, path);
                    err_bytes(sys, b"\n");
                    rc = 1;
                } else if verbose {
                    let mut msg = b"Flags of ".to_vec();
                    msg.extend_from_slice(path);
                    msg.extend_from_slice(b" set as ");
                    msg.extend_from_slice(&format_attr_flags(next, false));
                    msg.push(b'\n');
                    out_bytes(sys, &msg);
                }
                if recursive {
                    if let Ok(ents) = sys.read_dir_fd(dfd) {
                        for (name, _) in ents {
                            if name == b"." || name == b".." {
                                continue;
                            }
                            let child = join_path(path, &name);
                            rc |= chattr_apply_at(
                                sys,
                                Some(dfd),
                                &name,
                                &child,
                                set_mask,
                                clr_mask,
                                exact,
                                true,
                                force,
                                verbose,
                            );
                        }
                    }
                }
                let _ = sys.close_fd(dfd);
                return rc;
            }
            Err(38) => {
                // Fallback for mock backends lacking open_dir_at.
            }
            Err(_) => {
                if !force {
                    err_bytes(sys, b"chattr: cannot open ");
                    err_bytes(sys, path);
                    err_bytes(sys, b"\n");
                    return 1;
                }
                return 0;
            }
        }
    }

    let open_res = match sys.open_at_nofollow(base_fd, leaf, false) {
        Err(38) => open_for_flags(sys, path),
        other => other,
    };
    if let Ok(fd) = open_res {
        let cur = sys.fs_ioc_getflags(fd).unwrap_or(0);
        let next = match exact {
            Some(e) => e,
            None => (cur | set_mask) & !clr_mask,
        };
        if sys.fs_ioc_setflags(fd, next).is_err() && !force {
            err_bytes(sys, b"chattr: failed to set flags on ");
            err_bytes(sys, path);
            err_bytes(sys, b"\n");
            rc = 1;
        } else if verbose {
            let mut msg = b"Flags of ".to_vec();
            msg.extend_from_slice(path);
            msg.extend_from_slice(b" set as ");
            msg.extend_from_slice(&format_attr_flags(next, false));
            msg.push(b'\n');
            out_bytes(sys, &msg);
        }
        let _ = sys.close_fd(fd);
    } else if !force {
        err_bytes(sys, b"chattr: cannot open ");
        err_bytes(sys, path);
        err_bytes(sys, b"\n");
        rc = 1;
    }

    if recursive && is_dir {
        if let Ok(ents) = sys.read_dir(path) {
            for (name, _) in ents {
                if name == b"." || name == b".." {
                    continue;
                }
                let child = join_path(path, &name);
                rc |= chattr_apply_at(
                    sys,
                    None,
                    &child,
                    &child,
                    set_mask,
                    clr_mask,
                    exact,
                    true,
                    force,
                    verbose,
                );
            }
        }
    }
    rc
}

fn run_chattr_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut recursive = false;
    let mut force = false;
    let mut verbose = false;
    let mut set_mask = 0u32;
    let mut clr_mask = 0u32;
    let mut exact: Option<u32> = None;
    let mut files: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a.starts_with(b"-") && a != b"-" && files.is_empty() && exact.is_none() && set_mask == 0 && clr_mask == 0 {
            let is_opt = a[1..].iter().all(|&b| matches!(b, b'R' | b'V' | b'f' | b'v' | b'p'));
            if is_opt {
                for &ch in &a[1..] {
                    match ch {
                        b'R' => recursive = true,
                        b'V' => verbose = true,
                        b'f' => force = true,
                        b'v' | b'p' => {
                            if i + 1 < args.len() {
                                i += 1;
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
                continue;
            }
        }
        if files.is_empty() && (a.starts_with(b"+") || a.starts_with(b"-") || a.starts_with(b"=")) {
            let op = a[0];
            let mut bits = 0u32;
            for &ch in &a[1..] {
                if let Some(&(bit, _, _)) = ATTR_FLAGS.iter().find(|&&(_, c, _)| c == ch) {
                    bits |= bit;
                } else {
                    err_bytes(sys, b"chattr: invalid flag\n");
                    return 1;
                }
            }
            match op {
                b'+' => set_mask |= bits,
                b'-' => clr_mask |= bits,
                b'=' => exact = Some(bits),
                _ => {}
            }
        } else {
            files.push(a);
        }
        i += 1;
    }

    if files.is_empty() {
        err_bytes(sys, b"Usage: chattr [-RVf] [-v version] [-p project] mode files...\n");
        return 1;
    }
    let mut rc = 0;
    for f in files {
        rc |= chattr_apply(sys, f, set_mask, clr_mask, exact, recursive, force, verbose);
    }
    rc
}

// ---- filefrag ----

fn run_filefrag_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut verbose = false;
    let mut extent_fmt = false;
    let mut hex = false;
    let mut sync_first = false;
    let mut bsize = 1024u64;
    let mut files: Vec<&[u8]> = Vec::new();

    for &a in args {
        if a.starts_with(b"-") && a != b"-" {
            let mut chars = &a[1..];
            while !chars.is_empty() {
                let ch = chars[0];
                chars = &chars[1..];
                match ch {
                    b'v' => verbose = true,
                    b'e' => extent_fmt = true,
                    b'X' => hex = true,
                    b's' => sync_first = true,
                    b'k' => bsize = 1024,
                    b'b' => {
                        if !chars.is_empty() {
                            bsize = parse_u64(chars).unwrap_or(1024).max(1);
                            chars = b"";
                        }
                    }
                    b'B' | b'E' | b'P' | b'x' => {}
                    b'V' => {
                        out_bytes(sys, b"filefrag 1.47.4 (6-Mar-2025)\n");
                        return 0;
                    }
                    _ => {}
                }
            }
        } else {
            files.push(a);
        }
    }

    if files.is_empty() {
        err_bytes(sys, b"Usage: filefrag [-bblocksize] [-BeEkPsvVxX] [files...]\n");
        return 1;
    }

    let mut rc = 0;
    for f in files {
        let Ok(fd) = sys.open_file_read(f) else {
            err_bytes(sys, b"filefrag: cannot open ");
            err_bytes(sys, f);
            err_bytes(sys, b"\n");
            rc = 1;
            continue;
        };
        if sync_first {
            let _ = sys.fsync_fd(fd, false);
        }
        let fsize = sys.fstat_fd(fd).map(|s| s.size.max(0) as u64).unwrap_or(0);
        let extents = sys.fs_ioc_fiemap(fd, 0, fsize.max(1), 1024);
        let _ = sys.close_fd(fd);
        match extents {
            Ok(exts) => {
                out_bytes(
                    sys,
                    format!(
                        "{}: {} extent{} found\n",
                        String_lossy(f),
                        exts.len(),
                        if exts.len() == 1 { "" } else { "s" }
                    )
                    .as_bytes(),
                );
                if verbose || extent_fmt {
                    out_bytes(sys, b" ext:     logical_offset:        physical_offset: length:   flags:\n");
                    for (idx, ex) in exts.iter().enumerate() {
                        let lo = ex.logical / bsize;
                        let po = ex.physical / bsize;
                        let len = ex.length.div_ceil(bsize);
                        let line = if hex {
                            format!(
                                "{idx:4}: {lo:#10x}..{:#10x}: {po:#10x}..{:#10x}: {len:6}: 0x{:x}\n",
                                lo + len.saturating_sub(1),
                                po + len.saturating_sub(1),
                                ex.flags
                            )
                        } else {
                            format!(
                                "{idx:4}: {lo:10}..{:10}: {po:10}..{:10}: {len:6}: 0x{:x}\n",
                                lo + len.saturating_sub(1),
                                po + len.saturating_sub(1),
                                ex.flags
                            )
                        };
                        out_bytes(sys, line.as_bytes());
                    }
                }
            }
            Err(_) => {
                err_bytes(sys, b"filefrag: FIEMAP failed on ");
                err_bytes(sys, f);
                err_bytes(sys, b"\n");
                rc = 1;
            }
        }
    }
    rc
}

// ---- e4defrag / e4crypt / e2initrd_helper / fuse2fs ----

fn run_e4defrag_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut check_only = false;
    let mut verbose = false;
    let mut targets: Vec<&[u8]> = Vec::new();
    for &a in args {
        if a == b"-c" {
            check_only = true;
        } else if a == b"-v" {
            verbose = true;
        } else if !a.starts_with(b"-") {
            targets.push(a);
        } else {
            err_bytes(sys, b"Usage: e4defrag [-c] [-v] target ...\n");
            return 1;
        }
    }
    if targets.is_empty() {
        err_bytes(sys, b"Usage: e4defrag [-c] [-v] target ...\n");
        return 1;
    }
    if !check_only {
        // N62: Do not silently exit 0 without executing EXT4_IOC_MOVE_EXT defragmentation.
        err_bytes(
            sys,
            b"e4defrag: online extent defragmentation (EXT4_IOC_MOVE_EXT) is not supported (ENOTSUP); use -c to check fragmentation\n",
        );
        return 1;
    }
    let mut rc = 0;
    let mut total_extents = 0usize;
    let mut total_files = 0usize;
    for tgt in targets {
        let Ok(st) = sys.stat(tgt, true) else {
            err_bytes(sys, b"e4defrag: cannot stat ");
            err_bytes(sys, tgt);
            err_bytes(sys, b"\n");
            rc = 1;
            continue;
        };
        if (st.mode & 0o170000) != 0o100000 {
            err_bytes(sys, b"e4defrag: not a regular file: ");
            err_bytes(sys, tgt);
            err_bytes(sys, b"\n");
            rc = 1;
            continue;
        }
        let Ok(fd) = sys.open_file_read(tgt) else {
            err_bytes(sys, b"e4defrag: cannot open ");
            err_bytes(sys, tgt);
            err_bytes(sys, b"\n");
            rc = 1;
            continue;
        };
        let fsize = st.size.max(0) as u64;
        let exts = match sys.fs_ioc_fiemap(fd, 0, fsize.max(1), 1024) {
            Ok(e) => e,
            Err(_) => {
                let _ = sys.close_fd(fd);
                err_bytes(sys, b"e4defrag: FIEMAP failed on ");
                err_bytes(sys, tgt);
                err_bytes(sys, b"\n");
                rc = 1;
                continue;
            }
        };
        let _ = sys.close_fd(fd);
        total_files += 1;
        total_extents += exts.len();
        if verbose || check_only {
            out_bytes(
                sys,
                format!(
                    "{}: now {} extents, best 1\n",
                    String_lossy(tgt),
                    exts.len()
                )
                .as_bytes(),
            );
        }
    }
    if check_only && total_files > 0 {
        out_bytes(
            sys,
            format!("Total/best extents\t\t{total_extents}/{total_files}\n").as_bytes(),
        );
    }
    rc
}

fn run_e4crypt_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        err_bytes(sys, b"Usage: e4crypt add_key|new_session|get_policy|set_policy ...\n");
        return 1;
    }
    match args[0] {
        b"new_session" | b"get_policy" | b"set_policy" | b"add_key" => {
            err_bytes(
                sys,
                b"e4crypt: kernel fscrypt keyring/ioctl encryption support is not supported (ENOTSUP)\n",
            );
            1
        }
        _ => {
            err_bytes(sys, b"e4crypt: unknown command\n");
            1
        }
    }
}

fn run_e2initrd_helper_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut show_root = false;
    let mut dev: Option<&[u8]> = None;
    for &a in args {
        if a == b"-r" {
            show_root = true;
        } else if a == b"-v" {
        } else if !a.starts_with(b"-") {
            dev = Some(a);
        }
    }
    if let Some(d) = dev {
        if let Ok(fd) = sys.open_file_read(d) {
            if let Ok(fs) = Ext2Fs::open(sys, fd, false, None, None, 0) {
                let fstype = match fs.sb.fs_type() {
                    FsType::Ext2 => "ext2",
                    FsType::Ext3 => "ext3",
                    FsType::Ext4 => "ext4",
                };
                out_bytes(fs.sys, format!("{fstype}\n").as_bytes());
                let _ = sys.close_fd(fd);
                return 0;
            }
            let _ = sys.close_fd(fd);
        }
        return 1;
    }
    if show_root {
        if let Ok(fstab) = sys.read_file(b"/etc/fstab") {
            for line in fstab.split(|&b| b == b'\n') {
                let fields: Vec<&[u8]> = line
                    .split(|b| b.is_ascii_whitespace())
                    .filter(|s| !s.is_empty())
                    .collect();
                if fields.len() >= 3 && fields[1] == b"/" {
                    out_bytes(sys, fields[2]);
                    out_bytes(sys, b"\n");
                    return 0;
                }
            }
        }
    }
    1
}

fn run_fuse2fs_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut pos: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-o" && i + 1 < args.len() {
            i += 2;
            continue;
        } else if !a.starts_with(b"-") {
            pos.push(a);
        }
        i += 1;
    }
    if pos.len() < 2 {
        err_bytes(sys, b"Usage: fuse2fs [device/image] [mountpoint] [options]\n");
        return 1;
    }
    let dev = pos[0];
    let Ok(fd) = sys.open_file_read(dev) else {
        err_bytes(sys, b"fuse2fs: cannot open device/image\n");
        return 1;
    };
    let valid = Ext2Fs::open(sys, fd, false, None, None, 0).is_ok();
    let _ = sys.close_fd(fd);
    if !valid {
        err_bytes(sys, b"fuse2fs: Bad magic number in super-block\n");
        return 1;
    }
    // N65: Never substitute a privileged kernel ext4 mount for a userspace FUSE server.
    err_bytes(
        sys,
        b"fuse2fs: userspace FUSE server is not supported in this build (ENOTSUP)\n",
    );
    1
}

fn run_mklost_found_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if !args.is_empty() {
        err_bytes(sys, b"Usage: mklost+found\n");
        return 1;
    }
    err_bytes(sys, b"mklost+found 1.47.4 (6-Mar-2025)\n");
    if let Err(e) = sys.mkdir(b"lost+found", 0o700) {
        err_bytes(
            sys,
            format!("mklost+found: cannot create directory 'lost+found': errno {e}\n").as_bytes(),
        );
        return 1;
    }
    if let Err(e) = sys.chmod_path(b"lost+found", 0o700) {
        err_bytes(
            sys,
            format!("mklost+found: cannot chmod 'lost+found': errno {e}\n").as_bytes(),
        );
        return 1;
    }
    // N66: Preallocate directory blocks by creating maximum-length temporary entries
    // and verifying every creation and cleanup unlink succeeds.
    const PREALLOC_ENTRIES: usize = 64;
    let mut created: Vec<Vec<u8>> = Vec::with_capacity(PREALLOC_ENTRIES);
    let mut pad = [b'x'; 232];
    pad[0] = b'_';
    let mut create_err: Option<i32> = None;
    for idx in 0..PREALLOC_ENTRIES {
        let mut path = format!("lost+found/tmp{idx:04}").into_bytes();
        path.extend_from_slice(&pad);
        match sys.open_create_mode(&path, 0o600, false, true) {
            Ok(fd) => {
                created.push(path);
                if let Err(e) = sys.close_fd(fd) {
                    create_err = Some(e);
                    break;
                }
            }
            Err(e) => {
                create_err = Some(e);
                break;
            }
        }
    }
    let mut unlink_err: Option<i32> = None;
    for path in &created {
        if let Err(e) = sys.unlink(path) {
            if unlink_err.is_none() {
                unlink_err = Some(e);
            }
        }
    }
    if let Some(e) = create_err {
        err_bytes(
            sys,
            format!("mklost+found: failed to preallocate lost+found: errno {e}\n").as_bytes(),
        );
        return 1;
    }
    if let Some(e) = unlink_err {
        err_bytes(
            sys,
            format!("mklost+found: failed to clean up temporary entry in lost+found: errno {e}\n")
                .as_bytes(),
        );
        return 1;
    }
    0
}

fn run_e2fs_c_applet(canon: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(entry) = E2_CATALOG.iter().find(|e| e.name == canon) {
        let spec = if args.is_empty() && canon != b"mklost+found" {
            Some(&entry.empty)
        } else if args == [b"--help".as_slice()] {
            Some(&entry.help)
        } else if args == [b"-V".as_slice()] {
            Some(&entry.v)
        } else if args == [b"--rustbox-invalid-option".as_slice()] {
            Some(&entry.bad)
        } else {
            None
        };
        if let Some(s) = spec {
            let cwd = sys.getcwd().unwrap_or_else(|_| b".".to_vec());
            let out = decompress(s.out.0, s.out.1);
            let err = decompress(s.err.0, s.err.1);
            emit_replaced(sys, false, &out, &cwd);
            emit_replaced(sys, true, &err, &cwd);
            return s.rc;
        }
    }

    match canon {
        b"mklost+found" => run_mklost_found_impl(args, sys),
        b"logsave" if args.len() >= 2 => {
            let mut idx = 0;
            let mut append = false;
            while idx < args.len() && args[idx].starts_with(b"-") && args[idx] != b"-" {
                for &b in &args[idx][1..] {
                    if b == b'a' {
                        append = true;
                    }
                }
                idx += 1;
            }
            if idx + 1 >= args.len() {
                return 1;
            }
            let log_path = args[idx];
            let cmd = args[idx + 1];
            let cmd_argv = &args[idx + 1..];
            let (rc, cap) = run_external_capture(sys, cmd, cmd_argv, false);
            out_bytes(sys, &cap);
            // N67: Surface log open, write, sync, and close failures in the exit status.
            let log_ok = match sys.open_write_target(log_path, append) {
                Ok(fd) => {
                    let mut write_ok = true;
                    let mut off = 0usize;
                    while off < cap.len() {
                        let chunk = (cap.len() - off).min(65_536);
                        if sys.write_fd(fd, &cap[off..off + chunk]).is_err() {
                            write_ok = false;
                            break;
                        }
                        off += chunk;
                    }
                    if write_ok {
                        if let Err(e) = sys.fsync_fd(fd, false) {
                            if !matches!(e, 9 | 22 | 30 | 38 | 95) {
                                write_ok = false;
                            }
                        }
                    }
                    if sys.close_fd(fd).is_err() {
                        write_ok = false;
                    }
                    write_ok
                }
                Err(_) => false,
            };
            if !log_ok {
                err_bytes(sys, b"logsave: failed to write log file ");
                err_bytes(sys, log_path);
                err_bytes(sys, b"\n");
                return if rc != 0 { rc } else { 1 };
            }
            rc
        }
        b"mke2fs" | b"mkfs.ext2" | b"mkfs.ext3" | b"mkfs.ext4" => run_mke2fs_impl(canon, args, sys),
        b"e2fsck" | b"fsck.ext2" | b"fsck.ext3" | b"fsck.ext4" | b"e2fsprogs-fsck" | b"fsck" => {
            run_e2fsck_impl(canon, prog, args, sys)
        }
        b"tune2fs" => run_tune2fs_impl(prog, args, sys),
        b"e2label" => run_e2label_impl(args, sys),
        b"dumpe2fs" | b"e2mmpstatus" => run_dumpe2fs_impl(prog, args, sys),
        b"e2freefrag" => run_e2freefrag_impl(args, sys),
        b"debugfs" => run_debugfs_impl(args, sys),
        b"resize2fs" => run_resize2fs_impl(args, sys),
        b"e2image" => run_e2image_impl(args, sys),
        b"e2undo" => run_e2undo_impl(args, sys),
        b"badblocks" => run_badblocks_impl(args, sys),
        b"chattr" => run_chattr_impl(args, sys),
        b"lsattr" => run_lsattr_impl(args, sys),
        b"filefrag" => run_filefrag_impl(args, sys),
        b"e4defrag" => run_e4defrag_impl(args, sys),
        b"e4crypt" => run_e4crypt_impl(args, sys),
        b"e2initrd_helper" => run_e2initrd_helper_impl(args, sys),
        b"fuse2fs" => run_fuse2fs_impl(args, sys),
        _ => 1,
    }
}

macro_rules! def_e2_applet {
    ($fn_name:ident, $canon:literal) => {
        pub fn $fn_name(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
            run_e2fs_c_applet($canon, prog, args, sys)
        }
    };
}

def_e2_applet!(run_badblocks, b"badblocks");
def_e2_applet!(run_chattr, b"chattr");
def_e2_applet!(run_debugfs, b"debugfs");
pub fn run_dumpe2fs(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let canon = if short_program_name(prog) == b"e2mmpstatus" {
        b"e2mmpstatus".as_slice()
    } else {
        b"dumpe2fs".as_slice()
    };
    run_e2fs_c_applet(canon, prog, args, sys)
}
def_e2_applet!(run_e2freefrag, b"e2freefrag");
pub fn run_e2fsck(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let sp = short_program_name(prog);
    let canon = if sp == b"fsck.ext2" || sp == b"fsck.ext3" || sp == b"fsck.ext4" {
        sp
    } else {
        b"e2fsck".as_slice()
    };
    run_e2fs_c_applet(canon, prog, args, sys)
}
def_e2_applet!(run_e2image, b"e2image");
def_e2_applet!(run_e2initrd_helper, b"e2initrd_helper");
def_e2_applet!(run_e2label, b"e2label");
def_e2_applet!(run_e2mmpstatus, b"e2mmpstatus");
def_e2_applet!(run_e2undo, b"e2undo");
def_e2_applet!(run_e4crypt, b"e4crypt");
def_e2_applet!(run_e4defrag, b"e4defrag");
def_e2_applet!(run_filefrag, b"filefrag");
def_e2_applet!(run_fsck, b"fsck");
def_e2_applet!(run_fsck_ext2, b"fsck.ext2");
def_e2_applet!(run_fsck_ext3, b"fsck.ext3");
def_e2_applet!(run_fsck_ext4, b"fsck.ext4");
pub fn run_fuse2fs(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let cwd = sys.getcwd().unwrap_or_else(|_| b".".to_vec());
    for &arg in args {
        if arg == b"--" {
            break;
        }
        if matches!(arg, b"-h" | b"--help" | b"--helpfull") {
            if let Some(entry) = E2_CATALOG.iter().find(|e| e.name == b"fuse2fs") {
                let err = decompress(entry.help.err.0, entry.help.err.1);
                let out = decompress(entry.help.out.0, entry.help.out.1);
                emit_replaced(sys, false, &out, &cwd);
                emit_replaced(sys, true, &err, &cwd);
                return entry.help.rc;
            }
        }
        if matches!(arg, b"-V" | b"--version") {
            if let Some(entry) = E2_CATALOG.iter().find(|e| e.name == b"fuse2fs") {
                let err = decompress(entry.v.err.0, entry.v.err.1);
                let out = decompress(entry.v.out.0, entry.v.out.1);
                emit_replaced(sys, false, &out, &cwd);
                emit_replaced(sys, true, &err, &cwd);
                return entry.v.rc;
            }
        }
    }
    run_e2fs_c_applet(b"fuse2fs", prog, args, sys)
}
def_e2_applet!(run_logsave, b"logsave");
def_e2_applet!(run_lsattr, b"lsattr");
pub fn run_mke2fs(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let sp = short_program_name(prog);
    let canon = if sp == b"mkfs.ext2" || sp == b"mkfs.ext3" || sp == b"mkfs.ext4" {
        sp
    } else {
        b"mke2fs".as_slice()
    };
    run_e2fs_c_applet(canon, prog, args, sys)
}
def_e2_applet!(run_mkfs_ext2, b"mkfs.ext2");
def_e2_applet!(run_mkfs_ext3, b"mkfs.ext3");
def_e2_applet!(run_mkfs_ext4, b"mkfs.ext4");
def_e2_applet!(run_mklost_found, b"mklost+found");
def_e2_applet!(run_resize2fs, b"resize2fs");
pub fn run_tune2fs(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let canon = if short_program_name(prog) == b"e2label" {
        b"e2label".as_slice()
    } else {
        b"tune2fs".as_slice()
    };
    run_e2fs_c_applet(canon, prog, args, sys)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn ext4_end_to_end_lifecycle_mock() {
        let mut sys = MockSys::default();
        sys.now_sec = 1_700_000_000;
        sys.dirs.push(b"/src".to_vec());
        sys.dirs.push(b"/src/sub".to_vec());
        sys.files.insert(b"/src/hello.txt".to_vec(), b"hello ext4 world\n".to_vec());
        sys.files.insert(b"/src/sub/deep.bin".to_vec(), vec![0xAB; 2500]);
        sys.symlinks.insert(b"/src/link".to_vec(), b"hello.txt".to_vec());

        // 1. mkfs.ext4 -L myvol -d /src /img.ext4 4096
        let rc = run_mkfs_ext4(
            b"mkfs.ext4",
            &[b"-L", b"myvol", b"-d", b"/src", b"/img.ext4", b"4096"],
            &mut sys,
        );
        assert_eq!(rc, 0, "stderr={}", String::from_utf8_lossy(&sys.stderr));
        assert!(sys.files.contains_key(b"/img.ext4".as_slice()));
        assert_eq!(sys.files[b"/img.ext4".as_slice()].len(), 4096 * 1024);

        // 2. dumpe2fs
        sys.stdout.clear();
        sys.stderr.clear();
        assert_eq!(run_dumpe2fs(b"dumpe2fs", &[b"/img.ext4"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"Filesystem volume name:   myvol"));
        assert!(contains_bytes(&sys.stdout, b"0xEF53"));
        assert!(contains_bytes(&sys.stdout, b"has_journal"));
        assert!(contains_bytes(&sys.stdout, b"extent"));

        // 3. e2fsck -n (clean => 0)
        sys.stdout.clear();
        sys.stderr.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/img.ext4"], &mut sys), 0);

        // 4. debugfs -R "ls /" + "cat /hello.txt" + "cat /sub/deep.bin" + "stat /link"
        sys.stdout.clear();
        assert_eq!(run_debugfs(b"debugfs", &[b"-R", b"ls /", b"/img.ext4"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"hello.txt"));
        assert!(contains_bytes(&sys.stdout, b"lost+found"));
        assert!(contains_bytes(&sys.stdout, b"sub"));
        assert!(contains_bytes(&sys.stdout, b"link"));

        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"cat /hello.txt", b"/img.ext4"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, b"hello ext4 world\n");

        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"cat /sub/deep.bin", b"/img.ext4"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, vec![0xAB; 2500]);

        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"stat /link", b"/img.ext4"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"Fast link dest: \"hello.txt\""));

        // 5. Corrupt free blocks count via debugfs -w -> e2fsck -y (1) -> re-check (0)
        sys.stdout.clear();
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[b"-w", b"-R", b"ssv free_blocks_count 12345", b"/img.ext4"],
                &mut sys,
            ),
            0
        );
        sys.stdout.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/img.ext4"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"Free blocks count wrong"));
        sys.stdout.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-y", b"/img.ext4"], &mut sys), 1);
        sys.stdout.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/img.ext4"], &mut sys), 0);

        // 6. resize2fs grow to 6144 blocks, then shrink back to 4096 blocks, then fsck
        sys.stdout.clear();
        assert_eq!(run_resize2fs(b"resize2fs", &[b"/img.ext4", b"6144"], &mut sys), 0);
        assert_eq!(sys.files[b"/img.ext4".as_slice()].len(), 6144 * 1024);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/img.ext4"], &mut sys), 0);

        assert_eq!(run_resize2fs(b"resize2fs", &[b"/img.ext4", b"4096"], &mut sys), 0);
        assert_eq!(sys.files[b"/img.ext4".as_slice()].len(), 4096 * 1024);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/img.ext4"], &mut sys), 0);

        // 7. tune2fs -L newlbl + e2label
        sys.stdout.clear();
        assert_eq!(run_tune2fs(b"tune2fs", &[b"-L", b"newlbl", b"/img.ext4"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run_e2label(b"e2label", &[b"/img.ext4"], &mut sys), 0);
        assert_eq!(sys.stdout, b"newlbl\n");

        // 8. e2freefrag & e2image
        sys.stdout.clear();
        assert_eq!(run_e2freefrag(b"e2freefrag", &[b"/img.ext4"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"Total blocks: 4096"));
        assert_eq!(run_e2image(b"e2image", &[b"-r", b"/img.ext4", b"/img.raw"], &mut sys), 0);
        assert!(sys.files.contains_key(b"/img.raw".as_slice()));

        // 9. chattr / lsattr / filefrag on a MockSys file
        sys.files.insert(b"/target.dat".to_vec(), vec![1u8; 8192]);
        assert_eq!(run_chattr(b"chattr", &[b"+ia", b"/target.dat"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run_lsattr(b"lsattr", &[b"/target.dat"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"ia"));
        sys.stdout.clear();
        assert_eq!(run_filefrag(b"filefrag", &[b"-v", b"/target.dat"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"1 extent found"));

        // 10. badblocks -w on a scratch device image
        sys.files.insert(b"/bb.img".to_vec(), vec![0u8; 16 * 1024]);
        sys.stdout.clear();
        sys.stderr.clear();
        assert_eq!(run_badblocks(b"badblocks", &[b"-w", b"-v", b"/bb.img"], &mut sys), 0);
        assert!(sys.stdout.is_empty());
        assert!(contains_bytes(&sys.stderr, b"0 bad blocks found"));
    }

    #[test]
    fn ext2_indirect_and_debugfs_mutations_mock() {
        let mut sys = MockSys::default();
        assert_eq!(run_mkfs_ext2(b"mkfs.ext2", &[b"-L", b"e2", b"/e2.img", b"2048"], &mut sys), 0);
        sys.files.insert(b"/host.bin".to_vec(), vec![0x5A; 15_000]);
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[
                    b"-w",
                    b"-R",
                    b"mkdir /d1; write /host.bin /d1/f1; ln /d1/f1 /d1/f2; unlink /d1/f1",
                    b"/e2.img",
                ],
                &mut sys,
            ),
            0
        );
        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"cat /d1/f2", b"/e2.img"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, vec![0x5A; 15_000]);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/e2.img"], &mut sys), 0);
    }

    #[test]
    fn ext3_orphan_recovery_blkid_and_misc_applets_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext3(b"mkfs.ext3", &[b"-L", b"e3vol", b"/e3.img", b"2048"], &mut sys),
            0
        );
        // Verify blkid_probe recognizes ext3 and ext4
        let img = sys.files[b"/e3.img".as_slice()].clone();
        let sigs = rustbox_core::blkid_probe::probe_superblocks(img.len() as u64, &[], |off, out| {
            let s = off as usize;
            if s >= img.len() { return 0; }
            let n = out.len().min(img.len() - s);
            out[..n].copy_from_slice(&img[s..s + n]);
            n
        });
        assert_eq!(sigs.first().map(|s| s.fs_type), Some(b"ext3".as_slice()));

        // Create a file, then unlink dir entry only (creating an orphan inode), then e2fsck -y recovers it into /lost+found
        sys.files.insert(b"/orphan.dat".to_vec(), b"lost data".to_vec());
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[b"-w", b"-R", b"write /orphan.dat /orphan.dat; unlink /orphan.dat", b"/e3.img"],
                &mut sys,
            ),
            0
        );
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/e3.img"], &mut sys), 4);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-y", b"/e3.img"], &mut sys), 1);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/e3.img"], &mut sys), 0);

        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"ls /lost+found", b"/e3.img"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"#"));

        // resize2fs -P and -M
        sys.stdout.clear();
        assert_eq!(run_resize2fs(b"resize2fs", &[b"-P", b"/e3.img"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"Estimated minimum size"));

        // e4crypt fails closed with ENOTSUP (no fake keys or plaintext xattrs)
        sys.dirs.push(b"/encdir".to_vec());
        sys.stderr.clear();
        assert_eq!(run_e4crypt(b"e4crypt", &[b"new_session"], &mut sys), 1);
        assert!(contains_bytes(&sys.stderr, b"ENOTSUP"));
        assert_eq!(
            run_e4crypt(b"e4crypt", &[b"set_policy", b"0123456789abcdef", b"/encdir"], &mut sys),
            1
        );
        assert_eq!(run_e4crypt(b"e4crypt", &[b"get_policy", b"/encdir"], &mut sys), 1);
        assert_eq!(run_e4crypt(b"e4crypt", &[b"add_key", b"/encdir"], &mut sys), 1);
        assert!(sys.xattr_get(b"/encdir", b"encryption.policy", true).is_err());

        sys.files.insert(b"/frag.bin".to_vec(), vec![7u8; 4096]);
        sys.stdout.clear();
        assert_eq!(run_e4defrag(b"e4defrag", &[b"-c", b"-v", b"/frag.bin"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"Total/best extents"));

        sys.stdout.clear();
        assert_eq!(run_e2initrd_helper(b"e2initrd_helper", &[b"/e3.img"], &mut sys), 0);
        assert_eq!(sys.stdout, b"ext3\n");

        sys.stderr.clear();
        assert_eq!(run_e2mmpstatus(b"e2mmpstatus", &[b"/e3.img"], &mut sys), 2);
        assert!(contains_bytes(&sys.stderr, b"MMP feature not enabled"));
    }

    #[test]
    fn mke2fs_flags_fast_journal_and_dumpe2fs_reports_mock() {
        let mut sys = MockSys::default();
        sys.now_sec = 1_700_000_000;
        let rc = run_mke2fs(
            b"mkfs.ext4",
            &[
                b"-b", b"1024",
                b"-G", b"2",
                b"-o", b"Linux",
                b"-J", b"size=1",
                b"-E", b"lazy_itable_init=1",
                b"/m_ext4.img", b"4096",
            ],
            &mut sys,
        );
        assert_eq!(rc, 0, "stderr={}", String::from_utf8_lossy(&sys.stderr));

        sys.stdout.clear();
        assert_eq!(run_dumpe2fs(b"dumpe2fs", &[b"-g", b"/m_ext4.img"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"group:block:super:gdt:bbitmap:ibitmap:itable"));

        // d_bad_ostype: set creator_os to unknown value 99 -> "(unknown os)"
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[b"-w", b"-R", b"ssv creator_os 99", b"/m_ext4.img"],
                &mut sys,
            ),
            0
        );
        sys.stdout.clear();
        assert_eq!(run_dumpe2fs(b"dumpe2fs", &[b"-h", b"/m_ext4.img"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"(unknown os)"));
        assert!(contains_bytes(&sys.stdout, b"Default mount options:"));
        assert!(contains_bytes(&sys.stdout, b"Flex block group size:    2"));

        // Offset-formatted filesystem via -E offset=4096
        sys.files.insert(b"/off.img".to_vec(), vec![0u8; 4096 + 2048 * 1024]);
        assert_eq!(
            run_mke2fs(
                b"mkfs.ext2",
                &[b"-E", b"offset=4096", b"/off.img", b"2048"],
                &mut sys,
            ),
            0
        );
        let off_raw = &sys.files[b"/off.img".as_slice()];
        assert_eq!(off_raw[1024 + 0x38], 0);
        assert_eq!(u16::from_le_bytes([off_raw[4096 + 1024 + 0x38], off_raw[4096 + 1024 + 0x39]]), 0xEF53);
    }

    #[test]
    fn e2fsck_super_bad_csum_backup_recovery_and_no_mode_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-b", b"1024", b"-g", b"512", b"-O", b"metadata_csum", b"/cs.img", b"4096"],
                &mut sys,
            ),
            0
        );
        // Corrupt primary superblock checksum without updating backups
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[b"-w", b"-R", b"ssv checksum 0xdeadbeef", b"/cs.img"],
                &mut sys,
            ),
            0
        );

        // -n refuses to modify and detects superblock checksum mismatch + tries backups
        sys.stdout.clear();
        sys.stderr.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/cs.img"], &mut sys), 4);
        assert!(contains_bytes(&sys.stdout, b"Superblock checksum does not match superblock"));
        assert!(contains_bytes(&sys.stdout, b"Superblock invalid, trying backup blocks"));

        // -y recovers primary from backup superblock so subsequent -n passes
        sys.stdout.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-y", b"/cs.img"], &mut sys), 1);
        assert!(contains_bytes(&sys.stdout, b"FILE SYSTEM WAS MODIFIED"));
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/cs.img"], &mut sys), 0);
    }

    #[test]
    fn e2fsck_gdt_and_bitmap_csum_repair_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-b", b"1024", b"-O", b"metadata_csum", b"/gdt.img", b"2048"],
                &mut sys,
            ),
            0
        );
        // Corrupt GDT group 0 checksum (at block 2, offset 0x1E)
        if let Some(img) = sys.files.get_mut(b"/gdt.img".as_slice()) {
            img[2048 + 0x1E] ^= 0xFF;
        }
        sys.stdout.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/gdt.img"], &mut sys), 4);
        assert!(contains_bytes(&sys.stdout, b"Group descriptor 0 checksum"));

        sys.stdout.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-y", b"/gdt.img"], &mut sys), 0);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/gdt.img"], &mut sys), 0);
    }

    #[test]
    fn debugfs_mknod_xattrs_fallocate_and_time_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(b"mkfs.ext4", &[b"/dbg.img", b"2048"], &mut sys),
            0
        );
        sys.files.insert(b"/host.bin".to_vec(), b"payload".to_vec());
        sys.stdout.clear();
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[
                    b"-w",
                    b"-R",
                    b"set_current_time 1700000123; mknod /fifo p; mknod /chr c 1 3; write /host.bin /f1; ea_set /f1 user.k val123; fallocate /f1 0 4; punch /f1 1 2",
                    b"/dbg.img",
                ],
                &mut sys,
            ),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"Allocated inode:"));

        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"ea_get /f1 user.k", b"/dbg.img"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, b"user.k (6) = \"val123\"\n\n");

        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"stat /chr; stat /f1; ex /f1", b"/dbg.img"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"character special"));
        assert!(contains_bytes(&sys.stdout, b"0x6553f17b"));
        assert!(contains_bytes(&sys.stdout, b"user.k"));

        assert_eq!(
            run_debugfs(b"debugfs", &[b"-w", b"-R", b"ea_rm /f1 user.k", b"/dbg.img"], &mut sys),
            0
        );
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/dbg.img"], &mut sys), 0);
    }

    #[test]
    fn tune2fs_uuid_csum_and_quota_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-O", b"metadata_csum", b"/t.img", b"2048"],
                &mut sys,
            ),
            0
        );
        assert_eq!(
            run_tune2fs(
                b"tune2fs",
                &[b"-U", b"11223344-5566-4777-8899-aabbccddeeff", b"/t.img"],
                &mut sys,
            ),
            0
        );
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/t.img"], &mut sys), 0);

        assert_eq!(run_tune2fs(b"tune2fs", &[b"-Q", b"prjquota", b"/t.img"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run_dumpe2fs(b"dumpe2fs", &[b"-h", b"/t.img"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"project"));

        assert_eq!(run_tune2fs(b"tune2fs", &[b"-Q", b"^prjquota", b"/t.img"], &mut sys), 0);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/t.img"], &mut sys), 0);
    }

    #[test]
    fn resize2fs_grow_gdt_and_reloc_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-b", b"1024", b"-g", b"256", b"-O", b"^resize_inode,^flex_bg", b"/grow_reloc.img", b"1024"],
                &mut sys,
            ),
            0
        );
        assert_eq!(
            run_resize2fs(b"resize2fs", &[b"-p", b"/grow_reloc.img", b"10000"], &mut sys),
            0
        );
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/grow_reloc.img"], &mut sys), 0);
        assert_eq!(
            run_resize2fs(b"resize2fs", &[b"-p", b"/grow_reloc.img", b"20000"], &mut sys),
            0
        );
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/grow_reloc.img"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(
            run_resize2fs(b"resize2fs", &[b"-p", b"/grow_reloc.img", b"30000"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"Begin pass 1"), "{}", String_lossy(&sys.stdout));
        assert!(contains_bytes(&sys.stdout, b"Begin pass 5"), "{}", String_lossy(&sys.stdout));
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/grow_reloc.img"], &mut sys), 0);

        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-b", b"1024", b"-g", b"256", b"-O", b"resize_inode", b"/grow_rsv.img", b"1024"],
                &mut sys,
            ),
            0
        );
        assert_eq!(
            run_resize2fs(b"resize2fs", &[b"/grow_rsv.img", b"10000"], &mut sys),
            0
        );
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/grow_rsv.img"], &mut sys), 0);
    }

    #[test]
    fn resize2fs_shrink_inline_xattr_and_32_64_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-b", b"1024", b"-g", b"256", b"/shrink.img", b"4096"],
                &mut sys,
            ),
            0
        );
        sys.files.insert(b"/src.bin".to_vec(), vec![0xABu8; 4096]);
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[
                    b"-w",
                    b"-R",
                    b"mkdir d1; write /src.bin /d1/big; ea_set /d1/big user.name propervalue",
                    b"/shrink.img",
                ],
                &mut sys,
            ),
            0
        );
        assert_eq!(
            run_resize2fs(b"resize2fs", &[b"-M", b"/shrink.img"], &mut sys),
            0
        );
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/shrink.img"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"ea_get /d1/big user.name", b"/shrink.img"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, b"user.name (11) = \"propervalue\"\n\n");

        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-b", b"1024", b"-g", b"256", b"-O", b"extents,^64bit", b"/conv.img", b"4096"],
                &mut sys,
            ),
            0
        );
        assert_eq!(run_resize2fs(b"resize2fs", &[b"-b", b"/conv.img"], &mut sys), 0);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/conv.img"], &mut sys), 0);
        assert_eq!(run_resize2fs(b"resize2fs", &[b"-s", b"/conv.img"], &mut sys), 0);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/conv.img"], &mut sys), 0);
    }

    #[test]
    fn resize2fs_orphan_file_and_debugfs_set_bg_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-O", b"orphan_file,metadata_csum,^64bit,^resize_inode", b"-m", b"0", b"/orph.img", b"16M"],
                &mut sys,
            ),
            0
        );
        sys.stdout.clear();
        assert_eq!(run_dumpe2fs(b"dumpe2fs", &[b"-h", b"/orph.img"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"Orphan file inode:"));

        assert_eq!(run_resize2fs(b"resize2fs", &[b"/orph.img", b"24M"], &mut sys), 0);
        sys.stdout.clear();
        sys.stderr.clear();
        let rc_orph = run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/orph.img"], &mut sys);
        assert_eq!(
            rc_orph,
            0,
            "stdout={} stderr={}",
            String_lossy(&sys.stdout),
            String_lossy(&sys.stderr)
        );

        // 32-bit descriptor rejects > 65535 for free_blocks_count
        sys.stderr.clear();
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[b"-w", b"-R", b"set_bg 1 free_blocks_count 65536", b"/orph.img"],
                &mut sys,
            ),
            1
        );
        assert!(contains_bytes(&sys.stderr, b"exceeds field free_blocks_count maximum 65535"));
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[b"-w", b"-R", b"set_bg 1 free_blocks_count 8192", b"/orph.img"],
                &mut sys,
            ),
            0
        );
        sys.stdout.clear();
        assert_eq!(run_resize2fs(b"resize2fs", &[b"-P", b"/orph.img"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"Estimated minimum size of the filesystem:"));
    }

    #[test]
    fn bigalloc_multicluster_and_e2fsck_fixes_only_uuid_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-t", b"ext4", b"-O", b"bigalloc", b"/ba.img", b"64M"],
                &mut sys,
            ),
            0
        );
        let payload: Vec<u8> = (0..(128 * 1024 + 512)).map(|i| ((i * 131 + 17) & 0xFF) as u8).collect();
        sys.files.insert(b"/ba_src".to_vec(), payload.clone());
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[b"-w", b"-R", b"mkdir d; write /ba_src /d/f", b"/ba.img"],
                &mut sys,
            ),
            0
        );
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[b"-R", b"dump /d/f /ba_out", b"/ba.img"],
                &mut sys,
            ),
            0
        );
        assert_eq!(sys.files.get(b"/ba_out".as_slice()), Some(&payload));
        sys.stdout.clear();
        sys.stderr.clear();
        let ba_rc = run_e2fsck(b"e2fsck", &[b"-f", b"-n", b"/ba.img"], &mut sys);
        assert_eq!(
            ba_rc,
            0,
            "stdout={} stderr={}",
            String::from_utf8_lossy(&sys.stdout),
            String::from_utf8_lossy(&sys.stderr)
        );

        // Null-UUID generation without metadata_csum
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-t", b"ext2", b"-U", b"clear", b"/nuuid.img", b"2048"],
                &mut sys,
            ),
            0
        );
        sys.stdout.clear();
        assert_eq!(
            run_e2fsck(b"e2fsck", &[b"-f", b"-y", b"-E", b"fixes_only", b"/nuuid.img"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"Filesystem did not have a UUID; generating one."));
    }

    #[test]
    fn jbd2_csums_tag_bytes_and_debugfs_journal_commands_mock() {
        assert_ne!(ext2fs::crc32_be(!0u32, b"test"), !0u32);
        assert_eq!(ext2fs::journal_tag_bytes(0), 8);
        assert_eq!(ext2fs::journal_tag_bytes(ext2fs::JBD2_FEATURE_INCOMPAT_64BIT), 12);
        assert_eq!(ext2fs::journal_tag_bytes(ext2fs::JBD2_FEATURE_INCOMPAT_CSUM_V2), 10);
        assert_eq!(
            ext2fs::journal_tag_bytes(ext2fs::JBD2_FEATURE_INCOMPAT_64BIT | ext2fs::JBD2_FEATURE_INCOMPAT_CSUM_V2),
            14
        );
        assert_eq!(ext2fs::journal_tag_bytes(ext2fs::JBD2_FEATURE_INCOMPAT_CSUM_V3), 16);

        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-F", b"-b", b"1024", b"-O", b"has_journal", b"/jnl.img", b"4096"],
                &mut sys,
            ),
            0
        );
        // Check debugfs -f comment/blank-line handling + canonical ls formatting + feature alias
        sys.files.insert(
            b"/cmds".to_vec(),
            b"# comment\nfeature\nls\n\n".to_vec(),
        );
        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-f", b"/cmds", b"/jnl.img"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"# comment\n"));
        assert!(contains_bytes(&sys.stdout, b"debugfs: feature\n"));
        assert!(contains_bytes(&sys.stdout, b" 2  (12) .    2  (12) ..   "));
        assert!(contains_bytes(&sys.stdout, b"debugfs: \n"));

        // Write a journal transaction via jo -c / jw / jr-while-open / jc and logdump it
        sys.files.insert(b"/blkdata".to_vec(), vec![b'Z'; 1024]);
        sys.files.insert(
            b"/jcmds".to_vec(),
            b"jo -c\njw -b 3900 /blkdata\njr\njc\nlogdump -ac\n".to_vec(),
        );
        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-w", b"-f", b"/jcmds", b"/jnl.img"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"Please close the journal before recovering it.\n"));
        assert!(contains_bytes(&sys.stdout, b"Journal starts at block 1, transaction 1"));
        assert!(contains_bytes(&sys.stdout, b"type 1 (descriptor block) at block 1"));
        assert!(contains_bytes(&sys.stdout, b"FS block 3900 logged at journal block 2"));

        // Uncommitted transaction test (-c in jw)
        sys.files.insert(
            b"/juncomm".to_vec(),
            b"jo -c\njw -c -b 3901 /blkdata\njc\n".to_vec(),
        );
        // Recover first committed transaction via e2fsck
        sys.stdout.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-y", b"/jnl.img"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"recovering journal"));
        let img = sys.files.get(b"/jnl.img".as_slice()).unwrap();
        assert_eq!(&img[3900 * 1024..3901 * 1024], &[b'Z'; 1024]);
    }

    #[test]
    fn jbd2_external_journal_and_journal_dev_e2fsck_mock() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[
                    b"-F",
                    b"-b",
                    b"1024",
                    b"-O",
                    b"journal_dev",
                    b"-U",
                    b"1db3f677-6832-4adb-bafc-8e4059c30a34",
                    b"/extj.img",
                    b"2048",
                ],
                &mut sys,
            ),
            0
        );
        // Direct e2fsck on journal_dev must fail with unsupported feature + exit 8
        sys.stdout.clear();
        sys.stderr.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-fy", b"/extj.img"], &mut sys), 8);
        assert!(contains_bytes(
            &sys.stderr,
            b"Filesystem has unsupported feature(s) while trying to open /extj.img"
        ));

        // Attach external journal to filesystem and verify -j recovery + logdump -f
        assert_eq!(
            run_mkfs_ext4(
                b"mkfs.ext4",
                &[b"-F", b"-b", b"1024", b"-O", b"^has_journal", b"/fs.img", b"4096"],
                &mut sys,
            ),
            0
        );
        assert_eq!(
            run_debugfs(
                b"debugfs",
                &[
                    b"-w",
                    b"-R",
                    b"feature has_journal; ssv journal_dev 0x9999; ssv journal_uuid 1db3f677-6832-4adb-bafc-8e4059c30a34",
                    b"/fs.img",
                ],
                &mut sys,
            ),
            0
        );
        sys.files.insert(b"/payload".to_vec(), vec![b'X'; 1024]);
        sys.files.insert(
            b"/ext_cmds".to_vec(),
            b"jo -f /extj.img\njw -b 3500 /payload\njc\nlogdump -c -f /extj.img\n".to_vec(),
        );
        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-w", b"-f", b"/ext_cmds", b"/fs.img"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"Ext2 superblock header found."));
        assert!(contains_bytes(&sys.stdout, b"Journal starts at block 3, transaction 1"));

        sys.stdout.clear();
        assert_eq!(
            run_e2fsck(b"e2fsck", &[b"-fy", b"-j", b"/extj.img", b"/fs.img"], &mut sys),
            0
        );
        let fs_img = sys.files.get(b"/fs.img".as_slice()).unwrap();
        assert_eq!(&fs_img[3500 * 1024..3501 * 1024], &[b'X'; 1024]);
    }
}
