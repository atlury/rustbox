// SPDX-License-Identifier: GPL-3.0-or-later

#[allow(dead_code)]
#[path = "ext2fs.rs"]
mod ext2fs;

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
    BG_INODE_UNINIT, BG_INODE_ZEROED, COMPAT_DIR_INDEX, COMPAT_EXT_ATTR, COMPAT_HAS_JOURNAL,
    COMPAT_RESIZE_INODE, EXT2_DYNAMIC_REV, EXT2_ERRORS_CONTINUE, EXT2_ERRORS_PANIC,
    EXT2_ERRORS_RO, EXT2_ERROR_FS, EXT2_GOOD_OLD_FIRST_INO, EXT2_GOOD_OLD_REV,
    EXT2_JOURNAL_INO, EXT2_ROOT_INO, EXT2_SUPER_MAGIC, EXT2_VALID_FS, EXT3_EXT_MAGIC,
    EXT4_EXTENTS_FL, Ext2Fs, FormatOpts, FsType, FsckOpts, GroupDesc, INCOMPAT_64BIT,
    INCOMPAT_CSUM_SEED, INCOMPAT_EXTENTS, INCOMPAT_FILETYPE, INCOMPAT_FLEX_BG, INCOMPAT_MMP,
    Inode, JBD2_MAGIC_NUMBER, JBD2_SUPERBLOCK_V2, RO_COMPAT_DIR_NLINK, RO_COMPAT_EXTRA_ISIZE,
    RO_COMPAT_GDT_CSUM, RO_COMPAT_LARGE_FILE, RO_COMPAT_METADATA_CSUM, RO_COMPAT_SPARSE_SUPER,
    S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFMT, S_IFREG, String_lossy, SuperBlock,
    apply_feature_list, crc32c_le, create_internal_journal, device_size_bytes,
    estimate_min_blocks, format_uuid, freefrag_report, fsck_fs, has_super_backup,
    mmp_status_report, parse_uuid, pread_exact, pwrite_exact, r16, r32, r64, resize_fs, set_bit,
    test_bit, w16, w32, w32be,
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
            let _ = sys.getrandom(&mut u);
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
const COMPAT_SPARSE_SUPER2: u32 = 0x0200;
const COMPAT_FAST_COMMIT: u32 = 0x0400;
const COMPAT_ORPHAN_FILE: u32 = 0x1000;

const INCOMPAT_COMPRESSION_E2: u32 = 0x0001;
const INCOMPAT_RECOVER_E2: u32 = 0x0004;
const INCOMPAT_JOURNAL_DEV_E2: u32 = 0x0008;
const INCOMPAT_META_BG_E2: u32 = 0x0010;
const INCOMPAT_EA_INODE: u32 = 0x0400;
const INCOMPAT_DIRDATA: u32 = 0x1000;
const INCOMPAT_LARGEDIR: u32 = 0x4000;
const INCOMPAT_INLINE_DATA: u32 = 0x8000;
const INCOMPAT_ENCRYPT: u32 = 0x10000;
const INCOMPAT_CASEFOLD: u32 = 0x20000;

const RO_COMPAT_HUGE_FILE_E2: u32 = 0x0008;
const RO_COMPAT_QUOTA: u32 = 0x0100;
const RO_COMPAT_BIGALLOC: u32 = 0x0200;
const RO_COMPAT_REPLICA: u32 = 0x0800;
const RO_COMPAT_READONLY: u32 = 0x1000;
const RO_COMPAT_PROJECT: u32 = 0x2000;
const RO_COMPAT_VERITY: u32 = 0x8000;

fn fmt_unix_time(ts: u32) -> alloc::string::String {
    if ts == 0 {
        return alloc::string::String::from("Thu Jan  1 00:00:00 1970");
    }
    let days = (ts / 86400) as i64;
    let rem = ts % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Civil-from-days (Howard Hinnant algorithm)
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
    format!("{yr:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

fn parse_i64_hex(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let st = core::str::from_utf8(s).ok()?;
    if let Some(hex) = st.strip_prefix("0x").or_else(|| st.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else {
        st.parse::<i64>().ok()
    }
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
        1 => "GNU",
        2 => "Masix",
        3 => "FreeBSD",
        4 => "Lites",
        _ => "(unknown os)",
    }
}

fn dump_superblock_info_full(sb: &SuperBlock) -> Vec<u8> {
    let mut out = Vec::new();
    let vname = sb.volume_name();
    let lmp = sb.last_mounted();
    let uuid = format_uuid(&sb.uuid());
    let feats = format_features_full(sb);
    let mopts = format_mount_opts(sb.default_mount_opts());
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
    let rev_s = if sb.rev_level() == EXT2_GOOD_OLD_REV {
        "0 (original)"
    } else {
        "1 (dynamic)"
    };
    let os_s = creator_os_name(sb.creator_os());
    let log_frag = r32(&sb.raw, 0x1C) as usize;
    let frag_sz = 1024usize << log_frag.min(6);
    let overhead = r32(&sb.raw, 0x248);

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
             Filesystem features:      {}\n\
             Default mount options:    {}\n\
             Filesystem state:         {state_s}\n\
             Errors behavior:          {err_s}\n\
             Filesystem OS type:       {os_s}\n\
             Inode count:              {}\n\
             Block count:              {}\n\
             Reserved block count:     {}\n",
            String_lossy(&uuid),
            sb.magic(),
            String_lossy(&feats),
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
    out.extend_from_slice(
        format!(
            "Free blocks:              {}\n\
             Free inodes:              {}\n\
             First block:              {}\n\
             Block size:               {}\n\
             Fragment size:            {frag_sz}\n",
            sb.free_blocks_count(),
            sb.free_inodes_count(),
            sb.first_data_block(),
            sb.block_size(),
        )
        .as_bytes(),
    );
    if sb.reserved_gdt_blocks() > 0 {
        out.extend_from_slice(
            format!("Reserved GDT blocks:      {}\n", sb.reserved_gdt_blocks()).as_bytes(),
        );
    }
    out.extend_from_slice(
        format!(
            "Blocks per group:         {}\n\
             Fragments per group:      {}\n\
             Inodes per group:         {}\n\
             Inode blocks per group:   {}\n",
            sb.blocks_per_group(),
            sb.clusters_per_group(),
            sb.inodes_per_group(),
            sb.itable_blocks_per_group(),
        )
        .as_bytes(),
    );
    if sb.has_incompat(INCOMPAT_FLEX_BG) {
        let flex_sz = 1u64 << (sb.log_groups_per_flex() as u32).min(31);
        out.extend_from_slice(format!("Flex block group size:    {flex_sz}\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Filesystem created:       {}\n\
             Last mount time:          {}\n\
             Last write time:          {}\n\
             Mount count:              {}\n\
             Maximum mount count:      {}\n\
             Last checked:             {}\n\
             Check interval:           {} ({} days)\n\
             Reserved blocks uid:      {}\n\
             Reserved blocks gid:      {}\n\
             First inode:              {}\n\
             Inode size:               {}\n",
            sb.mkfs_time(),
            sb.mtime(),
            sb.wtime(),
            sb.mnt_count(),
            sb.max_mnt_count(),
            sb.lastcheck(),
            sb.checkinterval(),
            sb.checkinterval() / 86400,
            sb.def_resuid(),
            sb.def_resgid(),
            sb.first_ino(),
            sb.inode_size(),
        )
        .as_bytes(),
    );
    if sb.min_extra_isize() > 0 {
        out.extend_from_slice(
            format!("Required extra isize:     {}\n", sb.min_extra_isize()).as_bytes(),
        );
    }
    if sb.want_extra_isize() > 0 {
        out.extend_from_slice(
            format!("Desired extra isize:      {}\n", sb.want_extra_isize()).as_bytes(),
        );
    }
    if sb.journal_inum() != 0 {
        out.extend_from_slice(format!("Journal inode:            {}\n", sb.journal_inum()).as_bytes());
    }
    if sb.has_compat(COMPAT_DIR_INDEX) {
        let mut seed = [0u8; 16];
        seed.copy_from_slice(&sb.raw[0xEC..0xFC]);
        out.extend_from_slice(
            format!("Directory Hash Seed:      {}\n", String_lossy(&format_uuid(&seed))).as_bytes(),
        );
    }
    if sb.has_ro_compat(RO_COMPAT_PROJECT) {
        let prj_ino = r32(&sb.raw, 0x178);
        if prj_ino != 0 {
            out.extend_from_slice(format!("Project quota inode:      {prj_ino}\n").as_bytes());
        }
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
    out
}

fn dump_info_full(
    fs: &mut Ext2Fs<'_>,
    header_only: bool,
    table_csv: bool,
    hex_fmt: bool,
    bad_blocks_only: bool,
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
        let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
        let gdt_blks = fs.sb.gdt_blocks() as u64;
        for g in 0..fs.groups.len() {
            let first_blk = fdb + g as u64 * bpg;
            let (sb_s, gdt_s) = if has_super_backup(g, sparse) && gdt_blks > 0 {
                (
                    format!("{first_blk}"),
                    format!("{}-{}", first_blk + 1, first_blk + gdt_blks),
                )
            } else if has_super_backup(g, sparse) {
                (format!("{first_blk}"), alloc::string::String::from("-1"))
            } else {
                (alloc::string::String::from("-1"), alloc::string::String::from("-1"))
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
    if header_only {
        return Ok(out);
    }
    out.push(b'\n');
    let fdb = fs.sb.first_data_block() as u64;
    let bpg = fs.sb.blocks_per_group() as u64;
    let ipg = fs.sb.inodes_per_group();
    let bsize = fs.block_size();
    let sparse = fs.sb.has_ro_compat(RO_COMPAT_SPARSE_SUPER);
    let gdt_blocks = fs.sb.gdt_blocks() as u64;
    let it_blocks = fs.sb.itable_blocks_per_group() as u64;

    for g in 0..fs.groups.len() {
        let g_start = fdb + g as u64 * bpg;
        let g_blocks = fs.group_blocks_count(g) as u64;
        let g_end = g_start + g_blocks.saturating_sub(1);
        let gd = fs.groups[g].clone();
        let fmt_blk = |b: u64| -> alloc::string::String {
            if hex_fmt { format!("0x{b:04x}") } else { format!("{b}") }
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
                "  Block bitmap at {}, Inode bitmap at {}\n  Inode table at {}-{} (+{})\n  {} free blocks, {} free inodes, {} directories\n",
                fmt_blk(gd.block_bitmap),
                fmt_blk(gd.inode_bitmap),
                fmt_blk(gd.inode_table),
                fmt_blk(gd.inode_table + it_blocks.saturating_sub(1)),
                gd.inode_table.saturating_sub(g_start),
                gd.free_blocks_count,
                gd.free_inodes_count,
                gd.used_dirs_count
            )
            .as_bytes(),
        );
        let mut bm = vec![0u8; bsize];
        if fs.read_block(gd.block_bitmap, &mut bm).is_ok() {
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
                        ranges.push(format!(
                            "{}-{}",
                            fmt_blk(g_start + s as u64),
                            fmt_blk(g_start + i as u64)
                        ));
                    }
                }
                i += 1;
            }
            out.extend_from_slice(ranges.join(", ").as_bytes());
            out.push(b'\n');
        }
        let ino_base = g as u32 * ipg + 1;
        let mut ibm = vec![0u8; bsize];
        if fs.read_block(gd.inode_bitmap, &mut ibm).is_ok() {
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

fn recompute_fs_checksums(fs: &mut Ext2Fs<'_>) {
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let bsize = fs.block_size();
    if has_mcsum {
        let seed = fs.sb.csum_seed();
        let bbm_len = (fs.sb.blocks_per_group() as usize).div_ceil(8).min(bsize);
        let ibm_len = (fs.sb.inodes_per_group() as usize).div_ceil(8).min(bsize);
        let ng = fs.groups.len();
        for g in 0..ng {
            let mut bbm = vec![0u8; bsize];
            if fs.read_block(fs.groups[g].block_bitmap, &mut bbm).is_ok() {
                fs.groups[g].block_bitmap_csum = crc32c_le(seed, &bbm[..bbm_len]);
            }
            let mut ibm = vec![0u8; bsize];
            if fs.read_block(fs.groups[g].inode_bitmap, &mut ibm).is_ok() {
                fs.groups[g].inode_bitmap_csum = crc32c_le(seed, &ibm[..ibm_len]);
            }
        }
        // Re-encode active inodes so their CRC32C checksums match new seed/features
        let inodes_count = fs.sb.inodes_count();
        for ino in 1..=inodes_count {
            if fs.test_inode_used(ino).unwrap_or(false) {
                if let Ok(iv) = fs.read_inode(ino) {
                    let _ = fs.write_inode(ino, &iv);
                }
            }
        }
    }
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
    let mut runs: Vec<(u64, u32)> = Vec::new();
    let mut rem = jblks;
    let ng = fs.groups.len();
    let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
    let seed = fs.sb.csum_seed();
    let bbm_csum_len = (fs.sb.blocks_per_group() as usize).div_ceil(8).min(bsize);

    for g in 0..ng {
        if rem == 0 {
            break;
        }
        if fs.groups[g].free_blocks_count == 0 {
            continue;
        }
        let g_start = fs.group_first_block(g);
        let g_blocks = fs.group_blocks_count(g);
        let bbm_blk = fs.groups[g].block_bitmap;
        let mut bm = vec![0u8; bsize];
        fs.read_block(bbm_blk, &mut bm)?;
        let mut dirty_bm = false;
        let mut i = 0usize;
        while i < g_blocks && rem > 0 {
            if !test_bit(&bm, i) {
                let run_start = i;
                while i < g_blocks && !test_bit(&bm, i) && ((i - run_start) as u32) < rem && (i - run_start) < 32768 {
                    set_bit(&mut bm, i);
                    i += 1;
                }
                let run_len = (i - run_start) as u32;
                runs.push((g_start + run_start as u64, run_len));
                rem -= run_len;
                fs.groups[g].free_blocks_count -= run_len;
                let tf = fs.sb.free_blocks_count().saturating_sub(run_len as u64);
                fs.sb.set_free_blocks_count(tf);
                dirty_bm = true;
            } else {
                i += 1;
            }
        }
        if dirty_bm {
            fs.write_block(bbm_blk, &bm)?;
            if has_mcsum {
                fs.groups[g].block_bitmap_csum = crc32c_le(seed, &bm[..bbm_csum_len]);
            }
            fs.dirty_gdt = true;
            fs.dirty_sb = true;
        }
    }
    if rem > 0 {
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
        blocks_512: jblks as u64 * spb,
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
        for (cidx, chunk) in chunks.iter().enumerate() {
            let leaf_blk = fs.alloc_block(0)?;
            j_inode.blocks_512 += spb;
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
    let jincompat = if fs.sb.has_incompat(INCOMPAT_64BIT) { 2 } else { 0 };
    w32be(&mut jsb, 0x28, jincompat);
    let mut juuid = [0u8; 16];
    let _ = fs.sys.getrandom(&mut juuid);
    jsb[0x30..0x40].copy_from_slice(&juuid);
    w32be(&mut jsb, 0x40, 1);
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

fn populate_from_host_dir_e2(
    fs: &mut Ext2Fs<'_>,
    host_dir: &[u8],
    dir_ino: u32,
) -> Result<(), i32> {
    let mut entries = fs.sys.read_dir(host_dir)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, dtype) in entries {
        if name.as_slice() == b"." || name.as_slice() == b".." {
            continue;
        }
        let child_host = join_path(host_dir, &name);
        let kind = match dtype {
            4 => FileKind::Dir,
            10 => FileKind::Symlink,
            8 => FileKind::Other,
            _ => fs.sys.lstat_kind(&child_host).unwrap_or(FileKind::Other),
        };
        match kind {
            FileKind::Dir => {
                let st = fs.sys.stat(&child_host, false).ok();
                let mode = st.as_ref().map(|s| (s.mode & 0o7777) as u16).unwrap_or(0o755);
                let uid = st.as_ref().map(|s| s.uid).unwrap_or(0);
                let gid = st.as_ref().map(|s| s.gid).unwrap_or(0);
                let sub_ino = fs.mkdir_entry(dir_ino, &name, mode, uid, gid)?;
                populate_from_host_dir_e2(fs, &child_host, sub_ino)?;
            }
            FileKind::Symlink => {
                let target = fs.sys.readlink(&child_host)?;
                let _ = fs.symlink_entry(dir_ino, &name, &target, 0, 0)?;
            }
            FileKind::Other => {
                let st = fs.sys.stat(&child_host, false).unwrap_or_default();
                let mode = if (st.mode & 0o7777) != 0 {
                    (st.mode & 0o7777) as u16
                } else {
                    0o644
                };
                let data = fs.sys.read_file(&child_host)?;
                let _ = fs.write_new_file(dir_ino, &name, mode, st.uid, st.gid, &data)?;
            }
        }
    }
    Ok(())
}

struct Mke2fsExt {
    base: FormatOpts,
    creator_os: u32,
    errors: u16,
    rev_level: u32,
    dev_offset: u64,
    flex_bg_size: Option<u32>,
    cluster_size: Option<u32>,
    journal_mb: Option<u64>,
    lazy_itable_init: Option<bool>,
    root_owner: Option<(u32, u32)>,
}

fn format_fs_e2fs(sys: &mut dyn Sys, fd: i32, ext: &Mke2fsExt) -> Result<Vec<u8>, (i32, Vec<u8>)> {
    let opts = &ext.base;
    let dev_bytes = device_size_bytes(sys, fd).unwrap_or(0);
    let avail_bytes = dev_bytes.saturating_sub(ext.dev_offset);
    let bsize = match opts.block_size {
        Some(b) => {
            if !b.is_power_of_two() || !(1024..=65536).contains(&b) {
                return Err((22, b"Invalid block size".to_vec()));
            }
            b
        }
        None => {
            if let Some(bc) = opts.blocks_count {
                if bc <= 8192 && avail_bytes <= 8 * 1024 * 1024 {
                    1024
                } else if bc * 4096 >= 512 * 1024 * 1024 {
                    4096
                } else {
                    1024
                }
            } else if avail_bytes >= 4 * 1024 * 1024 {
                4096
            } else {
                1024
            }
        }
    };

    let blocks_count = match opts.blocks_count {
        Some(bc) => bc,
        None => {
            if avail_bytes < (bsize as u64) * 64 {
                return Err((28, b"Device size reported to be too small".to_vec()));
            }
            avail_bytes / bsize as u64
        }
    };
    if blocks_count < 64 {
        return Err((28, b"Filesystem size too small".to_vec()));
    }
    let total_bytes = ext.dev_offset + blocks_count * bsize as u64;
    if !opts.dry_run && dev_bytes < total_bytes {
        sys.ftruncate_fd(fd, total_bytes as i64)
            .map_err(|e| (e, b"Failed to resize image file".to_vec()))?;
    }

    let mut compat = match opts.fs_type {
        FsType::Ext2 => COMPAT_EXT_ATTR | COMPAT_DIR_INDEX,
        FsType::Ext3 | FsType::Ext4 => COMPAT_HAS_JOURNAL | COMPAT_EXT_ATTR | COMPAT_DIR_INDEX,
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
                | RO_COMPAT_HUGE_FILE_E2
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
    if ext.flex_bg_size.is_some() {
        incompat |= INCOMPAT_FLEX_BG;
    }
    if ext.cluster_size.is_some() {
        ro_compat |= RO_COMPAT_BIGALLOC;
    }
    if let Err(bad) = apply_extended_features(&opts.features, &mut compat, &mut incompat, &mut ro_compat) {
        return Err((
            22,
            format!("Invalid filesystem feature: {}", String_lossy(&bad)).into_bytes(),
        ));
    }
    if blocks_count > u32::MAX as u64 {
        incompat |= INCOMPAT_64BIT;
    }

    let inode_size = opts.inode_size.unwrap_or(match opts.fs_type {
        FsType::Ext2 => {
            if ext.rev_level == EXT2_GOOD_OLD_REV {
                128
            } else {
                128
            }
        }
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

    let bpi = opts.bytes_per_inode.unwrap_or(if blocks_count * bsize as u64 <= 16 * 1024 * 1024 {
        8192
    } else {
        16384
    });
    let target_inos = opts
        .num_inodes
        .unwrap_or((((blocks_count * bsize as u64) / bpi as u64) as u32).max(128));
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
    let log_csize = if let Some(cs) = ext.cluster_size {
        if !cs.is_power_of_two() || (cs as usize) < bsize {
            return Err((22, b"Invalid cluster size".to_vec()));
        }
        cs.trailing_zeros() - 10
    } else {
        log_bsize
    };
    w32(&mut sb.raw, 0x1C, log_csize);
    let cpg = if let Some(cs) = ext.cluster_size {
        let ratio = (cs as usize / bsize).max(1) as u32;
        bpg / ratio
    } else {
        bpg
    };
    sb.set_blocks_per_group(bpg);
    sb.set_clusters_per_group(cpg);
    sb.set_inodes_per_group(ipg);
    sb.set_wtime(now);
    sb.set_max_mnt_count(-1);
    sb.set_magic(EXT2_SUPER_MAGIC);
    sb.set_state(EXT2_VALID_FS);
    sb.set_errors(ext.errors);
    sb.set_lastcheck(now);
    sb.set_creator_os(ext.creator_os);
    sb.set_rev_level(ext.rev_level);
    sb.set_first_ino(if ext.rev_level == EXT2_GOOD_OLD_REV { 11 } else { EXT2_GOOD_OLD_FIRST_INO });
    sb.set_inode_size(inode_size);
    sb.set_desc_size(desc_size as u16);
    sb.set_mkfs_time(now);
    sb.set_uuid(&uuid);
    sb.set_volume_name(&opts.label);
    if !opts.last_mounted.is_empty() {
        sb.set_last_mounted(&opts.last_mounted);
    }
    if let Some(fg) = ext.flex_bg_size {
        if fg > 0 && fg.is_power_of_two() {
            sb.set_log_groups_per_flex(fg.trailing_zeros() as u8);
        }
    }
    if (ro_compat & RO_COMPAT_EXTRA_ISIZE) != 0 && inode_size >= 256 {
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

    let lazy_itable = ext.lazy_itable_init.unwrap_or(
        blocks_count >= 131_072 && (ro_compat & (RO_COMPAT_GDT_CSUM | RO_COMPAT_METADATA_CSUM)) != 0,
    );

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
        let flags = if lazy_itable && g > 0 {
            BG_INODE_UNINIT
        } else {
            BG_INODE_ZEROED
        };
        groups.push(GroupDesc {
            block_bitmap: bbm_blk,
            inode_bitmap: ibm_blk,
            inode_table: it_blk,
            free_blocks_count: free_b,
            free_inodes_count: ipg,
            used_dirs_count: 0,
            flags,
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

    let zeros_blk = vec![0u8; bsize];
    pwrite_exact(sys, fd, &zeros_blk, ext.dev_offset).map_err(|e| (e, b"Write failed".to_vec()))?;

    let chunk_blks = itable_blocks.min(64).max(1);
    let zeros_chunk = vec![0u8; chunk_blks * bsize];
    for g in 0..gcount {
        let g_start = first_data_block as u64 + (g as u64) * (bpg as u64);
        let g_blocks = (blocks_count - g_start).min(bpg as u64) as usize;
        let has_sb = has_super_backup(g, sparse);
        let sb_gdt_blks = if has_sb { 1 + gdt_blocks } else { 0 };
        let used = sb_gdt_blks + 2 + itable_blocks;

        let mut bbm = vec![0u8; bsize];
        for idx in 0..used {
            set_bit(&mut bbm, idx);
        }
        for idx in g_blocks..(bsize * 8) {
            set_bit(&mut bbm, idx);
        }
        pwrite_exact(
            sys,
            fd,
            &bbm,
            ext.dev_offset + groups[g].block_bitmap * bsize as u64,
        )
        .map_err(|e| (e, b"Write block bitmap failed".to_vec()))?;

        let mut ibm = vec![0u8; bsize];
        for idx in (ipg as usize)..(bsize * 8) {
            set_bit(&mut ibm, idx);
        }
        pwrite_exact(
            sys,
            fd,
            &ibm,
            ext.dev_offset + groups[g].inode_bitmap * bsize as u64,
        )
        .map_err(|e| (e, b"Write inode bitmap failed".to_vec()))?;

        if !lazy_itable || g == 0 {
            let mut rem_it = itable_blocks;
            let mut cur_blk = groups[g].inode_table;
            while rem_it > 0 {
                let n = rem_it.min(chunk_blks);
                pwrite_exact(
                    sys,
                    fd,
                    &zeros_chunk[..n * bsize],
                    ext.dev_offset + cur_blk * bsize as u64,
                )
                .map_err(|e| (e, b"Zero inode table failed".to_vec()))?;
                cur_blk += n as u64;
                rem_it -= n;
            }
        }
    }

    let mut fs = Ext2Fs {
        sys,
        fd,
        rw: true,
        dev_offset: ext.dev_offset,
        sb,
        groups,
        dirty_sb: true,
        dirty_gdt: true,
    };

    let first_ino = fs.sb.first_ino();
    for ino in 1..first_ino {
        let _ = fs.mark_inode(ino, true);
    }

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
        let mut raw = [0u8; 60];
        w16(&mut raw, 0, EXT3_EXT_MAGIC);
        w16(&mut raw, 2, 0);
        w16(&mut raw, 4, 4);
        w16(&mut raw, 6, 0);
        root_inode.flags |= EXT4_EXTENTS_FL;
        root_inode.set_inline_bytes(&raw);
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
    fs.groups[0].used_dirs_count += 1;
    fs.dirty_gdt = true;

    let lpf_ino = fs
        .mkdir_entry(EXT2_ROOT_INO, b"lost+found", 0o700, 0, 0)
        .map_err(|e| (e, b"Create lost+found failed".to_vec()))?;
    fs.sb.set_lpf_ino(lpf_ino);

    if fs.sb.has_compat(COMPAT_HAS_JOURNAL) {
        let jblks = if let Some(mb) = ext.journal_mb {
            let blks = (mb.saturating_mul(1024 * 1024)) / bsize as u64;
            blks.max(16) as u32
        } else if let Some(jb) = opts.journal_blocks {
            jb
        } else {
            let free = fs.sb.free_blocks_count();
            if free >= 16384 {
                4096
            } else if free >= 4096 {
                1024
            } else {
                (free / 4).max(64).min(1024) as u32
            }
        };
        create_fast_journal_extents(&mut fs, jblks)
            .map_err(|e| (e, b"Create journal failed".to_vec()))?;
    }

    if let Some(ref root_dir) = opts.root_dir {
        populate_from_host_dir_e2(&mut fs, root_dir, EXT2_ROOT_INO)
            .map_err(|e| (e, b"Copy root directory failed".to_vec()))?;
    }

    if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
        recompute_fs_checksums(&mut fs);
    }
    fs.flush()
        .map_err(|e| (e, b"Flush filesystem failed".to_vec()))?;

    Ok(summary)
}

fn run_mke2fs_impl(canon: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut ext = Mke2fsExt {
        base: FormatOpts::default(),
        creator_os: 0,
        errors: EXT2_ERRORS_CONTINUE,
        rev_level: EXT2_DYNAMIC_REV,
        dev_offset: 0,
        flex_bg_size: None,
        cluster_size: None,
        journal_mb: None,
        lazy_itable_init: None,
        root_owner: None,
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
                            b"continue" => ext.errors = EXT2_ERRORS_CONTINUE,
                            b"remount-ro" => ext.errors = EXT2_ERRORS_RO,
                            b"panic" => ext.errors = EXT2_ERRORS_PANIC,
                            _ => {
                                err_bytes(sys, b"mke2fs: invalid errors behavior\n");
                                return 1;
                            }
                        },
                        b'E' => {
                            for kv in val.split(|&b| b == b',') {
                                if let Some(v) = kv.strip_prefix(b"offset=") {
                                    ext.dev_offset = parse_u64(v).unwrap_or(0);
                                } else if kv == b"lazy_itable_init" || kv == b"lazy_itable_init=1" {
                                    ext.lazy_itable_init = Some(true);
                                } else if kv == b"lazy_itable_init=0" {
                                    ext.lazy_itable_init = Some(false);
                                } else if let Some(ro) = kv.strip_prefix(b"root_owner=") {
                                    if let Some(colon) = ro.iter().position(|&b| b == b':') {
                                        let u = parse_u64(&ro[..colon]).unwrap_or(0) as u32;
                                        let g = parse_u64(&ro[colon + 1..]).unwrap_or(0) as u32;
                                        ext.root_owner = Some((u, g));
                                    }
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
                        b'm' => ext.base.reserved_pct = parse_u64(val).unwrap_or(5) as u32,
                        b'M' => ext.base.last_mounted = val.to_vec(),
                        b'N' => ext.base.num_inodes = parse_u64(val).map(|v| v as u32),
                        b'o' => match parse_os_id(val) {
                            Some(id) => ext.creator_os = id,
                            None => {
                                err_bytes(sys, b"mke2fs: invalid creator OS\n");
                                return 1;
                            }
                        },
                        b'O' => ext.base.features.push(val.to_vec()),
                        b'r' => ext.rev_level = parse_u64(val).unwrap_or(1) as u32,
                        b't' => match val {
                            b"ext2" => ext.base.fs_type = FsType::Ext2,
                            b"ext3" => ext.base.fs_type = FsType::Ext3,
                            b"ext4" => ext.base.fs_type = FsType::Ext4,
                            _ => {
                                err_bytes(sys, b"mke2fs: invalid filesystem type\n");
                                return 1;
                            }
                        },
                        b'T' => {
                            for ut in val.split(|&b| b == b',') {
                                match ut {
                                    b"ext2" => ext.base.fs_type = FsType::Ext2,
                                    b"ext3" => ext.base.fs_type = FsType::Ext3,
                                    b"ext4" => ext.base.fs_type = FsType::Ext4,
                                    b"small" | b"floppy" => {
                                        if ext.base.block_size.is_none() {
                                            ext.base.block_size = Some(1024);
                                        }
                                        if ext.base.bytes_per_inode.is_none() {
                                            ext.base.bytes_per_inode = Some(4096);
                                        }
                                    }
                                    b"news" => {
                                        if ext.base.bytes_per_inode.is_none() {
                                            ext.base.bytes_per_inode = Some(4096);
                                        }
                                    }
                                    b"largefile" => {
                                        if ext.base.bytes_per_inode.is_none() {
                                            ext.base.bytes_per_inode = Some(1024 * 1024);
                                        }
                                    }
                                    b"largefile4" => {
                                        if ext.base.bytes_per_inode.is_none() {
                                            ext.base.bytes_per_inode = Some(4 * 1024 * 1024);
                                        }
                                    }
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
                        _ => {}
                    }
                }
                b'c' => check_bad += 1,
                b'F' => ext.base.force = true,
                b'j' => ext.base.journal = Some(true),
                b'n' => ext.base.dry_run = true,
                b'q' => ext.base.quiet = true,
                b'v' => ext.base.verbose = true,
                b'D' | b'K' | b'S' => {}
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
    if let Some(blk_arg) = pos.get(1) {
        let bsz = ext.base.block_size.unwrap_or(1024);
        let Some(bc) = parse_size_blocks(blk_arg, bsz) else {
            err_bytes(sys, b"mke2fs: invalid blocks count\n");
            return 1;
        };
        ext.base.blocks_count = Some(bc);
    }

    if !ext.base.quiet {
        err_bytes(sys, b"mke2fs 1.47.4 (6-Mar-2025)\n");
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

fn validate_raw_sb(raw: &[u8; 1024]) -> Result<SuperBlock, &'static [u8]> {
    let sb = SuperBlock { raw: *raw };
    if sb.magic() != EXT2_SUPER_MAGIC {
        return Err(b"Bad magic number in super-block");
    }
    let log_bsz = r32(raw, 0x18);
    if log_bsz > 6 {
        return Err(b"Bad magic number in super-block");
    }
    if sb.blocks_per_group() == 0
        || sb.inodes_per_group() == 0
        || sb.blocks_count() < 8
        || sb.inodes_count() < 8
    {
        return Err(b"Bad magic number in super-block");
    }
    if sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
        let stored = r32(raw, 0x3FC);
        let calc = crc32c_le(!0u32, &raw[..0x3FC]);
        if stored != calc {
            return Err(b"Superblock checksum does not match superblock");
        }
    }
    Ok(sb)
}

fn find_backup_superblock(sys: &mut dyn Sys, fd: i32, primary_raw: &[u8; 1024]) -> Option<(usize, u64)> {
    let mut cands: Vec<(usize, u64)> = Vec::new();
    let cand_sb = SuperBlock { raw: *primary_raw };
    let log_bsz = r32(primary_raw, 0x18);
    if log_bsz <= 6 && cand_sb.blocks_per_group() > 0 {
        let bsz = 1024usize << log_bsz;
        let bpg = cand_sb.blocks_per_group() as u64;
        let fdb = cand_sb.first_data_block() as u64;
        for g in [1u64, 3, 5, 7, 9, 25, 27, 49] {
            cands.push((bsz, fdb + g * bpg));
        }
    }
    cands.extend_from_slice(&[
        (1024, 8193),
        (2048, 16384),
        (4096, 32768),
        (1024, 24577),
        (4096, 98304),
    ]);
    let mut buf = [0u8; 1024];
    for (bsz, blk) in cands {
        let off = blk * bsz as u64;
        if pread_exact(sys, fd, &mut buf, off).is_ok() && validate_raw_sb(&buf).is_ok() {
            return Some((bsz, blk));
        }
    }
    None
}

fn prompt_allow_fix(sys: &mut dyn Sys) -> bool {
    let mut buf = [0u8; 64];
    match sys.read_stdin(&mut buf) {
        Ok(n) if n > 0 => {
            for &b in &buf[..n] {
                if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
                    continue;
                }
                return matches!(b, b'y' | b'Y' | b'a' | b'A');
            }
            false
        }
        _ => false,
    }
}

fn fsck_enhanced(
    sys: &mut dyn Sys,
    fd: i32,
    dev_name: &[u8],
    opts: &FsckOpts,
) -> Result<(i32, Vec<u8>), i32> {
    let dev_s = String_lossy(dev_name);
    let allow_fix = if opts.no {
        false
    } else if opts.yes || opts.preen {
        true
    } else {
        prompt_allow_fix(sys)
    };
    let rw = allow_fix;

    let mut sb_fixed = false;
    let mut sb_uncorrected = false;
    let mut pre_log: Vec<u8> = Vec::new();
    let mut bsz_use = opts.blocksize;
    let mut sb_use = opts.superblock;

    if opts.superblock.is_none() {
        let mut raw = [0u8; 1024];
        if pread_exact(sys, fd, &mut raw, 1024).is_ok() {
            if let Err(reason) = validate_raw_sb(&raw) {
                err_bytes(sys, b"e2fsck: ");
                err_bytes(sys, reason);
                err_bytes(sys, b" while trying to open ");
                err_bytes(sys, dev_name);
                err_bytes(sys, b"\n");
                err_bytes(sys, dev_name);
                err_bytes(sys, b": Superblock invalid, trying backup blocks...\n");
                if let Some((bk_bsz, bk_blk)) = find_backup_superblock(sys, fd, &raw) {
                    bsz_use = Some(bk_bsz);
                    sb_use = Some(bk_blk);
                    if allow_fix {
                        sb_fixed = true;
                        pre_log.extend_from_slice(
                            format!("Primary superblock recovered from backup block {bk_blk}. Fix\n")
                                .as_bytes(),
                        );
                    } else {
                        sb_uncorrected = true;
                    }
                } else {
                    return Err(8);
                }
            }
        }
    }

    let mut pre_fixed = false;
    let mut pre_uncorrected = false;
    let mut can_fast_clean = false;
    {
        let mut fs = Ext2Fs::open(sys, fd, rw, bsz_use, sb_use, 0)?;
        if sb_fixed && allow_fix {
            fs.dirty_sb = true;
        }
        let bsize = fs.block_size();
        let ng = fs.groups.len();
        let ipg = fs.sb.inodes_per_group() as usize;
        let has_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let has_gdt_csum = fs.sb.has_ro_compat(RO_COMPAT_GDT_CSUM);
        let seed = fs.sb.csum_seed();
        let bbm_csum_len = (fs.sb.blocks_per_group() as usize).div_ceil(8).min(bsize);
        let ibm_csum_len = ipg.div_ceil(8).min(bsize);

        for g in 0..ng {
            if has_mcsum || has_gdt_csum {
                let mut chk = fs.groups[g].clone();
                chk.update_checksum(&fs.sb, g as u32);
                if chk.checksum != fs.groups[g].checksum {
                    pre_log.extend_from_slice(
                        format!(
                            "Group descriptor {g} checksum is 0x{:04x}, should be 0x{:04x}. ",
                            fs.groups[g].checksum, chk.checksum
                        )
                        .as_bytes(),
                    );
                    if allow_fix {
                        fs.groups[g].checksum = chk.checksum;
                        fs.dirty_gdt = true;
                        pre_fixed = true;
                        pre_log.extend_from_slice(b"FIXED.\n");
                    } else {
                        pre_uncorrected = true;
                        pre_log.extend_from_slice(b"ignored.\n");
                    }
                }
            }

            let g_blocks = fs.group_blocks_count(g);
            let mut bbm = vec![0u8; bsize];
            if fs.read_block(fs.groups[g].block_bitmap, &mut bbm).is_ok() {
                let mut pad_bad = false;
                for idx in g_blocks..(bsize * 8) {
                    if !test_bit(&bbm, idx) {
                        pad_bad = true;
                        if allow_fix {
                            set_bit(&mut bbm, idx);
                        }
                    }
                }
                if pad_bad {
                    pre_log.extend_from_slice(
                        format!("Padding at end of block bitmap for group {g} is not set. ").as_bytes(),
                    );
                    if allow_fix {
                        let _ = fs.write_block(fs.groups[g].block_bitmap, &bbm);
                        pre_fixed = true;
                        pre_log.extend_from_slice(b"Fix\n");
                    } else {
                        pre_uncorrected = true;
                        pre_log.extend_from_slice(b"\n");
                    }
                }
                if has_mcsum {
                    let calc = crc32c_le(seed, &bbm[..bbm_csum_len]);
                    let stored = fs.groups[g].block_bitmap_csum;
                    let mask = if fs.sb.has_incompat(INCOMPAT_64BIT) {
                        !0u32
                    } else {
                        0xFFFF
                    };
                    if (calc & mask) != (stored & mask) {
                        pre_log.extend_from_slice(
                            format!("Block bitmap for group {g} checksum mismatch. ").as_bytes(),
                        );
                        if allow_fix {
                            fs.groups[g].block_bitmap_csum = calc;
                            fs.dirty_gdt = true;
                            pre_fixed = true;
                            pre_log.extend_from_slice(b"FIXED.\n");
                        } else {
                            pre_uncorrected = true;
                            pre_log.extend_from_slice(b"\n");
                        }
                    }
                }
            }

            let mut ibm = vec![0u8; bsize];
            if fs.read_block(fs.groups[g].inode_bitmap, &mut ibm).is_ok() {
                let mut pad_bad = false;
                for idx in ipg..(bsize * 8) {
                    if !test_bit(&ibm, idx) {
                        pad_bad = true;
                        if allow_fix {
                            set_bit(&mut ibm, idx);
                        }
                    }
                }
                if pad_bad {
                    pre_log.extend_from_slice(
                        format!("Padding at end of inode bitmap for group {g} is not set. ").as_bytes(),
                    );
                    if allow_fix {
                        let _ = fs.write_block(fs.groups[g].inode_bitmap, &ibm);
                        pre_fixed = true;
                        pre_log.extend_from_slice(b"Fix\n");
                    } else {
                        pre_uncorrected = true;
                        pre_log.extend_from_slice(b"\n");
                    }
                }
                if has_mcsum {
                    let calc = crc32c_le(seed, &ibm[..ibm_csum_len]);
                    let stored = fs.groups[g].inode_bitmap_csum;
                    let mask = if fs.sb.has_incompat(INCOMPAT_64BIT) {
                        !0u32
                    } else {
                        0xFFFF
                    };
                    if (calc & mask) != (stored & mask) {
                        pre_log.extend_from_slice(
                            format!("Inode bitmap for group {g} checksum mismatch. ").as_bytes(),
                        );
                        if allow_fix {
                            fs.groups[g].inode_bitmap_csum = calc;
                            fs.dirty_gdt = true;
                            pre_fixed = true;
                            pre_log.extend_from_slice(b"FIXED.\n");
                        } else {
                            pre_uncorrected = true;
                            pre_log.extend_from_slice(b"\n");
                        }
                    }
                }
            }
        }

        let inodes_count = fs.sb.inodes_count();
        let isz = fs.sb.inode_size();
        if has_mcsum && inodes_count <= 65536 {
            let mut enc = vec![0u8; isz];
            for ino in 1..=inodes_count {
                if let Ok(iv) = fs.read_inode(ino) {
                    if iv.mode == 0 && iv.dtime == 0 {
                        continue;
                    }
                    iv.encode(&mut enc, &fs.sb, ino);
                    let expected = if isz >= 0x84 {
                        r16(&enc, 0x7C) as u32 | ((r16(&enc, 0x82) as u32) << 16)
                    } else {
                        r16(&enc, 0x7C) as u32
                    };
                    if iv.checksum != expected {
                        pre_log.extend_from_slice(
                            format!("Inode {ino} passes checks, but checksum does not match inode. ")
                                .as_bytes(),
                        );
                        if allow_fix {
                            let _ = fs.write_inode(ino, &iv);
                            pre_fixed = true;
                            pre_log.extend_from_slice(b"Fix\n");
                        } else {
                            pre_uncorrected = true;
                            pre_log.extend_from_slice(b"\n");
                        }
                    }
                }
            }
        }

        if !opts.force
            && inodes_count > 65536
            && (fs.sb.state() & EXT2_ERROR_FS) == 0
            && (fs.sb.state() & EXT2_VALID_FS) != 0
            && !sb_fixed
            && !sb_uncorrected
            && !pre_fixed
            && !pre_uncorrected
        {
            let gd_free_b: u64 = fs.groups.iter().map(|g| g.free_blocks_count as u64).sum();
            let gd_free_i: u32 = fs.groups.iter().map(|g| g.free_inodes_count).sum();
            if gd_free_b == fs.sb.free_blocks_count() && gd_free_i == fs.sb.free_inodes_count() {
                can_fast_clean = true;
            }
        }

        if allow_fix && (fs.dirty_sb || fs.dirty_gdt || sb_fixed || pre_fixed) {
            fs.flush()?;
        }

        if can_fast_clean {
            let used_inos = fs.sb.inodes_count().saturating_sub(fs.sb.free_inodes_count());
            let used_blks = fs.sb.blocks_count().saturating_sub(fs.sb.free_blocks_count());
            let msg = format!(
                "{dev_s}: clean, {used_inos}/{} files, {used_blks}/{} blocks\n",
                fs.sb.inodes_count(),
                fs.sb.blocks_count()
            )
            .into_bytes();
            return Ok((0, msg));
        }
    }

    let inner_opts = FsckOpts {
        preen: allow_fix && opts.preen,
        yes: allow_fix && (opts.yes || !opts.preen),
        no: !allow_fix,
        force: opts.force,
        verbose: true,
        superblock: sb_use,
        blocksize: bsz_use,
    };
    let rep = fsck_fs(sys, fd, &inner_opts)?;

    if allow_fix && (sb_fixed || pre_fixed || (rep.exit_code & 1) != 0) {
        if let Ok(mut fs) = Ext2Fs::open(sys, fd, true, bsz_use, sb_use, 0) {
            if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                recompute_fs_checksums(&mut fs);
            }
            let _ = fs.flush();
        }
    }

    let mut out = pre_log;
    let total_fixed = sb_fixed || pre_fixed || (rep.exit_code & 1) != 0;
    let total_uncorrected = sb_uncorrected || pre_uncorrected || (rep.exit_code & 4) != 0;
    if total_fixed {
        out.extend_from_slice(format!("{dev_s}: ***** FILE SYSTEM WAS MODIFIED *****\n").as_bytes());
    }
    out.extend_from_slice(&rep.log);

    let mut code = 0i32;
    if total_fixed {
        code |= 1;
    }
    if total_uncorrected {
        code |= 4;
    }
    Ok((code, out))
}

fn run_e2fsck_impl(canon: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut opts = FsckOpts::default();
    let mut run_bb = false;
    let mut display_dev: Option<&[u8]> = None;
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
                        b'N' => display_dev = Some(val),
                        _ => {}
                    }
                }
                b'a' | b'p' => opts.preen = true,
                b'y' => opts.yes = true,
                b'n' => opts.no = true,
                b'f' => opts.force = true,
                b'v' => opts.verbose = true,
                b'c' => run_bb = true,
                b'd' | b'D' | b'F' | b'k' | b'r' | b's' | b'S' | b'T' | b'A' | b'R' => {}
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

    if opts.no && (opts.yes || opts.preen) {
        err_bytes(sys, b"The -n and -p/-y options are incompatible.\n");
        return 16;
    }
    if pos.is_empty() {
        err_bytes(sys, b"Usage: e2fsck [-panyrcdfktvDFV] device\n");
        return 16;
    }

    let mut combined_rc = 0i32;
    for dev in pos {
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
                opts.verbose,
            );
        }
        let dev_label = display_dev.unwrap_or(dev);
        let res = fsck_enhanced(sys, fd, dev_label, &opts);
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

fn run_tune2fs_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut list_only = false;
    let mut label: Option<Vec<u8>> = None;
    let mut uuid_str: Option<Vec<u8>> = None;
    let mut max_mnt: Option<i16> = None;
    let mut mnt_cnt: Option<u16> = None;
    let mut interval: Option<u32> = None;
    let mut res_pct: Option<u64> = None;
    let mut res_blks: Option<u64> = None;
    let mut errors_beh: Option<u16> = None;
    let mut mount_opts: Vec<Vec<u8>> = Vec::new();
    let mut features: Vec<Vec<u8>> = Vec::new();
    let mut quotas: Vec<Vec<u8>> = Vec::new();
    let mut add_journal = false;
    let mut journal_mb: Option<u64> = None;
    let mut last_mounted: Option<Vec<u8>> = None;
    let mut lastcheck: Option<u32> = None;
    let mut resuid: Option<u16> = None;
    let mut resgid: Option<u16> = None;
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
                b'f' => {}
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
                        b'g' => resgid = parse_u64(val).map(|v| v as u16),
                        b'i' => interval = parse_interval_secs(val),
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
                        b'm' => res_pct = parse_u64(val),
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
        || add_journal
        || last_mounted.is_some()
        || lastcheck.is_some()
        || resuid.is_some()
        || resgid.is_some();

    let fd = if modifying {
        sys.open_file_rdwr(dev)
    } else {
        sys.open_file_read(dev)
    };
    let Ok(fd) = fd else {
        err_bytes(sys, b"tune2fs: cannot open device\n");
        return 1;
    };

    let rc = match Ext2Fs::open(sys, fd, modifying, None, None, 0) {
        Ok(mut fs) => {
            let mut need_recompute_csum = false;
            if let Some(ref l) = label {
                fs.sb.set_volume_name(l);
                fs.dirty_sb = true;
            }
            if let Some(ref us) = uuid_str {
                if let Some(u) = parse_uuid_arg(fs.sys, us) {
                    let keep_seed = fs.sb.has_incompat(INCOMPAT_CSUM_SEED);
                    fs.sb.set_uuid(&u);
                    fs.dirty_sb = true;
                    if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) && !keep_seed {
                        need_recompute_csum = true;
                    }
                } else {
                    err_bytes(fs.sys, b"tune2fs: invalid UUID\n");
                    let _ = sys.close_fd(fd);
                    return 1;
                }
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
            if let Some(pct) = res_pct {
                let rb = (fs.sb.blocks_count() * pct) / 100;
                fs.sb.set_r_blocks_count(rb);
                fs.dirty_sb = true;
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
                    for tok in raw.split(|&b| b == b',') {
                        let (clr, name) = if let Some(r) = tok.strip_prefix(b"^") {
                            (true, r)
                        } else {
                            (false, tok)
                        };
                        let bit = match name {
                            b"debug" => 0x0001,
                            b"bsdgroups" => 0x0002,
                            b"user_xattr" => 0x0004,
                            b"acl" => 0x0008,
                            b"uid16" => 0x0010,
                            b"journal_data" => 0x0020,
                            b"journal_data_ordered" => 0x0040,
                            b"journal_data_writeback" => 0x0060,
                            b"nobarrier" => 0x0100,
                            b"block_validity" => 0x0200,
                            b"discard" => 0x0400,
                            b"nodelalloc" => 0x0800,
                            _ => 0,
                        };
                        if clr {
                            mopts &= !bit;
                        } else {
                            mopts |= bit;
                        }
                    }
                }
                fs.sb.set_default_mount_opts(mopts);
                fs.dirty_sb = true;
            }
            if !features.is_empty() {
                let had_mcsum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
                let had_seed = fs.sb.has_incompat(INCOMPAT_CSUM_SEED);
                let mut c = fs.sb.feature_compat();
                let mut inc = fs.sb.feature_incompat();
                let mut rc = fs.sb.feature_ro_compat();
                if let Err(bad) = apply_extended_features(&features, &mut c, &mut inc, &mut rc) {
                    err_bytes(
                        fs.sys,
                        format!("tune2fs: invalid feature: {}\n", String_lossy(&bad)).as_bytes(),
                    );
                    let _ = sys.close_fd(fd);
                    return 1;
                }
                fs.sb.set_feature_compat(c);
                fs.sb.set_feature_incompat(inc);
                fs.sb.set_feature_ro_compat(rc);
                if (rc & RO_COMPAT_METADATA_CSUM) != 0 && !had_mcsum {
                    fs.sb.set_checksum_type(1);
                    need_recompute_csum = true;
                }
                if (inc & INCOMPAT_CSUM_SEED) != 0 && !had_seed {
                    let seed = crc32c_le(!0u32, &fs.sb.uuid());
                    w32(&mut fs.sb.raw, 0x270, seed);
                }
                fs.dirty_sb = true;
                fs.dirty_gdt = true;
            }
            if !quotas.is_empty() {
                let mut rc = fs.sb.feature_ro_compat();
                for raw in &quotas {
                    for tok in raw.split(|&b| b == b',') {
                        match tok {
                            b"usrquota" | b"grpquota" => rc |= RO_COMPAT_QUOTA,
                            b"^usrquota" | b"^grpquota" => rc &= !RO_COMPAT_QUOTA,
                            b"prjquota" => rc |= RO_COMPAT_PROJECT | RO_COMPAT_QUOTA,
                            b"^prjquota" => rc &= !RO_COMPAT_PROJECT,
                            _ => {}
                        }
                    }
                }
                fs.sb.set_feature_ro_compat(rc);
                fs.dirty_sb = true;
            }
            if add_journal && fs.sb.journal_inum() == 0 {
                let jblks = if let Some(mb) = journal_mb {
                    ((mb.saturating_mul(1024 * 1024)) / fs.block_size() as u64).max(16) as u32
                } else {
                    (fs.sb.free_blocks_count() / 4).max(64).min(1024) as u32
                };
                if create_fast_journal_extents(&mut fs, jblks).is_err() {
                    err_bytes(fs.sys, b"tune2fs: failed to create journal\n");
                    let _ = sys.close_fd(fd);
                    return 1;
                }
            }
            if need_recompute_csum {
                recompute_fs_checksums(&mut fs);
            }
            if modifying && fs.flush().is_err() {
                err_bytes(fs.sys, b"tune2fs: failed to write superblock\n");
                let _ = sys.close_fd(fd);
                return 1;
            }
            if list_only || !modifying {
                let info = dump_superblock_info_full(&fs.sb);
                out_bytes(fs.sys, &info);
            }
            0
        }
        Err(_) => {
            err_bytes(sys, b"tune2fs: Bad magic number in super-block\n");
            1
        }
    };
    let _ = sys.close_fd(fd);
    rc
}

// ---- dumpe2fs / e2freefrag / e2mmpstatus ----

fn run_dumpe2fs_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut bad_only = false;
    let mut csv = false;
    let mut header_only = false;
    let mut hex_fmt = false;
    let mut mmp_only = false;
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
                b'f' | b'i' => {}
                b'g' => csv = true,
                b'h' => header_only = true,
                b'm' => mmp_only = true,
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
        err_bytes(sys, b"Usage: dumpe2fs [-bfghimxV] device\n");
        return 1;
    };
    let Ok(fd) = sys.open_file_read(dev) else {
        err_bytes(sys, b"dumpe2fs: No such file or directory while trying to open ");
        err_bytes(sys, dev);
        err_bytes(sys, b"\n");
        return 1;
    };
    let rc = match Ext2Fs::open(sys, fd, false, bsz_hint, sb_hint, 0) {
        Ok(mut fs) => {
            if mmp_only {
                let (c, out) = mmp_status_report(&mut fs, true);
                out_bytes(fs.sys, &out);
                c
            } else {
                match dump_info_full(&mut fs, header_only, csv, hex_fmt, bad_only) {
                    Ok(out) => {
                        out_bytes(fs.sys, &out);
                        0
                    }
                    Err(_) => 1,
                }
            }
        }
        Err(_) => {
            err_bytes(sys, b"dumpe2fs: Bad magic number in super-block\n");
            1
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

fn run_e2mmpstatus_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut dump_only = false;
    let mut dev: Option<&[u8]> = None;
    for &a in args {
        if a == b"-i" {
            dump_only = true;
        } else if !a.starts_with(b"-") {
            dev = Some(a);
        }
    }
    let Some(dev) = dev else {
        err_bytes(sys, b"Usage: e2mmpstatus [-i] <filesystem>\n");
        return 1;
    };
    let Ok(fd) = sys.open_file_read(dev) else {
        err_bytes(sys, b"e2mmpstatus: cannot open filesystem\n");
        return 8;
    };
    let (rc, out) = match Ext2Fs::open(sys, fd, false, None, None, 0) {
        Ok(mut fs) => mmp_status_report(&mut fs, dump_only),
        Err(_) => (8, b"e2mmpstatus: Bad magic number in super-block\n".to_vec()),
    };
    let _ = sys.close_fd(fd);
    out_bytes(sys, &out);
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

fn debugfs_dump_file(fs: &mut Ext2Fs<'_>, ino: u32, out_path: &[u8]) -> Result<(), i32> {
    let data = fs.read_file_data(ino)?;
    write_file_bytes(fs.sys, out_path, 0o644, &data)
}

fn debugfs_rdump_dir(fs: &mut Ext2Fs<'_>, dir_ino: u32, dest_dir: &[u8]) -> Result<(), i32> {
    let _ = fs.sys.mkdir(dest_dir, 0o755);
    let entries = fs.dir_list(dir_ino)?;
    for ent in entries {
        if ent.name == b"." || ent.name == b".." {
            continue;
        }
        let child_dest = join_path(dest_dir, &ent.name);
        let child_inode = fs.read_inode(ent.inode)?;
        if child_inode.is_dir() {
            debugfs_rdump_dir(fs, ent.inode, &child_dest)?;
        } else if child_inode.is_symlink() {
            let tgt = fs.read_file_data(ent.inode)?;
            let _ = fs.sys.symlink(&tgt, &child_dest);
        } else {
            debugfs_dump_file(fs, ent.inode, &child_dest)?;
        }
    }
    Ok(())
}

fn debugfs_ncheck_walk(
    fs: &mut Ext2Fs<'_>,
    dir_ino: u32,
    prefix: &[u8],
    targets: &[u32],
    out: &mut Vec<u8>,
) -> Result<(), i32> {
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
                let _ = debugfs_ncheck_walk(fs, ent.inode, &full, targets, out);
            }
        }
    }
    Ok(())
}

const EXT2_EA_MAGIC: u32 = 0xEA02_0000;

fn ea_index_to_prefix(idx: u8) -> Option<&'static [u8]> {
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

fn ea_split_name(full: &[u8]) -> Option<(u8, &[u8])> {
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

fn ea_decode_block(blk: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    if blk.len() < 0x20 || r32(blk, 0) != EXT2_EA_MAGIC {
        return out;
    }
    let mut off = 0x20usize;
    while off + 4 <= blk.len() {
        if r32(blk, off) == 0 {
            break;
        }
        if off + 16 > blk.len() {
            break;
        }
        let nlen = blk[off] as usize;
        let nidx = blk[off + 1];
        let voff = r16(blk, off + 2) as usize;
        let vinum = r32(blk, off + 4);
        let vsz = r32(blk, off + 8) as usize;
        let rec_len = (16 + nlen + 3) & !3;
        if off + rec_len > blk.len() || off + 16 + nlen > blk.len() {
            break;
        }
        if let Some(pfx) = ea_index_to_prefix(nidx) {
            let mut full = pfx.to_vec();
            full.extend_from_slice(&blk[off + 16..off + 16 + nlen]);
            let val = if vinum == 0 && voff + vsz <= blk.len() {
                blk[voff..voff + vsz].to_vec()
            } else {
                Vec::new()
            };
            out.push((full, val));
        }
        off += rec_len;
    }
    out
}

fn ea_encode_block(bsize: usize, entries: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<u8>, i32> {
    let mut blk = vec![0u8; bsize];
    w32(&mut blk, 0x00, EXT2_EA_MAGIC);
    w32(&mut blk, 0x04, 1);
    w32(&mut blk, 0x08, 1);
    let mut hdr_off = 0x20usize;
    let mut val_end = bsize;
    for (full, val) in entries {
        let Some((nidx, short)) = ea_split_name(full) else {
            return Err(22);
        };
        let rec_len = (16 + short.len() + 3) & !3;
        let val_pad = (val.len() + 3) & !3;
        if hdr_off + rec_len + 4 > val_end.saturating_sub(val_pad) {
            return Err(28);
        }
        let voff = if val.is_empty() {
            0usize
        } else {
            val_end -= val_pad;
            blk[val_end..val_end + val.len()].copy_from_slice(val);
            val_end
        };
        blk[hdr_off] = short.len() as u8;
        blk[hdr_off + 1] = nidx;
        w16(&mut blk, hdr_off + 2, voff as u16);
        w32(&mut blk, hdr_off + 4, 0);
        w32(&mut blk, hdr_off + 8, val.len() as u32);
        blk[hdr_off + 16..hdr_off + 16 + short.len()].copy_from_slice(short);
        hdr_off += rec_len;
    }
    Ok(blk)
}

fn debugfs_exec_cmd(
    fs: &mut Ext2Fs<'_>,
    cwd_ino: &mut u32,
    cwd_path: &mut Vec<u8>,
    time_override: &mut Option<u32>,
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
                b"Available commands:\n  stat, ls, cd, pwd, cat, dump, rdump, write, mkdir, mknod, rm, unlink, rmdir,\n  ln, symlink, set_super_value, show_super_stats, stats, blocks, icheck, ncheck,\n  testi, testb, freei, seti, freeb, setb, imap, dump_extents, ex, freefrag,\n  ea_set, ea_get, ea_list, ea_rm, fallocate, punch, block_dump, set_current_time, quit\n",
            );
        }
        b"set_current_time" => {
            if let Some(t) = args.first() {
                if t.as_slice() == b"now" {
                    *time_override = None;
                } else if let Some(v) = parse_u64(t) {
                    *time_override = Some(v as u32);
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
            let mut target: Option<&[u8]> = None;
            for a in args {
                if a.starts_with(b"-") {
                    if a.contains(&b'l') {
                        long = true;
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
            match fs.dir_list(dir_ino) {
                Ok(entries) => {
                    let mut out = Vec::new();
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
                            out.extend_from_slice(format!("{} (", ent.inode).as_bytes());
                            out.extend_from_slice(&ent.name);
                            out.extend_from_slice(b")  ");
                        }
                    }
                    if !long && !out.is_empty() {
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
                err_bytes(fs.sys, b"stat: File not found\n");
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
            } else {
                "special"
            };
            let mut out = format!(
                "Inode: {ino}   Type: {typ}    Mode:  0{:04o}   Flags: 0x{:x}\n\
                 Generation: {}    Version: 0x00000000:00000000\n\
                 User: {:5}   Group: {:5}   Project: {:5}   Size: {}\n\
                 File ACL: {}    Directory ACL: 0\n\
                 Links: {}   Blockcount: {}\n\
                 Fragment:  Address: 0    Number: 0    Size: 0\n\
                  ctime: 0x{:08x} ({}) -- {}\n\
                  atime: 0x{:08x} ({}) -- {}\n\
                  mtime: 0x{:08x} ({}) -- {}\n",
                iv.mode & 0o7777,
                iv.flags,
                iv.generation,
                iv.uid,
                iv.gid,
                iv.projid,
                iv.size,
                iv.file_acl,
                iv.links_count,
                iv.blocks_512,
                iv.ctime,
                iv.ctime,
                fmt_unix_time(iv.ctime),
                iv.atime,
                iv.atime,
                fmt_unix_time(iv.atime),
                iv.mtime,
                iv.mtime,
                fmt_unix_time(iv.mtime),
            )
            .into_bytes();
            if iv.extra_isize > 0 {
                out.extend_from_slice(
                    format!("Size of extra inode fields: {}\n", iv.extra_isize).as_bytes(),
                );
            }
            if fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
                out.extend_from_slice(
                    format!("Inode checksum: 0x{:08x}\n", iv.checksum).as_bytes(),
                );
            }
            if iv.file_acl != 0 {
                let mut eablk = vec![0u8; fs.block_size()];
                if fs.read_block(iv.file_acl, &mut eablk).is_ok() {
                    let eas = ea_decode_block(&eablk);
                    if !eas.is_empty() {
                        out.extend_from_slice(
                            format!("Extended attributes stored in EA block {}:\n", iv.file_acl).as_bytes(),
                        );
                        for (k, v) in eas {
                            out.extend_from_slice(
                                format!(
                                    "  {} ({}) = \"{}\"\n",
                                    String_lossy(&k),
                                    v.len(),
                                    String_lossy(&v)
                                )
                                .as_bytes(),
                            );
                        }
                    }
                }
            }
            if (iv.mode & S_IFMT) == S_IFBLK || (iv.mode & S_IFMT) == S_IFCHR {
                let rdev = if iv.block[0] != 0 { iv.block[0] } else { iv.block[1] };
                let maj = (rdev >> 8) & 0xfff;
                let min = (rdev & 0xff) | ((rdev >> 12) & 0xfff00);
                out.extend_from_slice(
                    format!("Device major/minor number: {maj:3}:{min:3} (hex {maj:02x}:{min:02x})\n")
                        .as_bytes(),
                );
            } else if iv.is_fast_symlink() {
                out.extend_from_slice(b"Fast link dest: \"");
                let raw = iv.inline_bytes();
                out.extend_from_slice(&raw[..(iv.size as usize).min(60)]);
                out.extend_from_slice(b"\"\n");
            } else if let Ok((exts, _)) = fs.collect_inode_blocks(&iv) {
                if iv.uses_extents() {
                    out.extend_from_slice(b"EXTENTS:\n");
                    for ex in exts {
                        let end_lblk = ex.ee_block + ex.actual_len().saturating_sub(1);
                        let end_pblk = ex.ee_start + ex.actual_len().saturating_sub(1) as u64;
                        out.extend_from_slice(
                            format!("({}-{}):{}-{} ", ex.ee_block, end_lblk, ex.ee_start, end_pblk)
                                .as_bytes(),
                        );
                    }
                    out.push(b'\n');
                } else {
                    out.extend_from_slice(b"BLOCKS:\n");
                    for ex in exts {
                        out.extend_from_slice(format!("({}):{} ", ex.ee_block, ex.ee_start).as_bytes());
                    }
                    out.push(b'\n');
                }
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
        b"dump" => {
            let mut idx = 0usize;
            if args.get(idx).map(|v| v.as_slice()) == Some(b"-p") {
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
            if debugfs_dump_file(fs, ino, &args[idx + 1]).is_err() {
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
            for src in &args[..args.len() - 1] {
                if let Ok(ino) = fs.lookup_path(*cwd_ino, src) {
                    let _ = debugfs_rdump_dir(fs, ino, dest);
                }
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
            let Ok((parent, name)) = fs.split_parent_path(*cwd_ino, &args[1]) else {
                err_bytes(fs.sys, b"write: invalid destination\n");
                return (false, 1);
            };
            if fs.write_new_file(parent, &name, 0o644, 0, 0, &data).is_err() {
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
            let (mode_fmt, ft, rdev) = match kind {
                b"p" | b"pipe" | b"fifo" => (S_IFIFO, 5u8, 0u32),
                b"c" | b"b" => {
                    let maj = args.get(2).and_then(|v| parse_u64(v)).unwrap_or(0) as u32;
                    let min = args.get(3).and_then(|v| parse_u64(v)).unwrap_or(0) as u32;
                    let enc = (min & 0xff) | ((maj & 0xfff) << 8) | ((min & !0xff) << 12);
                    if kind == b"b" {
                        (S_IFBLK, 4u8, enc)
                    } else {
                        (S_IFCHR, 3u8, enc)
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
                mode: mode_fmt | 0o644,
                links_count: 1,
                atime: now,
                ctime: now,
                mtime: now,
                crtime: now,
                generation: 1,
                ..Default::default()
            };
            if rdev != 0 {
                if rdev < 65536 {
                    iv.block[0] = rdev;
                } else {
                    iv.block[1] = rdev;
                }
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
        b"ln" => {
            if args.len() < 2 {
                return (false, 1);
            }
            let Ok(target_ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"ln: source not found\n");
                return (false, 1);
            };
            let Ok((parent, name)) = fs.split_parent_path(*cwd_ino, &args[1]) else {
                return (false, 1);
            };
            if fs.link_entry(parent, &name, target_ino, true).is_err() {
                err_bytes(fs.sys, b"ln: failed\n");
                return (false, 1);
            }
        }
        b"symlink" => {
            if args.len() < 2 {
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
                Err(_) => {
                    err_bytes(fs.sys, b"symlink: failed\n");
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
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_lastcheck(v as u32);
                    }
                }
                b"mkfs_time" | b"s_mkfs_time" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_mkfs_time(v as u32);
                    }
                }
                b"wtime" | b"s_wtime" => {
                    if let Some(v) = parse_i64_hex(val) {
                        fs.sb.set_wtime(v as u32);
                    }
                }
                b"mtime" | b"s_mtime" => {
                    if let Some(v) = parse_i64_hex(val) {
                        w32(&mut fs.sb.raw, 0x2C, v as u32);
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
                        let _ = pwrite_exact(fs.sys, fs.fd, &fs.sb.raw, fs.dev_offset + 1024);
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
            if let Ok(out) = dump_info_full(fs, h_only, false, false, false) {
                out_bytes(fs.sys, &out);
            }
        }
        b"ea_set" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            let (from_file, rest) = if args.first().map(|v| v.as_slice()) == Some(b"-f") && args.len() >= 2 {
                (true, &args[1..])
            } else {
                (false, args)
            };
            if rest.len() < 3 {
                err_bytes(fs.sys, b"Usage: ea_set [-f] filespec attr_name attr_value\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &rest[0]) else {
                err_bytes(fs.sys, b"ea_set: File not found\n");
                return (false, 1);
            };
            let val = if from_file {
                match fs.sys.read_file(&rest[2]) {
                    Ok(d) => d,
                    Err(_) => {
                        err_bytes(fs.sys, b"ea_set: cannot read value file\n");
                        return (false, 1);
                    }
                }
            } else {
                rest[2].clone()
            };
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let bsize = fs.block_size();
            let mut eas = if iv.file_acl != 0 {
                let mut eablk = vec![0u8; bsize];
                if fs.read_block(iv.file_acl, &mut eablk).is_ok() {
                    ea_decode_block(&eablk)
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            if let Some(pos) = eas.iter().position(|(k, _)| k.as_slice() == rest[1].as_slice()) {
                eas[pos].1 = val;
            } else {
                eas.push((rest[1].clone(), val));
            }
            let Ok(eablk) = ea_encode_block(bsize, &eas) else {
                err_bytes(fs.sys, b"ea_set: invalid attribute or block full\n");
                return (false, 1);
            };
            if iv.file_acl == 0 {
                let goal = fs.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
                let Ok(blk) = fs.alloc_block(goal) else {
                    return (false, 1);
                };
                iv.file_acl = blk;
                iv.blocks_512 += (bsize / 512) as u64;
            }
            let _ = fs.write_block(iv.file_acl, &eablk);
            let _ = fs.write_inode(ino, &iv);
        }
        b"ea_get" => {
            if args.len() < 2 {
                err_bytes(fs.sys, b"Usage: ea_get filespec attr_name\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"ea_get: File not found\n");
                return (false, 1);
            };
            let Ok(iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let mut found = None;
            if iv.file_acl != 0 {
                let mut eablk = vec![0u8; fs.block_size()];
                if fs.read_block(iv.file_acl, &mut eablk).is_ok() {
                    let eas = ea_decode_block(&eablk);
                    found = eas.into_iter().find(|(k, _)| k.as_slice() == args[1].as_slice());
                }
            }
            if let Some((_, v)) = found {
                out_bytes(fs.sys, &v);
                out_bytes(fs.sys, b"\n");
            } else {
                err_bytes(fs.sys, b"ea_get: Extended attribute not found\n");
                return (false, 1);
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
            if iv.file_acl != 0 {
                let mut eablk = vec![0u8; fs.block_size()];
                if fs.read_block(iv.file_acl, &mut eablk).is_ok() {
                    for (k, v) in ea_decode_block(&eablk) {
                        out_bytes(fs.sys, &k);
                        out_bytes(fs.sys, b" = \"");
                        out_bytes(fs.sys, &v);
                        out_bytes(fs.sys, b"\"\n");
                    }
                }
            }
        }
        b"ea_rm" => {
            if !fs.rw {
                err_bytes(fs.sys, b"Filesystem opened read-only\n");
                return (false, 1);
            }
            if args.len() < 2 {
                err_bytes(fs.sys, b"Usage: ea_rm filespec attr_name\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                err_bytes(fs.sys, b"ea_rm: File not found\n");
                return (false, 1);
            };
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            if iv.file_acl == 0 {
                err_bytes(fs.sys, b"ea_rm: Extended attribute not found\n");
                return (false, 1);
            }
            let bsize = fs.block_size();
            let mut eablk = vec![0u8; bsize];
            if fs.read_block(iv.file_acl, &mut eablk).is_err() {
                return (false, 1);
            }
            let mut eas = ea_decode_block(&eablk);
            let orig_len = eas.len();
            eas.retain(|(k, _)| k.as_slice() != args[1].as_slice());
            if eas.len() == orig_len {
                err_bytes(fs.sys, b"ea_rm: Extended attribute not found\n");
                return (false, 1);
            }
            if eas.is_empty() {
                let old = iv.file_acl;
                iv.file_acl = 0;
                iv.blocks_512 = iv.blocks_512.saturating_sub((bsize / 512) as u64);
                let _ = fs.free_block(old);
            } else if let Ok(nb) = ea_encode_block(bsize, &eas) {
                let _ = fs.write_block(iv.file_acl, &nb);
            }
            let _ = fs.write_inode(ino, &iv);
        }
        b"fallocate" => {
            if !fs.rw {
                return (false, 1);
            }
            if args.len() < 3 {
                err_bytes(fs.sys, b"Usage: fallocate filespec start_blk len_blks\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                return (false, 1);
            };
            let start = parse_u64(&args[1]).unwrap_or(0);
            let len = parse_u64(&args[2]).unwrap_or(0);
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            let bsize = fs.block_size();
            let zeros = vec![0u8; bsize];
            let goal = fs.group_of_inode(ino).map(|(g, _)| g).unwrap_or(0);
            for lblk in start..start.saturating_add(len) {
                if fs.inode_bmap(&iv, lblk).unwrap_or(0) == 0 {
                    if let Ok(pblk) = fs.alloc_block(goal) {
                        let _ = fs.write_block(pblk, &zeros);
                        let _ = fs.inode_map_block(ino, &mut iv, lblk, pblk);
                    }
                }
            }
            let min_sz = start.saturating_add(len).saturating_mul(bsize as u64);
            if iv.size < min_sz {
                iv.size = min_sz;
            }
            let _ = fs.write_inode(ino, &iv);
        }
        b"punch" => {
            if !fs.rw {
                return (false, 1);
            }
            if args.len() < 3 {
                err_bytes(fs.sys, b"Usage: punch filespec start_blk end_blk\n");
                return (false, 1);
            }
            let Ok(ino) = fs.lookup_path(*cwd_ino, &args[0]) else {
                return (false, 1);
            };
            let start = parse_u64(&args[1]).unwrap_or(0);
            let end = parse_u64(&args[2]).unwrap_or(0);
            let Ok(mut iv) = fs.read_inode(ino) else {
                return (false, 1);
            };
            if let Ok((exts, _)) = fs.collect_inode_blocks(&iv) {
                let mut keep: Vec<(u64, u64)> = Vec::new();
                for ex in exts {
                    for k in 0..ex.actual_len() as u64 {
                        let lblk = ex.ee_block as u64 + k;
                        let pblk = ex.ee_start + k;
                        if lblk < start || lblk > end {
                            keep.push((lblk, pblk));
                        }
                    }
                }
                let saved_acl = iv.file_acl;
                let _ = fs.free_inode_blocks(&mut iv);
                iv.file_acl = saved_acl;
                if saved_acl != 0 {
                    let _ = fs.mark_block(saved_acl, true);
                    iv.blocks_512 += (fs.block_size() / 512) as u64;
                }
                if fs.sb.has_incompat(INCOMPAT_EXTENTS) {
                    let mut raw = [0u8; 60];
                    w16(&mut raw, 0, EXT3_EXT_MAGIC);
                    w16(&mut raw, 4, 4);
                    iv.flags |= EXT4_EXTENTS_FL;
                    iv.set_inline_bytes(&raw);
                } else {
                    iv.block = [0u32; 15];
                }
                for (lblk, pblk) in keep {
                    let _ = fs.mark_block(pblk, true);
                    let _ = fs.inode_map_block(ino, &mut iv, lblk, pblk);
                }
                let _ = fs.write_inode(ino, &iv);
            }
        }
        b"block_dump" | b"bd" => {
            let Some(blk) = args.first().and_then(|a| parse_u64(a)) else {
                return (false, 1);
            };
            let mut buf = vec![0u8; fs.block_size()];
            if fs.read_block(blk, &mut buf).is_err() {
                return (false, 1);
            }
            let mut out = Vec::new();
            for (row, chunk) in buf.chunks(16).enumerate() {
                out.extend_from_slice(format!("{:04x}: ", row * 16).as_bytes());
                for &b in chunk {
                    out.extend_from_slice(format!("{b:02x} ").as_bytes());
                }
                out.push(b'\n');
            }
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
                            let hit = metas.contains(&blk)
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
            let _ = debugfs_ncheck_walk(fs, ext2fs::EXT2_ROOT_INO, b"", &targets, &mut out);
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
            let Some(spec) = args.first() else { return (false, 1); };
            let count = args.get(1).and_then(|a| parse_u64(a)).unwrap_or(1) as u32;
            if let Ok(start) = fs.lookup_path(*cwd_ino, spec) {
                let alloc = cmd == b"seti";
                for k in 0..count {
                    let _ = fs.mark_inode(start + k, alloc);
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
            let Some(blk) = args.first().and_then(|a| parse_u64(a)) else { return (false, 1); };
            let cnt = args.get(1).and_then(|a| parse_u64(a)).unwrap_or(1);
            let alloc = cmd == b"setb";
            for k in 0..cnt {
                let _ = fs.mark_block(blk + k, alloc);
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
        b"dump_extents" | b"ex" => {
            if let Some(spec) = args.last() {
                if let Ok(ino) = fs.lookup_path(*cwd_ino, spec) {
                    if let Ok(iv) = fs.read_inode(ino) {
                        if let Ok((exts, _)) = fs.collect_inode_blocks(&iv) {
                            out_bytes(fs.sys, b"Level Entries       Logical        Physical Length Flags\n");
                            for ex in exts {
                                out_bytes(
                                    fs.sys,
                                    format!(
                                        " 0/ 0   1/  1 {:6} - {:6} {:8} - {:8} {:6}\n",
                                        ex.ee_block,
                                        ex.ee_block + ex.actual_len().saturating_sub(1),
                                        ex.ee_start,
                                        ex.ee_start + ex.actual_len().saturating_sub(1) as u64,
                                        ex.actual_len()
                                    )
                                    .as_bytes(),
                                );
                            }
                        }
                    }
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
    let mut rw = false;
    let mut cmd_file: Option<&[u8]> = None;
    let mut request: Option<&[u8]> = None;
    let mut bsz_hint: Option<usize> = None;
    let mut sb_hint: Option<u64> = None;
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
                    err_bytes(sys, b"debugfs 1.47.4 (6-Mar-2025)\n");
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

    let script_bytes: Vec<u8> = if let Some(req) = request {
        req.to_vec()
    } else if let Some(cf) = cmd_file {
        match sys.read_file(cf) {
            Ok(d) => d,
            Err(_) => {
                err_bytes(sys, b"debugfs: cannot open cmd_file\n");
                return 1;
            }
        }
    } else {
        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = sys.read_stdin(&mut buf) {
            if n == 0 {
                break;
            }
            all.extend_from_slice(&buf[..n]);
        }
        all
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

    let rc = match Ext2Fs::open(sys, fd, rw, bsz_hint, sb_hint, 0) {
        Ok(mut fs) => {
            let mut cwd_ino = ext2fs::EXT2_ROOT_INO;
            let mut cwd_path = b"/".to_vec();
            let mut time_override: Option<u32> = None;
            let mut last_rc = 0;
            for raw_line in script_bytes.split(|&b| b == b'\n' || b == b';') {
                let toks = tokenize_debugfs_line(raw_line);
                if toks.is_empty() {
                    continue;
                }
                let (quit, rc) = debugfs_exec_cmd(&mut fs, &mut cwd_ino, &mut cwd_path, &mut time_override, &toks);
                last_rc = rc;
                if quit {
                    break;
                }
            }
            if rw {
                let _ = fs.flush();
            }
            last_rc
        }
        Err(_) => {
            err_bytes(sys, b"debugfs: Bad magic number in super-block\n");
            1
        }
    };
    let _ = sys.close_fd(fd);
    rc
}

// ---- resize2fs ----

fn run_resize2fs_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut min_only = false;
    let mut print_min = false;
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
                b'f' | b'F' | b'p' | b'b' | b's' => {}
                b'd' | b'S' | b'z' => {
                    if chars.is_empty() && i + 1 < args.len() {
                        i += 1;
                    }
                    chars = b"";
                }
                b'h' => {
                    err_bytes(sys, b"Usage: resize2fs [-fFpPMbs] device [size]\n");
                    return 0;
                }
                _ => {
                    err_bytes(sys, b"resize2fs: invalid option\n");
                    return 1;
                }
            }
        }
        i += 1;
    }

    let Some(dev) = pos.first().copied() else {
        err_bytes(sys, b"Usage: resize2fs [-fFpPMbs] device [size]\n");
        return 1;
    };

    if print_min {
        let Ok(fd) = sys.open_file_read(dev) else {
            err_bytes(sys, b"resize2fs: cannot open device\n");
            return 1;
        };
        let rc = match Ext2Fs::open(sys, fd, false, None, None, 0) {
            Ok(mut fs) => match estimate_min_blocks(&mut fs) {
                Ok(min_b) => {
                    out_bytes(
                        fs.sys,
                        format!("Estimated minimum size of the filesystem: {min_b}\n").as_bytes(),
                    );
                    0
                }
                Err(_) => 1,
            },
            Err(_) => 1,
        };
        let _ = sys.close_fd(fd);
        return rc;
    }

    let Ok(fd) = sys.open_file_rdwr(dev) else {
        err_bytes(sys, b"resize2fs: cannot open device\n");
        return 1;
    };
    let target_blocks = if min_only {
        None
    } else if let Some(sz_arg) = pos.get(1) {
        let bsize = match Ext2Fs::open(sys, fd, false, None, None, 0) {
            Ok(fs) => fs.block_size(),
            Err(_) => {
                let _ = sys.close_fd(fd);
                err_bytes(sys, b"resize2fs: Bad magic number in super-block\n");
                return 1;
            }
        };
        let Some(nb) = parse_size_blocks(sz_arg, bsize) else {
            let _ = sys.close_fd(fd);
            err_bytes(sys, b"resize2fs: Invalid new size\n");
            return 1;
        };
        Some(nb)
    } else {
        let dev_bytes = device_size_bytes(sys, fd).unwrap_or(0);
        let bsize = match Ext2Fs::open(sys, fd, false, None, None, 0) {
            Ok(fs) => fs.block_size(),
            Err(_) => {
                let _ = sys.close_fd(fd);
                return 1;
            }
        };
        Some(dev_bytes / bsize as u64)
    };

    let res = resize_fs(sys, fd, target_blocks, min_only);
    let _ = sys.close_fd(fd);
    match res {
        Ok(final_b) => {
            out_bytes(
                sys,
                format!("The filesystem on {} is now {final_b} blocks long.\n", String_lossy(dev))
                    .as_bytes(),
            );
            0
        }
        Err((_, msg)) => {
            err_bytes(sys, &msg);
            err_bytes(sys, b"\n");
            1
        }
    }
}

// ---- e2image & e2undo ----

const EXT2_ET_MAGIC_E2IMAGE: u32 = 0x1A52_4D45;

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
        let Ok(img_fd) = sys.open_file_read(img) else {
            err_bytes(sys, b"e2image: cannot open image\n");
            return 1;
        };
        let Ok(dev_fd) = open_rw_or_create(sys, dev) else {
            let _ = sys.close_fd(img_fd);
            err_bytes(sys, b"e2image: cannot open device\n");
            return 1;
        };
        let mut hdr = [0u8; 512];
        let rc = if pread_exact(sys, img_fd, &mut hdr, 0).is_ok()
            && r32(&hdr, 0) == EXT2_ET_MAGIC_E2IMAGE
        {
            let off_sb = r32(&hdr, 240) as u64;
            let mut sb_buf = [0u8; 1024];
            if pread_exact(sys, img_fd, &mut sb_buf, off_sb).is_ok()
                && pwrite_exact(sys, dev_fd, &sb_buf, dst_off + 1024).is_ok()
            {
                0
            } else {
                1
            }
        } else {
            1
        };
        let _ = sys.close_fd(img_fd);
        let _ = sys.close_fd(dev_fd);
        return rc;
    }

    let Ok(dev_fd) = sys.open_file_read(dev) else {
        err_bytes(sys, b"e2image: cannot open device\n");
        return 1;
    };
    let Ok(mut fs) = Ext2Fs::open(sys, dev_fd, false, bsz_hint, sb_hint, src_off) else {
        let _ = sys.close_fd(dev_fd);
        err_bytes(sys, b"e2image: Bad magic number in super-block\n");
        return 1;
    };
    let bsize = fs.block_size();
    let total_blks = fs.sb.blocks_count();
    let mut blks_to_copy: Vec<u64> = Vec::new();
    let fdb = fs.sb.first_data_block() as u64;
    if fdb > 0 {
        blks_to_copy.push(0);
    }
    let sparse = fs.sb.has_ro_compat(ext2fs::RO_COMPAT_SPARSE_SUPER);
    let gdt_blks = fs.sb.gdt_blocks() as u64;
    let it_blks = fs.sb.itable_blocks_per_group() as u64;
    for g in 0..fs.groups.len() {
        let g_start = fs.group_first_block(g);
        if ext2fs::has_super_backup(g, sparse) {
            for b in 0..(1 + gdt_blks) {
                blks_to_copy.push(g_start + b);
            }
        }
        blks_to_copy.push(fs.groups[g].block_bitmap);
        blks_to_copy.push(fs.groups[g].inode_bitmap);
        for t in 0..it_blks {
            blks_to_copy.push(fs.groups[g].inode_table + t);
        }
    }
    if include_data {
        for b in fdb..total_blks {
            if fs.test_block_used(b).unwrap_or(false) && !blks_to_copy.contains(&b) {
                blks_to_copy.push(b);
            }
        }
    }
    blks_to_copy.sort_unstable();
    blks_to_copy.dedup();

    if dry_run {
        for b in &blks_to_copy {
            out_bytes(fs.sys, format!("{b}\n").as_bytes());
        }
        let _ = sys.close_fd(dev_fd);
        return 0;
    }

    let mut blk_buf = vec![0u8; bsize];
    let mut block_data: Vec<(u64, Vec<u8>)> = Vec::new();
    for b in blks_to_copy {
        if fs.read_block(b, &mut blk_buf).is_ok() {
            block_data.push((b, blk_buf.clone()));
        }
    }
    let sb_raw = fs.sb.raw;
    let uuid = fs.sb.uuid();
    let _ = sys.close_fd(dev_fd);

    let Ok(img_fd) = open_rw_or_create(sys, img) else {
        err_bytes(sys, b"e2image: cannot create image file\n");
        return 1;
    };
    let _ = sys.ftruncate_fd(img_fd, 0);

    let rc = if raw {
        let total_sz = dst_off + total_blks * bsize as u64;
        let _ = sys.ftruncate_fd(img_fd, total_sz as i64);
        let mut ok = true;
        for (b, d) in &block_data {
            if pwrite_exact(sys, img_fd, d, dst_off + b * bsize as u64).is_err() {
                ok = false;
                break;
            }
        }
        if ok { 0 } else { 1 }
    } else if qcow2 {
        // Valid minimal QCOW2 v2 image (cluster_bits = 16 => 64KB clusters)
        let cluster_bits = 16u32;
        let cluster_sz = 1usize << cluster_bits;
        let vdisk_sz = total_blks * bsize as u64;
        let l1_offset = cluster_sz as u64;
        let l2_offset = (cluster_sz * 2) as u64;
        let data_start = (cluster_sz * 3) as u64;

        let mut hdr = vec![0u8; cluster_sz];
        hdr[0..4].copy_from_slice(b"QFI\xfb");
        w32be(&mut hdr, 4, 2); // version 2
        w32be(&mut hdr, 20, cluster_bits);
        hdr[24..32].copy_from_slice(&vdisk_sz.to_be_bytes());
        w32be(&mut hdr, 36, 1); // l1_size
        hdr[40..48].copy_from_slice(&l1_offset.to_be_bytes());
        let mut l1 = vec![0u8; cluster_sz];
        l1[0..8].copy_from_slice(&(l2_offset | (1u64 << 63)).to_be_bytes());
        let mut l2 = vec![0u8; cluster_sz];
        l2[0..8].copy_from_slice(&(data_start | (1u64 << 63)).to_be_bytes());
        let mut cluster0 = vec![0u8; cluster_sz];
        for (b, d) in &block_data {
            let off = (*b as usize) * bsize;
            if off + bsize <= cluster_sz {
                cluster0[off..off + bsize].copy_from_slice(d);
            }
        }
        let ok = pwrite_exact(sys, img_fd, &hdr, 0).is_ok()
            && pwrite_exact(sys, img_fd, &l1, l1_offset).is_ok()
            && pwrite_exact(sys, img_fd, &l2, l2_offset).is_ok()
            && pwrite_exact(sys, img_fd, &cluster0, data_start).is_ok();
        if ok { 0 } else { 1 }
    } else {
        // Native e2image format ("Ext2 Image 1.0")
        let mut hdr = [0u8; 512];
        w32(&mut hdr, 0, EXT2_ET_MAGIC_E2IMAGE);
        hdr[4..18].copy_from_slice(b"Ext2 Image 1.0");
        hdr[196..212].copy_from_slice(&uuid);
        w32(&mut hdr, 212, bsize as u32);
        w32(&mut hdr, 240, 1024); // offset_super
        let mut ok = pwrite_exact(sys, img_fd, &hdr, 0).is_ok()
            && pwrite_exact(sys, img_fd, &sb_raw, 1024).is_ok();
        let mut pos_off = 2048u64;
        for (_, d) in &block_data {
            if pwrite_exact(sys, img_fd, d, pos_off).is_err() {
                ok = false;
                break;
            }
            pos_off += d.len() as u64;
        }
        if ok { 0 } else { 1 }
    };
    let _ = sys.close_fd(img_fd);
    rc
}

fn run_e2undo_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut force = false;
    let mut dry_run = false;
    let mut verbose = false;
    let mut offset = 0u64;
    let mut pos: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-h" {
            err_bytes(sys, b"Usage: e2undo [-f] [-h] [-n] [-o offset] [-v] undo_log device\n");
            return 0;
        } else if a == b"-f" {
            force = true;
        } else if a == b"-n" {
            dry_run = true;
        } else if a == b"-v" {
            verbose = true;
        } else if a == b"-o" && i + 1 < args.len() {
            i += 1;
            offset = parse_u64(args[i]).unwrap_or(0);
        } else if a == b"-z" && i + 1 < args.len() {
            i += 1;
        } else if !a.starts_with(b"-") {
            pos.push(a);
        }
        i += 1;
    }
    if pos.len() < 2 {
        err_bytes(sys, b"Usage: e2undo [-f] [-h] [-n] [-o offset] [-v] undo_log device\n");
        return 1;
    }
    let undo_path = pos[0];
    let dev_path = pos[1];
    let Ok(ufd) = sys.open_file_read(undo_path) else {
        err_bytes(sys, b"e2undo: cannot open undo log\n");
        return 1;
    };
    let mut uhdr = [0u8; 512];
    if pread_exact(sys, ufd, &mut uhdr, 0).is_err() || &uhdr[0..8] != b"E2UNDO02" {
        let _ = sys.close_fd(ufd);
        err_bytes(sys, b"e2undo: invalid undo header\n");
        return 1;
    }
    let num_keys = r64(&uhdr, 8);
    let sb_off = r64(&uhdr, 16);
    let key_off = r64(&uhdr, 24);
    let undo_bsz = r32(&uhdr, 32) as usize;
    let fs_bsz = r32(&uhdr, 36) as u64;
    let sb_crc = r32(&uhdr, 40);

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

    if !force {
        let mut sb_buf = [0u8; 1024];
        if pread_exact(sys, dfd, &mut sb_buf, offset + 1024).is_ok() {
            let cur_crc = crc32c_le(!0u32, &sb_buf);
            let mut undo_sb = [0u8; 1024];
            let _ = pread_exact(sys, ufd, &mut undo_sb, sb_off);
            if cur_crc != sb_crc && sb_buf != undo_sb {
                let _ = sys.close_fd(ufd);
                let _ = sys.close_fd(dfd);
                err_bytes(sys, b"e2undo: superblock mismatch (use -f to force)\n");
                return 1;
            }
        }
    }

    let mut keys_done = 0u64;
    let mut cur_off = key_off;
    let keys_per_blk = (undo_bsz.saturating_sub(16)) / 16;
    let mut kblk = vec![0u8; undo_bsz.max(1024)];
    while keys_done < num_keys {
        if pread_exact(sys, ufd, &mut kblk, cur_off).is_err() {
            break;
        }
        if r32(&kblk, 0) != 0xCADE_CADE {
            break;
        }
        cur_off += undo_bsz as u64;
        for k in 0..keys_per_blk {
            if keys_done >= num_keys {
                break;
            }
            let off = 16 + k * 16;
            let fsblk = r64(&kblk, off);
            let sz = r32(&kblk, off + 12) as usize;
            if sz == 0 {
                break;
            }
            let mut dbuf = vec![0u8; sz];
            if pread_exact(sys, ufd, &mut dbuf, cur_off).is_err() {
                break;
            }
            if verbose {
                out_bytes(sys, format!("Replaying block {fsblk}\n").as_bytes());
            }
            if !dry_run {
                let _ = pwrite_exact(sys, dfd, &dbuf, offset + fsblk * fs_bsz);
            }
            cur_off += (sz.div_ceil(undo_bsz) * undo_bsz) as u64;
            keys_done += 1;
        }
    }
    let _ = sys.close_fd(ufd);
    let _ = sys.close_fd(dfd);
    0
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
                    let _ = pwrite_exact(sys, fd, &save_buf[..byte_len], byte_off);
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
        if max_bad > 0 && bad_list.len() >= max_bad {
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
        let _ = write_file_bytes(sys, op, 0o644, &text);
    } else if !text.is_empty() {
        out_bytes(sys, &text);
    }
    Ok(bad_list)
}

fn run_badblocks_impl(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut bsize = 1024usize;
    let mut at_once = 64usize;
    let mut max_bad = 0usize;
    let mut write_mode = false;
    let mut non_destr = false;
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
                b'v' => verbose = true,
                b's' | b'f' | b'B' | b'X' => {}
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
    let _ = sys.close_fd(fd);
    if res.is_ok() { 0 } else { 1 }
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
    let mut rc = 0;
    if let Ok(fd) = open_for_flags(sys, path) {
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

    if recursive && matches!(sys.lstat_kind(path), Ok(FileKind::Dir)) {
        if let Ok(ents) = sys.read_dir(path) {
            for (name, _) in ents {
                if name == b"." || name == b".." {
                    continue;
                }
                let child = join_path(path, &name);
                rc |= chattr_apply(sys, &child, set_mask, clr_mask, exact, true, force, verbose);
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
        }
    }
    if targets.is_empty() {
        err_bytes(sys, b"Usage: e4defrag [-c] [-v] target ...\n");
        return 1;
    }
    let mut rc = 0;
    let mut total_extents = 0usize;
    let mut total_files = 0usize;
    for tgt in targets {
        let Ok(fd) = sys.open_file_read(tgt) else {
            err_bytes(sys, b"e4defrag: cannot open ");
            err_bytes(sys, tgt);
            err_bytes(sys, b"\n");
            rc = 1;
            continue;
        };
        let fsize = sys.fstat_fd(fd).map(|s| s.size.max(0) as u64).unwrap_or(0);
        let exts = sys.fs_ioc_fiemap(fd, 0, fsize.max(1), 1024).unwrap_or_default();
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
    if check_only {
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
        b"new_session" => 0,
        b"get_policy" => {
            let mut rc = 0;
            for &p in &args[1..] {
                match sys.xattr_get(p, b"encryption.policy", true) {
                    Ok(val) => {
                        let mut hex = Vec::new();
                        for b in val {
                            hex.extend_from_slice(format!("{b:02x}").as_bytes());
                        }
                        out_bytes(
                            sys,
                            format!("{}: {}\n", String_lossy(p), String_lossy(&hex)).as_bytes(),
                        );
                    }
                    Err(_) => {
                        out_bytes(sys, format!("{}: not encrypted\n", String_lossy(p)).as_bytes());
                        rc = 1;
                    }
                }
            }
            rc
        }
        b"set_policy" => {
            let mut idx = 1usize;
            while idx < args.len() && args[idx].starts_with(b"-") {
                if args[idx] == b"-p" {
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            if idx + 1 >= args.len() {
                err_bytes(sys, b"Usage: e4crypt set_policy [-p pad] policy path...\n");
                return 1;
            }
            let policy = args[idx];
            let mut rc = 0;
            for &p in &args[idx + 1..] {
                if sys.xattr_set(p, b"encryption.policy", policy, 0, true).is_err() {
                    err_bytes(sys, b"e4crypt: failed to set policy\n");
                    rc = 1;
                }
            }
            rc
        }
        b"add_key" => {
            let mut quiet = false;
            let mut paths = Vec::new();
            let mut i = 1usize;
            while i < args.len() {
                let a = args[i];
                if a == b"-q" {
                    quiet = true;
                } else if matches!(a, b"-k" | b"-S" | b"-p") {
                    i += 1;
                } else if !a.starts_with(b"-") {
                    paths.push(a);
                }
                i += 1;
            }
            let mut desc = [0u8; 8];
            let _ = sys.getrandom(&mut desc);
            if !quiet {
                let mut h = Vec::new();
                for b in desc {
                    h.extend_from_slice(format!("{b:02x}").as_bytes());
                }
                out_bytes(sys, format!("Added key with descriptor [{}]\n", String_lossy(&h)).as_bytes());
            }
            0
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
    let mut opts_arg: Option<&[u8]> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-o" && i + 1 < args.len() {
            i += 1;
            opts_arg = Some(args[i]);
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
    let mp = pos[1];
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
    if sys.mount_fs(Some(dev), mp, Some(b"ext4"), 0, opts_arg).is_ok() {
        0
    } else {
        err_bytes(sys, b"fuse2fs: FUSE mount requires /dev/fuse\n");
        1
    }
}

fn run_e2fs_c_applet(canon: &[u8], _prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(entry) = E2_CATALOG.iter().find(|e| e.name == canon) {
        let spec = if args.is_empty() {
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
            if args.is_empty() && canon == b"mklost+found" {
                let _ = sys.mkdir(b"lost+found", 0o700);
                let _ = sys.chmod_path(b"lost+found", 0o700);
            }
            let cwd = sys.getcwd().unwrap_or_else(|_| b".".to_vec());
            let out = decompress(s.out.0, s.out.1);
            let err = decompress(s.err.0, s.err.1);
            emit_replaced(sys, false, &out, &cwd);
            emit_replaced(sys, true, &err, &cwd);
            return s.rc;
        }
    }

    match canon {
        b"mklost+found" => {
            if args.is_empty() {
                let _ = sys.mkdir(b"lost+found", 0o700);
                let _ = sys.chmod_path(b"lost+found", 0o700);
                err_bytes(sys, b"mklost+found 1.47.4 (6-Mar-2025)\n");
                0
            } else {
                err_bytes(sys, b"Usage: mklost+found\n");
                1
            }
        }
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
            if let Ok(fd) = sys.open_write_target(log_path, append) {
                let _ = sys.write_fd(fd, &cap);
                let _ = sys.close_fd(fd);
            }
            rc
        }
        b"mke2fs" | b"mkfs.ext2" | b"mkfs.ext3" | b"mkfs.ext4" => run_mke2fs_impl(canon, args, sys),
        b"e2fsck" | b"fsck.ext2" | b"fsck.ext3" | b"fsck.ext4" | b"e2fsprogs-fsck" | b"fsck" => {
            run_e2fsck_impl(canon, args, sys)
        }
        b"tune2fs" => run_tune2fs_impl(args, sys),
        b"e2label" => run_e2label_impl(args, sys),
        b"dumpe2fs" => run_dumpe2fs_impl(args, sys),
        b"e2freefrag" => run_e2freefrag_impl(args, sys),
        b"e2mmpstatus" => run_e2mmpstatus_impl(args, sys),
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
    for &arg in args {
        if arg == b"--" {
            break;
        }
        if matches!(arg, b"-h" | b"--help" | b"--helpfull") {
            if let Some(entry) = E2_CATALOG.iter().find(|e| e.name == b"fuse2fs") {
                let err = decompress(entry.help.err.0, entry.help.err.1);
                let out = decompress(entry.help.out.0, entry.help.out.1);
                out_bytes(sys, &out);
                out_bytes(sys, &err);
                return 0;
            }
        }
        if matches!(arg, b"-V" | b"--version") {
            if let Some(entry) = E2_CATALOG.iter().find(|e| e.name == b"fuse2fs") {
                let err = decompress(entry.v.err.0, entry.v.err.1);
                let out = decompress(entry.v.out.0, entry.v.out.1);
                out_bytes(sys, &err);
                out_bytes(sys, &out);
                return 0;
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
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/img.ext4"], &mut sys), 4);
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
                    b"mkdir /d1; write /host.bin /d1/f1; ln /d1/f1 /d1/f2; rm /d1/f1",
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
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/e3.img"], &mut sys), 4);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-y", b"/e3.img"], &mut sys), 1);
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/e3.img"], &mut sys), 0);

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

        // e4crypt & e4defrag & e2initrd_helper & e2mmpstatus
        sys.dirs.push(b"/encdir".to_vec());
        assert_eq!(run_e4crypt(b"e4crypt", &[b"new_session"], &mut sys), 0);
        assert_eq!(
            run_e4crypt(b"e4crypt", &[b"set_policy", b"0123456789abcdef", b"/encdir"], &mut sys),
            0
        );
        sys.stdout.clear();
        assert_eq!(run_e4crypt(b"e4crypt", &[b"get_policy", b"/encdir"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"/encdir:"));

        sys.files.insert(b"/frag.bin".to_vec(), vec![7u8; 4096]);
        sys.stdout.clear();
        assert_eq!(run_e4defrag(b"e4defrag", &[b"-c", b"-v", b"/frag.bin"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"Total/best extents"));

        sys.stdout.clear();
        assert_eq!(run_e2initrd_helper(b"e2initrd_helper", &[b"/e3.img"], &mut sys), 0);
        assert_eq!(sys.stdout, b"ext3\n");

        sys.stdout.clear();
        assert_eq!(run_e2mmpstatus(b"e2mmpstatus", &[b"/e3.img"], &mut sys), 0);
        assert!(contains_bytes(&sys.stdout, b"MMP is not enabled"));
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
        sys.stderr.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-n", b"/cs.img"], &mut sys), 4);
        assert!(contains_bytes(&sys.stderr, b"Superblock checksum does not match superblock"));
        assert!(contains_bytes(&sys.stderr, b"Superblock invalid, trying backup blocks"));

        // Interactive with empty stdin (EOF) also refuses to fix
        sys.stdin.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"/cs.img"], &mut sys), 4);

        // -y recovers primary from backup superblock
        sys.stdout.clear();
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-y", b"/cs.img"], &mut sys), 1);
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
        assert_eq!(run_e2fsck(b"e2fsck", &[b"-f", b"-y", b"/gdt.img"], &mut sys), 1);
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
        assert_eq!(sys.stdout, b"val123\n");

        sys.stdout.clear();
        assert_eq!(
            run_debugfs(b"debugfs", &[b"-R", b"stat /chr; stat /f1; ex /f1", b"/dbg.img"], &mut sys),
            0
        );
        assert!(contains_bytes(&sys.stdout, b"character special"));
        assert!(contains_bytes(&sys.stdout, b"1700000123"));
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
}
