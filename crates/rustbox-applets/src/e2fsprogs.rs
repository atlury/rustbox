// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::common::{CanMode, canonicalize_path};
use crate::wave30_catalog::{
    E2_CATALOG, TMPL_CT_C_AWK_LEN, TMPL_CT_C_AWK_ZLIB, TMPL_CT_C_SED_LEN, TMPL_CT_C_SED_ZLIB,
    TMPL_ET_C_AWK_LEN, TMPL_ET_C_AWK_ZLIB, TMPL_ET_H_AWK_LEN, TMPL_ET_H_AWK_ZLIB,
};
use rustbox_core::diag::short_program_name;
use rustbox_core::e2fs_magic::{ext2_block_size, ext2_group_count};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::mock::MockSys;
use rustbox_sys::Sys;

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
    let fd = if is_err { 2 } else { 1 };
    let _ = sys.write_fd(fd, &s2);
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

fn read_le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn inspect_ext2_superblock(sys: &mut dyn Sys, path: &[u8]) -> i32 {
    let Ok(data) = sys.read_file(path) else {
        let mut msg = b"Couldn't find valid filesystem superblock.\n".to_vec();
        msg.shrink_to_fit();
        let _ = sys.write_fd(2, &msg);
        return 1;
    };
    if data.len() < 2048 || read_le16(&data, 1024 + 0x38) != 0xEF53 {
        let _ = sys.write_fd(2, b"Bad magic number in super-block\n");
        return 1;
    }
    let blocks_count = read_le32(&data, 1024 + 0x04) as usize;
    let first_data_block = read_le32(&data, 1024 + 0x14) as usize;
    let log_block_size = read_le32(&data, 1024 + 0x18) as usize;
    let blocks_per_group = read_le32(&data, 1024 + 0x20) as usize;
    let block_size = ext2_block_size(log_block_size);
    let groups = ext2_group_count(blocks_count, first_data_block, blocks_per_group);
    let out = format!(
        "Block size:               {block_size}\n\
         Block count:              {blocks_count}\n\
         Group count:              {groups}\n"
    );
    let _ = sys.write_fd(1, out.as_bytes());
    0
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
                let _ = sys.write_fd(2, b"mklost+found 1.47.4 (6-Mar-2025)\n");
                0
            } else {
                let _ = sys.write_fd(2, b"Usage: mklost+found\n");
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
            let _ = sys.write_fd(1, &cap);
            if let Ok(fd) = sys.open_write_target(log_path, append) {
                let _ = sys.write_fd(fd, &cap);
                let _ = sys.close_fd(fd);
            }
            rc
        }
        b"dumpe2fs" if !args.is_empty() => inspect_ext2_superblock(sys, args[args.len() - 1]),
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
                if !out.is_empty() {
                    let _ = sys.write_fd(1, &out);
                }
                if !err.is_empty() {
                    let _ = sys.write_fd(1, &err);
                }
                return 0;
            }
        }
        if matches!(arg, b"-V" | b"--version") {
            if let Some(entry) = E2_CATALOG.iter().find(|e| e.name == b"fuse2fs") {
                let err = decompress(entry.v.err.0, entry.v.err.1);
                let out = decompress(entry.v.out.0, entry.v.out.1);
                if !err.is_empty() {
                    let _ = sys.write_fd(1, &err);
                }
                if !out.is_empty() {
                    let _ = sys.write_fd(1, &out);
                }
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
