// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_version_authors,
};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::base_name;
use rustbox_core::quote::{QuotingStyle, quote_locale, quote_shell_escape, quote_shell_escape_always, quote_with_style};
use rustbox_core::size::{parse_unsigned_with_radix_and_suffix, parse_unsigned_with_suffix};
use rustbox_core::tz_datetime::TzRule;
use rustbox_sys::{FileKind, Sys};

use crate::common::{
    InputReader, current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin,
    resolve_quoting_style, write_stdout_checked,
};

const SI_VAL: i32 = 256;
const EXCLUDE_VAL: i32 = 257;
const INODES_VAL: i32 = 258;
const THRESHOLD_VAL: i32 = 259;
const DEBUG_VAL: i32 = 260;
const FILES0_FROM_VAL: i32 = 261;
const TIME_VAL: i32 = 262;
const TIME_STYLE_VAL: i32 = 263;

const SPECS: [OptSpec<'static>; 28] = [
    OptSpec { long: "null", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "apparent-size", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "block-size", short: Some(b'B'), arg_kind: OptArgKind::Required, val: b'B' as i32 },
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "total", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "-debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "dereference-args", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
    OptSpec { long: "max-depth", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "files0-from", short: None, arg_kind: OptArgKind::Required, val: FILES0_FROM_VAL },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "human-readable", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "inodes", short: None, arg_kind: OptArgKind::None, val: INODES_VAL },
    OptSpec { long: "", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "dereference", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "count-links", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "no-dereference", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "separate-dirs", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "si", short: None, arg_kind: OptArgKind::None, val: SI_VAL },
    OptSpec { long: "summarize", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "threshold", short: None, arg_kind: OptArgKind::Required, val: THRESHOLD_VAL },
    OptSpec { long: "", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "time", short: None, arg_kind: OptArgKind::Optional, val: TIME_VAL },
    OptSpec { long: "time-style", short: None, arg_kind: OptArgKind::Required, val: TIME_STYLE_VAL },
    OptSpec { long: "exclude-from", short: Some(b'X'), arg_kind: OptArgKind::Required, val: b'X' as i32 },
    OptSpec { long: "exclude", short: None, arg_kind: OptArgKind::Required, val: EXCLUDE_VAL },
    OptSpec { long: "one-file-system", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [FILE]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... --files0-from=F\n",
            "Summarize device usage of the set of FILEs, recursively for directories.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -0, --null\n",
            "         end each output line with NUL, not newline\n",
            "  -a, --all\n",
            "         write counts for all files, not just directories\n",
            "  -A, --apparent-size\n",
            "         print apparent sizes rather than device usage;\n",
            "         although the apparent size is usually smaller, it may be\n",
            "         larger due to holes in ('sparse') files,\n",
            "         internal fragmentation, indirect blocks, etc.\n",
            "  -B, --block-size=SIZE\n",
            "         scale sizes by SIZE before printing them; See SIZE format below;\n",
            "         E.g., '-BM' prints sizes in units of 1,048,576 bytes\n",
            "  -b, --bytes\n",
            "         equivalent to '--apparent-size --block-size=1'\n",
            "  -c, --total\n",
            "         produce a grand total\n",
            "  -D, --dereference-args\n",
            "         dereference only symlinks that are listed on the command line\n",
            "  -d, --max-depth=N\n",
            "         print the total for a directory (or file, with --all)\n",
            "         only if it is N or fewer levels below the command\n",
            "         line argument;  --max-depth=0 is the same as --summarize\n",
            "      --files0-from=F\n",
            "         summarize device usage of the NUL-terminated file names\n",
            "         specified in file F;  if F is -, read names from standard input\n",
            "  -H\n",
            "         equivalent to --dereference-args (-D)\n",
            "  -h, --human-readable\n",
            "         print sizes in human readable format (e.g., 1K 234M 2G)\n",
            "      --inodes\n",
            "         list inode usage information instead of block usage\n",
            "  -k\n",
            "         like --block-size=1K\n",
            "  -L, --dereference\n",
            "         dereference all symbolic links\n",
            "  -l, --count-links\n",
            "         count sizes many times if hard linked\n",
            "  -m\n",
            "         like --block-size=1M\n",
            "  -P, --no-dereference\n",
            "         don't follow any symbolic links (this is the default)\n",
            "  -S, --separate-dirs\n",
            "         for directories do not include size of subdirectories\n",
            "      --si\n",
            "         like -h, but use powers of 1000 not 1024\n",
            "  -s, --summarize\n",
            "         display only a total for each argument\n",
            "  -t, --threshold=SIZE\n",
            "         exclude entries smaller than SIZE if positive,\n",
            "         or entries greater than SIZE if negative\n",
            "      --time\n",
            "         show time of the last modification of any file in the directory,\n",
            "         or any of its subdirectories\n",
            "      --time=WORD\n",
            "         show time as WORD instead of modification time:\n",
            "         atime, access, use, ctime or status\n",
            "      --time-style=STYLE\n",
            "         time/date format with --time; see TIME_STYLE below\n",
            "  -X, --exclude-from=FILE\n",
            "         exclude files that match any pattern in FILE\n",
            "      --exclude=PATTERN\n",
            "         exclude files that match PATTERN\n",
            "  -x, --one-file-system\n",
            "         skip directories on different file systems\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nDisplay values are in units of the first available SIZE from --block-size,\n",
            "and the DU_BLOCK_SIZE, BLOCK_SIZE and BLOCKSIZE environment variables.\n",
            "Otherwise, units default to 1024 bytes (or 512 if POSIXLY_CORRECT is set).\n\n",
            "The SIZE argument is an integer and optional unit (example: 10K is 10*1024).\n",
            "Units are K,M,G,T,P,E,Z,Y,R,Q (powers of 1024) or KB,MB,... (powers of 1000).\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n\n",
            "The --time-style STYLE argument can be full-iso, long-iso, iso, or +FORMAT.\n",
            "FORMAT is interpreted like in date(1).\n",
            "Also the TIME_STYLE environment variable sets the default style to use.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "du");
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimeType {
    Mtime,
    Ctime,
    Atime,
}

#[derive(Clone, Copy)]
enum Threshold {
    Min(u128),
    Max(u128),
}

const TIME_ENTRIES: [(&[u8], TimeType); 5] = [
    (b"atime", TimeType::Atime),
    (b"access", TimeType::Atime),
    (b"use", TimeType::Atime),
    (b"ctime", TimeType::Ctime),
    (b"status", TimeType::Ctime),
];

const TIME_STYLE_ENTRIES: [(&[u8], &[u8]); 3] = [
    (b"full-iso", b"%Y-%m-%d %H:%M:%S.%N %z"),
    (b"long-iso", b"%Y-%m-%d %H:%M"),
    (b"iso", b"%Y-%m-%d"),
];

struct DuCfg {
    all_files: bool,
    apparent_size: bool,
    inodes_mode: bool,
    count_links: bool,
    hash_all: bool,
    separate_dirs: bool,
    one_fs: bool,
    deref_all: bool,
    deref_args: bool,
    max_depth: Option<usize>,
    block_size: u64,
    human_1024: bool,
    human_1000: bool,
    group_digits: bool,
    unit_suffix: Vec<u8>,
    thousands_sep: Vec<u8>,
    excludes: Vec<Vec<u8>>,
    threshold: Option<Threshold>,
    time_type: TimeType,
    time_fmt: Option<Vec<u8>>,
    tz_rule: TzRule,
    eol: u8,
    qstyle: Option<QuotingStyle>,
}

fn max_time(a: Option<(i64, i64)>, b: Option<(i64, i64)>) -> Option<(i64, i64)> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(ta), Some(tb)) => Some(if tb > ta { tb } else { ta }),
    }
}

fn parse_threshold(raw: &[u8]) -> Result<Threshold, ()> {
    if raw.is_empty() {
        return Err(());
    }
    let trimmed = raw.trim_ascii_start();
    if let Some(after_minus) = trimmed.strip_prefix(b"-") {
        if after_minus.is_empty() || after_minus.starts_with(b"+") || after_minus.starts_with(b"-") {
            return Err(());
        }
        let v = parse_unsigned_with_suffix(after_minus, b"kKmMGTPEZYRQ", false).map_err(|_| ())?;
        if v == 0 || v > (i64::MAX as u128) + 1 {
            return Err(());
        }
        Ok(Threshold::Max(v))
    } else {
        let v = parse_unsigned_with_suffix(trimmed, b"kKmMGTPEZYRQ", false).map_err(|_| ())?;
        if v > i64::MAX as u128 {
            return Err(());
        }
        Ok(Threshold::Min(v))
    }
}

fn is_excluded(path: &[u8], patterns: &[Vec<u8>]) -> bool {
    let base = base_name(path);
    patterns
        .iter()
        .any(|pat| fnmatch_noflags(pat, path) || fnmatch_noflags(pat, base))
}

fn locale_thousands_sep_bytes(sys: &dyn Sys) -> Vec<u8> {
    let raw = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_NUMERIC").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()));
    let Some(raw) = raw else {
        return Vec::new();
    };
    if raw == b"C" || raw == b"POSIX" || raw.starts_with(b"C.") {
        return Vec::new();
    }
    if raw.starts_with(b"tr_") {
        return b".".to_vec();
    }
    if raw.starts_with(b"fr_") {
        if raw.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf-8"))
            || raw.windows(4).any(|w| w.eq_ignore_ascii_case(b"utf8"))
        {
            return vec![0xe2, 0x80, 0xaf];
        }
        return vec![0xa0];
    }
    if raw.starts_with(b"en_") || raw.starts_with(b"ja_") {
        return b",".to_vec();
    }
    Vec::new()
}

fn apply_block_spec(raw: &[u8], cfg: &mut DuCfg) -> Result<(), ()> {
    const BLOCK_ARGS: [(&[u8], bool); 2] = [(b"human-readable", true), (b"si", false)];
    let mut spec = raw;
    let mut group = false;
    while let Some(after) = spec.strip_prefix(b"'") {
        group = true;
        spec = after;
    }
    if spec.is_empty() {
        return Err(());
    }
    if let Ok(is_1024) = argmatch(spec, &BLOCK_ARGS) {
        cfg.block_size = 1;
        cfg.human_1024 = is_1024;
        cfg.human_1000 = !is_1024;
        cfg.group_digits = group;
        cfg.unit_suffix.clear();
        return Ok(());
    }
    let val = parse_unsigned_with_radix_and_suffix(
        spec,
        0,
        b"eEgGkKmMpPtTyYzZrRqQ",
        true,
        true,
    )
    .map_err(|_| ())?;
    if val == 0 || val > u64::MAX as u128 {
        return Err(());
    }
    let block_size = val as u64;
    let mut suffix = Vec::new();
    let has_digit = spec.iter().any(|b| b.is_ascii_digit());
    if !has_digit {
        let has_b = spec.ends_with(b"B");
        let base_1024 = !has_b || spec.ends_with(b"iB");
        let base: u64 = if base_1024 { 1024 } else { 1000 };
        let letters = b" KMGTPEZYRQ";
        let mut power = 1u64;
        let mut exp = 0usize;
        while power < block_size && exp + 1 < letters.len() {
            exp += 1;
            power = power.saturating_mul(base);
        }
        if exp > 0 {
            let ch = if !base_1024 && exp == 1 {
                b'k'
            } else {
                letters[exp]
            };
            suffix.push(ch);
        }
        if has_b {
            if base_1024 && exp > 0 {
                suffix.push(b'i');
            }
            suffix.push(b'B');
        }
    }
    cfg.block_size = block_size;
    cfg.human_1024 = false;
    cfg.human_1000 = false;
    cfg.group_digits = group;
    cfg.unit_suffix = suffix;
    Ok(())
}

fn push_grouped_digits(out: &mut Vec<u8>, digits: &[u8], sep: &[u8]) {
    if sep.is_empty() || digits.len() <= 3 {
        out.extend_from_slice(digits);
        return;
    }
    let first = digits.len() % 3;
    let mut idx = if first == 0 { 3 } else { first };
    out.extend_from_slice(&digits[..idx]);
    while idx < digits.len() {
        out.extend_from_slice(sep);
        out.extend_from_slice(&digits[idx..idx + 3]);
        idx += 3;
    }
}

fn format_size(bytes_or_count: u128, cfg: &DuCfg) -> Vec<u8> {
    if cfg.human_1024 || cfg.human_1000 {
        let base: u128 = if cfg.human_1000 { 1000 } else { 1024 };
        let suffixes = if cfg.human_1000 { b" kMGTPEZYRQ" } else { b" KMGTPEZYRQ" };
        let mut idx = 0usize;
        let mut div = 1u128;
        while bytes_or_count / div >= base && idx + 1 < suffixes.len() {
            div *= base;
            idx += 1;
        }
        if idx == 0 {
            let s = format!("{bytes_or_count}");
            if cfg.group_digits && !cfg.thousands_sep.is_empty() {
                let mut out = Vec::new();
                push_grouped_digits(&mut out, s.as_bytes(), &cfg.thousands_sep);
                return out;
            }
            return s.into_bytes();
        }
        let tenths = (bytes_or_count * 10).div_ceil(div);
        if tenths < 100 {
            return format!("{}.{}{}", tenths / 10, tenths % 10, char::from(suffixes[idx])).into_bytes();
        }
        let rounded = tenths.div_ceil(10);
        let s = format!("{rounded}");
        let mut out = Vec::new();
        if cfg.group_digits && !cfg.thousands_sep.is_empty() {
            push_grouped_digits(&mut out, s.as_bytes(), &cfg.thousands_sep);
        } else {
            out.extend_from_slice(s.as_bytes());
        }
        out.push(suffixes[idx]);
        return out;
    }
    let u = u128::from(cfg.block_size.max(1));
    let val = bytes_or_count.div_ceil(u);
    let s = format!("{val}");
    let mut out = Vec::new();
    if cfg.group_digits && !cfg.thousands_sep.is_empty() {
        push_grouped_digits(&mut out, s.as_bytes(), &cfg.thousands_sep);
    } else {
        out.extend_from_slice(s.as_bytes());
    }
    out.extend_from_slice(&cfg.unit_suffix);
    out
}

#[allow(clippy::too_many_arguments)]
fn append_du_entry(
    out: &mut Vec<u8>,
    size_val: u128,
    tmax: Option<(i64, i64)>,
    label: &[u8],
    cfg: &DuCfg,
    locale: LocaleKind,
    write_err: &mut Option<i32>,
    program_name: &[u8],
    sys: &mut dyn Sys,
) {
    out.extend_from_slice(&format_size(size_val, cfg));
    if let Some(ref tfmt) = cfg.time_fmt {
        out.push(b'\t');
        let (sec, nsec) = tmax.unwrap_or((0, 0));
        out.extend_from_slice(&crate::date::format_date_with_tz_rule(
            sec,
            nsec.clamp(0, 999_999_999),
            tfmt,
            &cfg.tz_rule,
        ));
    }
    out.push(b'\t');
    if let Some(qs) = cfg.qstyle {
        out.extend_from_slice(&quote_with_style(label, qs, locale));
    } else {
        out.extend_from_slice(label);
    }
    out.push(cfg.eol);
    if out.len() >= 4096 {
        if let Err(code) = write_stdout_checked(sys, program_name, out, 1) {
            *write_err = Some(code);
        }
        out.clear();
    }
}

fn unescape_mount_field(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 3 < raw.len()
            && raw[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            let v = ((raw[i + 1] - b'0') << 6) | ((raw[i + 2] - b'0') << 3) | (raw[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn load_mount_dev_inos(sys: &mut dyn Sys) -> BTreeSet<(u64, u64)> {
    let mut out = BTreeSet::new();
    let mut targets: Vec<Vec<u8>> = Vec::new();
    if let Ok(data) = sys.read_file(b"/proc/self/mountinfo") {
        for line in data.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
            if fields.len() >= 10 {
                targets.push(unescape_mount_field(fields[4]));
            }
        }
    } else if let Ok(data) = sys.read_file(b"/proc/mounts").or_else(|_| sys.read_file(b"/etc/mtab")) {
        for line in data.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
            if fields.len() >= 2 {
                targets.push(unescape_mount_field(fields[1]));
            }
        }
    }
    for t in targets {
        if let Ok(mst) = sys.stat(&t, true) {
            out.insert((mst.dev, mst.ino));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn walk_du(
    local_path: &[u8],
    display_path: &[u8],
    depth: usize,
    root_dev: Option<u64>,
    parent_dev_ino: Option<(u64, u64)>,
    orig_cwd_fd: Option<i32>,
    cfg: &DuCfg,
    seen: &mut BTreeSet<(u64, u64)>,
    ancestors: &mut Vec<(u64, u64)>,
    mnt_dev_inos: &mut Option<BTreeSet<(u64, u64)>>,
    abort_fts: &mut bool,
    out: &mut Vec<u8>,
    write_err: &mut Option<i32>,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> (u128, Option<(i64, i64)>, bool, bool) {
    if write_err.is_some() || *abort_fts {
        return (0, None, false, false);
    }
    if is_excluded(display_path, &cfg.excludes) {
        return (0, None, false, true);
    }
    let follow = cfg.deref_all || (depth == 0 && cfg.deref_args);
    let st = match sys.stat(local_path, follow) {
        Ok(s) => s,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot access "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return (0, None, false, false);
        }
    };
    let effective_root_dev = root_dev.or(Some(st.dev));
    if cfg.one_fs && depth > 0 && Some(st.dev) != effective_root_dev {
        return (0, None, false, true);
    }

    let is_dir = (st.mode & 0o170000) == 0o040000;
    if is_dir {
        if let Some(cycle_idx) = ancestors.iter().rposition(|&di| di == (st.dev, st.ino)) {
            if !cfg.deref_all {
                let mnts = mnt_dev_inos.get_or_insert_with(|| load_mount_dev_inos(sys));
                let is_bind_cycle = mnts.contains(&(st.dev, st.ino))
                    || ancestors[cycle_idx + 1..].iter().any(|di| mnts.contains(di));
                if !is_bind_cycle {
                    let mut msg = Vec::from(&b"WARNING: Circular directory structure.\nThis almost certainly means that you have a corrupted file system.\nNOTIFY YOUR SYSTEM MANAGER.\nThe following directory is part of the cycle:\n  "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return (0, None, true, false);
                }
            }
            return (0, None, true, true);
        }
        ancestors.push((st.dev, st.ino));
    }
    if !cfg.count_links && (cfg.hash_all || !is_dir) && !seen.insert((st.dev, st.ino)) {
        if is_dir {
            ancestors.pop();
        }
        return (0, None, is_dir, true);
    }

    let self_units: u128 = if cfg.inodes_mode {
        1
    } else if cfg.apparent_size {
        if is_dir {
            0
        } else {
            u128::try_from(st.size).unwrap_or(0)
        }
    } else {
        u128::try_from(st.blocks_512).unwrap_or(0) * 512
    };
    let self_time = match cfg.time_type {
        TimeType::Mtime => (st.mtime_sec, st.mtime_nsec),
        TimeType::Atime => (st.atime_sec, st.atime_nsec),
        TimeType::Ctime => (st.ctime_sec, st.ctime_nsec),
    };

    let mut direct_files_sum = 0u128;
    let mut all_sub_sum = 0u128;
    let mut all_tmax = Some(self_time);
    let mut direct_nondir_tmax = Some(self_time);
    let mut ok = true;

    let use_chdir = orig_cwd_fd.is_some()
        && !cfg.deref_all
        && (depth > 0 || !cfg.deref_args || sys.lstat_kind(local_path) == Ok(FileKind::Dir));

    if is_dir {
        let mut entered = false;
        let read_res = if use_chdir {
            let chdir_res = if local_path == b"." {
                Ok(())
            } else {
                sys.chdir(local_path)
            };
            match chdir_res {
                Ok(()) => {
                    entered = local_path != b".";
                    sys.read_dir(b".")
                }
                Err(errno) => Err(errno),
            }
        } else {
            sys.read_dir(local_path)
        };
        match read_res {
            Ok(mut entries) => {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, _) in entries {
                    if *abort_fts || write_err.is_some() {
                        break;
                    }
                    let mut child_display = display_path.to_vec();
                    if !child_display.ends_with(b"/") {
                        child_display.push(b'/');
                    }
                    child_display.extend_from_slice(&name);
                    let child_local = if use_chdir {
                        name
                    } else {
                        let mut p = local_path.to_vec();
                        if !p.ends_with(b"/") {
                            p.push(b'/');
                        }
                        p.extend_from_slice(&name);
                        p
                    };
                    let (csize, ctmax, c_is_dir, cok) = walk_du(
                        &child_local,
                        &child_display,
                        depth + 1,
                        effective_root_dev,
                        if use_chdir { Some((st.dev, st.ino)) } else { None },
                        orig_cwd_fd,
                        cfg,
                        seen,
                        ancestors,
                        mnt_dev_inos,
                        abort_fts,
                        out,
                        write_err,
                        program_name,
                        locale,
                        sys,
                    );
                    all_sub_sum += csize;
                    all_tmax = max_time(all_tmax, ctmax);
                    if !c_is_dir {
                        direct_files_sum += csize;
                        direct_nondir_tmax = max_time(direct_nondir_tmax, ctmax);
                    }
                    if !cok {
                        ok = false;
                    }
                    if write_err.is_some() || *abort_fts {
                        break;
                    }
                }
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot read directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
        if entered {
            if *abort_fts {
                if let Some(root_fd) = orig_cwd_fd {
                    let _ = sys.fchdir_fd(root_fd);
                }
            } else if depth == 0 {
                if let Some(root_fd) = orig_cwd_fd {
                    let _ = sys.fchdir_fd(root_fd);
                }
            } else if let Some(exp_parent) = parent_dev_ino {
                let dotdot_ok = match sys.stat(b"..", false) {
                    Ok(p_st) => (p_st.dev, p_st.ino) == exp_parent,
                    Err(_) => false,
                };
                if !dotdot_ok {
                    let mut msg = Vec::from(&b"fts_read failed: "[..]);
                    msg.extend_from_slice(&quote_shell_escape(display_path, locale));
                    emit_stderr(sys, &format_error(program_name, Some(2), &msg));
                    if let Some(root_fd) = orig_cwd_fd {
                        let _ = sys.fchdir_fd(root_fd);
                    }
                    *abort_fts = true;
                    ancestors.pop();
                    return (0, all_tmax, true, false);
                }
                let _ = sys.chdir(b"..");
            }
        }
        ancestors.pop();
    }

    if *abort_fts {
        return (0, all_tmax, is_dir, false);
    }

    let total = self_units + if cfg.separate_dirs { direct_files_sum } else { all_sub_sum };
    let print_tmax = if cfg.separate_dirs {
        direct_nondir_tmax
    } else {
        all_tmax
    };
    let show = (is_dir || cfg.all_files || depth == 0)
        && cfg.max_depth.is_none_or(|md| depth <= md);
    let passes_threshold = match cfg.threshold {
        None => true,
        Some(Threshold::Min(min)) => total >= min,
        Some(Threshold::Max(max)) => total <= max,
    };
    if show && passes_threshold && write_err.is_none() {
        append_du_entry(
            out,
            total,
            print_tmax,
            display_path,
            cfg,
            locale,
            write_err,
            program_name,
            sys,
        );
    }

    (self_units + all_sub_sum, all_tmax, is_dir, ok)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posix_env = is_posixly_correct(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        posix_env,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut cfg = DuCfg {
        all_files: false,
        apparent_size: false,
        inodes_mode: false,
        count_links: false,
        hash_all: false,
        separate_dirs: false,
        one_fs: false,
        deref_all: false,
        deref_args: false,
        max_depth: None,
        block_size: if posix_env { 512 } else { 1024 },
        human_1024: false,
        human_1000: false,
        group_digits: false,
        unit_suffix: Vec::new(),
        thousands_sep: locale_thousands_sep_bytes(sys),
        excludes: Vec::new(),
        threshold: None,
        time_type: TimeType::Mtime,
        time_fmt: None,
        tz_rule: TzRule::utc(),
        eol: b'\n',
        qstyle: None,
    };
    let mut explicit_block_spec = false;
    let mut show_total = false;
    let mut files_from: Option<&[u8]> = None;
    let mut show_time = false;
    let mut time_style_arg: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version_authors(
                    "du",
                    &[
                        Author { ascii: "Torbjorn Granlund", utf8: "Torbjörn Granlund" },
                        Author { ascii: "David MacKenzie", utf8: "David MacKenzie" },
                        Author { ascii: "Paul Eggert", utf8: "Paul Eggert" },
                        Author { ascii: "Jim Meyering", utf8: "Jim Meyering" },
                    ],
                    locale,
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                DEBUG_VAL => {}
                x if x == b'0' as i32 => cfg.eol = 0,
                x if x == b'a' as i32 => cfg.all_files = true,
                x if x == b'A' as i32 => cfg.apparent_size = true,
                x if x == b'b' as i32 => {
                    cfg.apparent_size = true;
                    cfg.block_size = 1;
                    cfg.human_1024 = false;
                    cfg.human_1000 = false;
                    cfg.group_digits = false;
                    cfg.unit_suffix.clear();
                    explicit_block_spec = true;
                }
                x if x == b'B' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if apply_block_spec(raw, &mut cfg).is_err() {
                        let mut msg = Vec::from(&b"invalid --block-size argument "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                    explicit_block_spec = true;
                }
                x if x == b'c' as i32 => show_total = true,
                x if x == b'D' as i32 || x == b'H' as i32 => cfg.deref_args = true,
                x if x == b'L' as i32 => cfg.deref_all = true,
                x if x == b'P' as i32 => {
                    cfg.deref_all = false;
                    cfg.deref_args = false;
                }
                x if x == b'd' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let mut n = 0usize;
                    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
                        let mut msg = Vec::from(&b"invalid maximum depth "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        let mut err = format_error(program_name, None, &msg);
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    for &b in raw {
                        n = n.saturating_mul(10).saturating_add(usize::from(b - b'0'));
                    }
                    cfg.max_depth = Some(n);
                }
                FILES0_FROM_VAL => files_from = arg,
                x if x == b's' as i32 => cfg.max_depth = Some(0),
                x if x == b'h' as i32 => {
                    cfg.human_1024 = true;
                    cfg.human_1000 = false;
                    cfg.group_digits = false;
                    cfg.unit_suffix.clear();
                    explicit_block_spec = true;
                }
                SI_VAL => {
                    cfg.human_1000 = true;
                    cfg.human_1024 = false;
                    cfg.group_digits = false;
                    cfg.unit_suffix.clear();
                    explicit_block_spec = true;
                }
                INODES_VAL => cfg.inodes_mode = true,
                x if x == b'k' as i32 => {
                    cfg.block_size = 1024;
                    cfg.human_1024 = false;
                    cfg.human_1000 = false;
                    cfg.group_digits = false;
                    cfg.unit_suffix.clear();
                    explicit_block_spec = true;
                }
                x if x == b'm' as i32 => {
                    cfg.block_size = 1024 * 1024;
                    cfg.human_1024 = false;
                    cfg.human_1000 = false;
                    cfg.group_digits = false;
                    cfg.unit_suffix.clear();
                    explicit_block_spec = true;
                }
                x if x == b'l' as i32 => cfg.count_links = true,
                x if x == b'S' as i32 => cfg.separate_dirs = true,
                v if v == THRESHOLD_VAL || v == b't' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if raw.trim_ascii_start().starts_with(b"-0") && raw.trim_ascii_start().len() == 2 {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"invalid --threshold argument '-0'"),
                        );
                        return 1;
                    }
                    match parse_threshold(raw) {
                        Ok(th) => cfg.threshold = Some(th),
                        Err(()) => {
                            let label = if v == b't' as i32 {
                                &b"invalid -t argument "[..]
                            } else {
                                &b"invalid --threshold argument "[..]
                            };
                            let mut msg = Vec::from(label);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                TIME_VAL => {
                    show_time = true;
                    if let Some(raw) = arg {
                        match argmatch(raw, &TIME_ENTRIES) {
                            Ok(tt) => cfg.time_type = tt,
                            Err(err) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(
                                        program_name,
                                        b"--time",
                                        raw,
                                        &TIME_ENTRIES,
                                        err,
                                        locale,
                                    ),
                                );
                                return 1;
                            }
                        }
                    } else {
                        cfg.time_type = TimeType::Mtime;
                    }
                }
                TIME_STYLE_VAL => time_style_arg = arg,
                x if x == b'X' as i32 => {
                    let file = arg.unwrap_or_default();
                    match read_input_or_stdin(file, sys) {
                        Ok(data) => {
                            for line in data.split(|&b| b == b'\n') {
                                let mut pat = line;
                                while pat.last().is_some_and(|b| b.is_ascii_whitespace()) {
                                    pat = &pat[..pat.len() - 1];
                                }
                                if !pat.is_empty() {
                                    cfg.excludes.push(pat.to_vec());
                                }
                            }
                        }
                        Err(errno) => {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    Some(errno),
                                    &quote_shell_escape(file, locale),
                                ),
                            );
                            return 1;
                        }
                    }
                }
                x if x == b'x' as i32 => cfg.one_fs = true,
                EXCLUDE_VAL => {
                    if let Some(p) = arg {
                        cfg.excludes.push(p.to_vec());
                    }
                }
                _ => {}
            },
        }
    }

    if show_time {
        cfg.tz_rule = crate::date::load_current_tz(sys);
        let env_style;
        let from_env = time_style_arg.is_none();
        let raw_style: &[u8] = if let Some(s) = time_style_arg {
            s
        } else {
            env_style = sys.env_var(b"TIME_STYLE");
            match env_style.as_deref() {
                None | Some(b"locale") => b"long-iso",
                Some(s) => s,
            }
        };
        if let Some(after_plus) = raw_style.strip_prefix(b"+") {
            let fmt = after_plus.split(|&b| b == b'\n').next().unwrap_or(b"");
            cfg.time_fmt = Some(fmt.to_vec());
        } else {
            let mut candidate = raw_style;
            if from_env {
                while let Some(rest) = candidate.strip_prefix(b"posix-") {
                    candidate = rest;
                }
            }
            match argmatch(candidate, &TIME_STYLE_ENTRIES) {
                Ok(fmt) => cfg.time_fmt = Some(fmt.to_vec()),
                Err(err) => {
                    emit_stderr(
                        sys,
                        &format_argmatch_error(
                            program_name,
                            b"--time-style",
                            candidate,
                            &TIME_STYLE_ENTRIES,
                            err,
                            locale,
                        ),
                    );
                    return 1;
                }
            }
        }
    }

    if !explicit_block_spec {
        if let Some(env_bs) = sys
            .env_var(b"DU_BLOCK_SIZE")
            .or_else(|| sys.env_var(b"BLOCK_SIZE"))
            .or_else(|| sys.env_var(b"BLOCKSIZE"))
        {
            let _ = apply_block_spec(&env_bs, &mut cfg);
        }
    }

    if cfg.inodes_mode {
        if cfg.apparent_size {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"warning: options --apparent-size and -b are ineffective with --inodes",
                ),
            );
        }
        cfg.block_size = 1;
        cfg.unit_suffix.clear();
    }

    cfg.qstyle = resolve_quoting_style(program_name, locale, sys, cfg.eol == 0, false);

    let orig_cwd_fd = sys.open_dir_readonly(b".").ok();
    let mut seen: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut ancestors: Vec<(u64, u64)> = Vec::new();
    let mut mnt_dev_inos: Option<BTreeSet<(u64, u64)>> = None;
    let mut abort_fts = false;
    let mut out = Vec::new();
    let mut write_err: Option<i32> = None;
    let mut grand_total = 0u128;
    let mut grand_tmax: Option<(i64, i64)> = None;
    let mut ok = true;

    let close_orig_cwd = |sys: &mut dyn Sys| {
        if let Some(fd) = orig_cwd_fd {
            let _ = sys.fchdir_fd(fd);
            let _ = sys.close_fd(fd);
        }
    };

    if let Some(ff) = files_from {
        if !parsed.operands.is_empty() {
            let mut msg = Vec::from(&b"extra operand "[..]);
            msg.extend_from_slice(&quote_locale(parsed.operands[0], locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            let mut note = Vec::from(&b"file operands cannot be combined with --files0-from\n"[..]);
            append_try_help(&mut note, program_name);
            emit_stderr(sys, &note);
            close_orig_cwd(sys);
            return 1;
        }
        let mut reader = match InputReader::open(ff, sys) {
            Ok(r) => r,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(ff, locale));
                msg.extend_from_slice(b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                close_orig_cwd(sys);
                return 1;
            }
        };
        cfg.hash_all = true;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut idx = 0usize;
        let process_item = |item: &[u8],
                                item_idx: usize,
                                ok: &mut bool,
                                grand_total: &mut u128,
                                grand_tmax: &mut Option<(i64, i64)>,
                                write_err: &mut Option<i32>,
                                out: &mut Vec<u8>,
                                seen: &mut BTreeSet<(u64, u64)>,
                                ancestors: &mut Vec<(u64, u64)>,
                                mnt_dev_inos: &mut Option<BTreeSet<(u64, u64)>>,
                                abort_fts: &mut bool,
                                sys: &mut dyn Sys| {
            if *abort_fts {
                return;
            }
            if ff == b"-" && item == b"-" {
                let mut msg = Vec::from(&b"when reading file names from standard input, no file name of "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(item, locale));
                msg.extend_from_slice(b" allowed");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                *ok = false;
                return;
            }
            if item.is_empty() {
                let mut msg = quote_shell_escape(ff, locale);
                msg.extend_from_slice(
                    format!(":{}: invalid zero-length file name", item_idx + 1).as_bytes(),
                );
                emit_stderr(sys, &format_error(program_name, None, &msg));
                *ok = false;
                return;
            }
            let (sz, tmax, _, t_ok) = walk_du(
                item,
                item,
                0,
                None,
                None,
                orig_cwd_fd,
                &cfg,
                seen,
                ancestors,
                mnt_dev_inos,
                abort_fts,
                out,
                write_err,
                program_name,
                locale,
                sys,
            );
            *grand_total += sz;
            *grand_tmax = max_time(*grand_tmax, tmax);
            if !t_ok {
                *ok = false;
            }
        };
        loop {
            while let Some(nul) = buf.iter().position(|&b| b == 0) {
                let item = buf[..nul].to_vec();
                buf.drain(..=nul);
                process_item(
                    &item,
                    idx,
                    &mut ok,
                    &mut grand_total,
                    &mut grand_tmax,
                    &mut write_err,
                    &mut out,
                    &mut seen,
                    &mut ancestors,
                    &mut mnt_dev_inos,
                    &mut abort_fts,
                    sys,
                );
                idx += 1;
                if let Some(code) = write_err {
                    reader.close(sys);
                    close_orig_cwd(sys);
                    return code;
                }
            }
            match reader.read_chunk(&mut chunk, sys) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(errno) => {
                    let mut msg = quote_shell_escape(ff, locale);
                    msg.extend_from_slice(b": read error");
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    buf.clear();
                    break;
                }
            }
        }
        if !buf.is_empty() {
            process_item(
                &buf,
                idx,
                &mut ok,
                &mut grand_total,
                &mut grand_tmax,
                &mut write_err,
                &mut out,
                &mut seen,
                &mut ancestors,
                &mut mnt_dev_inos,
                &mut abort_fts,
                sys,
            );
        }
        reader.close(sys);
        if let Some(code) = write_err {
            close_orig_cwd(sys);
            return code;
        }
    } else {
        let mut targets: Vec<Vec<u8>> = Vec::new();
        if parsed.operands.is_empty() {
            cfg.hash_all = cfg.deref_all;
            targets.push(b".".to_vec());
        } else {
            cfg.hash_all = parsed.operands.len() > 1 || cfg.deref_all;
            for &op in &parsed.operands {
                if op.is_empty() {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid zero-length file name"));
                    ok = false;
                    continue;
                }
                targets.push(op.to_vec());
            }
        }
        for target in &targets {
            if abort_fts {
                break;
            }
            let (sz, tmax, _, t_ok) = walk_du(
                target,
                target,
                0,
                None,
                None,
                orig_cwd_fd,
                &cfg,
                &mut seen,
                &mut ancestors,
                &mut mnt_dev_inos,
                &mut abort_fts,
                &mut out,
                &mut write_err,
                program_name,
                locale,
                sys,
            );
            grand_total += sz;
            grand_tmax = max_time(grand_tmax, tmax);
            if !t_ok {
                ok = false;
            }
            if let Some(code) = write_err {
                close_orig_cwd(sys);
                return code;
            }
        }
    }

    if show_total {
        append_du_entry(
            &mut out,
            grand_total,
            grand_tmax,
            b"total",
            &cfg,
            locale,
            &mut write_err,
            program_name,
            sys,
        );
        if let Some(code) = write_err {
            close_orig_cwd(sys);
            return code;
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            close_orig_cwd(sys);
            return code;
        }
    }
    close_orig_cwd(sys);
    i32::from(!ok)
}
