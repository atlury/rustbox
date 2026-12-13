// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{Author, append_try_help, format_error, format_version_authors};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::base_name;
use rustbox_core::quote::{
    QuotingStyle, quote_locale, quote_shell_escape, quote_shell_escape_always, quote_with_style,
};
use rustbox_core::size::{
    RoundedUnit, autoscaled_size, grouped_decimal, parse_unsigned_with_radix_and_suffix,
    parse_unsigned_with_suffix,
};
use rustbox_core::tz_datetime::TzRule;
use rustbox_sys::primitives::{Listing, Sys};

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, resolve_quoting_style, write_stdout_checked,
};

const SI_VAL: i32 = 256;
const EXCLUDE_VAL: i32 = 257;
const INODES_VAL: i32 = 258;
const THRESHOLD_VAL: i32 = 259;
const FILES0_FROM_VAL: i32 = 261;
const TIME_VAL: i32 = 262;
const TIME_STYLE_VAL: i32 = 263;

const SPECS: [OptSpec<'static>; 27] = [
    OptSpec::flag("null", b'0'),
    OptSpec::flag("all", b'a'),
    OptSpec::flag("apparent-size", b'A'),
    OptSpec::req("block-size", b'B'),
    OptSpec::flag("bytes", b'b'),
    OptSpec::flag("total", b'c'),
    OptSpec::flag("dereference-args", b'D'),
    OptSpec::req("max-depth", b'd'),
    OptSpec::long_req("files0-from", FILES0_FROM_VAL),
    OptSpec::short_flag(b'H'),
    OptSpec::flag("human-readable", b'h'),
    OptSpec::long_flag("inodes", INODES_VAL),
    OptSpec::short_flag(b'k'),
    OptSpec::flag("dereference", b'L'),
    OptSpec::flag("count-links", b'l'),
    OptSpec::short_flag(b'm'),
    OptSpec::flag("no-dereference", b'P'),
    OptSpec::flag("separate-dirs", b'S'),
    OptSpec::long_flag("si", SI_VAL),
    OptSpec::flag("summarize", b's'),
    OptSpec::long_req("threshold", THRESHOLD_VAL),
    OptSpec::short_req(b't'),
    OptSpec::long_opt("time", TIME_VAL),
    OptSpec::long_req("time-style", TIME_STYLE_VAL),
    OptSpec::req("exclude-from", b'X'),
    OptSpec::long_req("exclude", EXCLUDE_VAL),
    OptSpec::flag("one-file-system", b'x'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
            " [OPTION]... [FILE]...\n",
            "  or:  @PROG@ [OPTION]... --files0-from=F\n",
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
        concat!(
            "\n",
            "Display values are in units of the first available SIZE from --block-size,\n",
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
        "du",
    )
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
        if after_minus.is_empty() || after_minus.starts_with(b"+") || after_minus.starts_with(b"-")
        {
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

fn locale_thousands_sep_bytes(sys: &Sys) -> Vec<u8> {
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
    let val = parse_unsigned_with_radix_and_suffix(spec, 0, b"eEgGkKmMpPtTyYzZrRqQ", true, true)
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

fn format_size(bytes_or_count: u128, cfg: &DuCfg) -> Vec<u8> {
    let separator = if cfg.group_digits {
        cfg.thousands_sep.as_slice()
    } else {
        b""
    };
    if cfg.human_1024 || cfg.human_1000 {
        return autoscaled_size(bytes_or_count, cfg.human_1000, RoundedUnit::Keep, separator);
    }
    let blocks = bytes_or_count.div_ceil(u128::from(cfg.block_size.max(1)));
    let mut out = grouped_decimal(blocks, separator);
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
    sys: &mut Sys,
) {
    out.extend_from_slice(&format_size(size_val, cfg));
    if let Some(ref tfmt) = cfg.time_fmt {
        out.push(b'\t');
        let (sec, nsec) = tmax.unwrap_or((0, 0));
        out.extend_from_slice(&super::date::format_date_with_tz_rule(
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

#[derive(Clone, Copy, Default)]
struct Total {
    size: u128,
    time: Option<(i64, i64)>,
}
impl Total {
    fn add(&mut self, other: Self) {
        self.size += other.size;
        self.time = max_time(self.time, other.time);
    }
}
struct Directory {
    id: (u64, u64),
    direct: Total,
    all: Total,
}
enum Visit {
    Entry(Vec<u8>),
    Leave(Vec<u8>),
}

fn measure(
    name: &[u8],
    cfg: &DuCfg,
    listing: &Listing,
    seen: &mut BTreeSet<(u64, u64)>,
    output: &mut Vec<u8>,
    program: &[u8],
    sys: &mut Sys,
) -> Result<(Total, bool), i32> {
    let locale = current_locale(sys);
    let mut work = vec![Visit::Entry(name.to_vec())];
    let mut dirs: Vec<Directory> = Vec::new();
    let mut active = BTreeSet::new();
    let mut ok = true;
    let mut root = Total::default();
    while let Some(job) = work.pop() {
        let (path, all, display, directory) = match job {
            Visit::Leave(path) => {
                let dir = dirs.pop().expect("each leave matches an entered directory");
                active.remove(&dir.id);
                (
                    path,
                    dir.all,
                    if cfg.separate_dirs {
                        dir.direct
                    } else {
                        dir.all
                    },
                    true,
                )
            }
            Visit::Entry(path) => {
                if is_excluded(&path, &cfg.excludes) {
                    continue;
                }
                let follow = cfg.deref_all || (dirs.is_empty() && cfg.deref_args);
                let st = match listing.stat(&path, follow) {
                    Ok(st) => st,
                    Err(e) => {
                        let mut msg = b"cannot access ".to_vec();
                        msg.extend(quote_shell_escape_always(&path, locale));
                        emit_stderr(sys, &format_error(program, Some(e), &msg));
                        ok = false;
                        continue;
                    }
                };
                let dev = rustbox_core::mode::linux_makedev(st.stx_dev_major, st.stx_dev_minor);
                let id = (dev, st.stx_ino);
                let kind = st.stx_mode & 0o170000;
                let directory = kind == 0o040000;
                if (cfg.one_fs && dirs.first().is_some_and(|root| root.id.0 != dev))
                    || (directory && active.contains(&id))
                    || (!cfg.count_links
                        && (cfg.hash_all || (!directory && st.stx_nlink > 1))
                        && !seen.insert(id))
                {
                    continue;
                }
                let stamp = match cfg.time_type {
                    TimeType::Atime => st.stx_atime,
                    TimeType::Ctime => st.stx_ctime,
                    TimeType::Mtime => st.stx_mtime,
                };
                let total = Total {
                    size: if cfg.inodes_mode {
                        1
                    } else if !cfg.apparent_size {
                        u128::from(st.stx_blocks) * 512
                    } else if matches!(kind, 0o100000 | 0o120000) {
                        u128::from(st.stx_size)
                    } else {
                        0
                    },
                    time: Some((stamp.tv_sec, i64::from(stamp.tv_nsec))),
                };
                if directory {
                    match listing.read_dir(&path, false) {
                        Ok(entries) => {
                            active.insert(id);
                            dirs.push(Directory {
                                id,
                                direct: total,
                                all: total,
                            });
                            let mut prefix = path.clone();
                            if !prefix.ends_with(b"/") {
                                prefix.push(b'/');
                            }
                            work.push(Visit::Leave(path));
                            for (name, _) in entries.into_iter().rev() {
                                let mut child = prefix.clone();
                                child.extend(name);
                                work.push(Visit::Entry(child));
                            }
                            continue;
                        }
                        Err(e) => {
                            let mut msg = b"cannot read directory ".to_vec();
                            msg.extend(quote_shell_escape_always(&path, locale));
                            emit_stderr(sys, &format_error(program, Some(e), &msg));
                            ok = false;
                        }
                    }
                }
                (path, total, total, directory)
            }
        };
        let depth = dirs.len();
        if let Some(parent) = dirs.last_mut() {
            parent.all.add(all);
            if !directory {
                parent.direct.add(all);
            }
        } else {
            root = all;
        }
        let threshold = match cfg.threshold {
            Some(Threshold::Min(n)) => display.size >= n,
            Some(Threshold::Max(n)) => display.size <= n,
            None => true,
        };
        if (directory || cfg.all_files || depth == 0)
            && cfg.max_depth.is_none_or(|d| depth <= d)
            && threshold
        {
            let mut err = None;
            append_du_entry(
                output,
                display.size,
                display.time,
                &path,
                cfg,
                locale,
                &mut err,
                program,
                sys,
            );
            if let Some(code) = err {
                return Err(code);
            }
        }
    }
    Ok((root, ok))
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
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
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            OptEvent::Version => {
                let text = format_version_authors(
                    "du",
                    &[
                        Author {
                            ascii: "Torbjorn Granlund",
                            utf8: "Torbjörn Granlund",
                        },
                        Author {
                            ascii: "David MacKenzie",
                            utf8: "David MacKenzie",
                        },
                        Author {
                            ascii: "Paul Eggert",
                            utf8: "Paul Eggert",
                        },
                        Author {
                            ascii: "Jim Meyering",
                            utf8: "Jim Meyering",
                        },
                    ],
                    locale,
                );
                return crate::common::emit_stdout_exit(sys, program_name, &text, 1);
            }
            OptEvent::Option { val, arg } => match val {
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
                    if raw.trim_ascii_start().starts_with(b"-0")
                        && raw.trim_ascii_start().len() == 2
                    {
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
                    match Sys::named_read(file) {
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
        cfg.tz_rule = super::local_zone(sys);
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

    let data;
    let mut ok = true;
    let targets: Vec<&[u8]> = if let Some(file) = files_from {
        if !parsed.operands.is_empty() {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"file operands cannot be combined with --files0-from",
                ),
            );
            return 1;
        }
        data = match Sys::named_read(file) {
            Ok(data) => data,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), file));
                return 1;
            }
        };
        let mut names = Vec::new();
        let mut rest = data.as_slice();
        while !rest.is_empty() {
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            let name = &rest[..end];
            if name.is_empty() || (name == b"-" && file == b"-") {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"invalid file name in --files0-from"),
                );
                ok = false;
            } else {
                names.push(name);
            }
            rest = rest.get(end + 1..).unwrap_or_default();
        }
        names
    } else if parsed.operands.is_empty() {
        vec![b"."]
    } else {
        parsed.operands
    };
    cfg.hash_all = cfg.deref_all || files_from.is_some() || targets.len() > 1;
    let listing = match Listing::usage(&targets, cfg.deref_all || cfg.deref_args) {
        Ok(l) => l,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut grand = Total::default();
    for target in targets {
        match measure(
            target,
            &cfg,
            &listing,
            &mut seen,
            &mut out,
            program_name,
            sys,
        ) {
            Ok((size, success)) => {
                grand.add(size);
                ok &= success;
            }
            Err(code) => return code,
        }
    }
    if show_total {
        let mut err = None;
        append_du_entry(
            &mut out,
            grand.size,
            grand.time,
            b"total",
            &cfg,
            locale,
            &mut err,
            program_name,
            sys,
        );
        if let Some(code) = err {
            return code;
        }
    }
    write_stdout_checked(sys, program_name, &out, 1).map_or_else(|code| code, |()| i32::from(!ok))
}
