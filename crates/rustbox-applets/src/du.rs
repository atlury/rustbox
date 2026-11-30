// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_version_authors,
};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::base_name;
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_core::size::parse_unsigned_with_suffix;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SI_VAL: i32 = 256;
const EXCLUDE_VAL: i32 = 257;
const INODES_VAL: i32 = 258;
const THRESHOLD_VAL: i32 = 259;

const SPECS: [OptSpec<'static>; 21] = [
    OptSpec { long: "null", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "apparent-size", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "block-size", short: Some(b'B'), arg_kind: OptArgKind::Required, val: b'B' as i32 },
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "total", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "dereference-args", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
    OptSpec { long: "max-depth", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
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

struct DuCfg {
    all_files: bool,
    apparent_size: bool,
    inodes_mode: bool,
    count_links: bool,
    separate_dirs: bool,
    one_fs: bool,
    deref_all: bool,
    deref_args: bool,
    max_depth: Option<usize>,
    block_size: u64,
    human_1024: bool,
    human_1000: bool,
    excludes: Vec<Vec<u8>>,
    eol: u8,
}

fn is_excluded(path: &[u8], patterns: &[Vec<u8>]) -> bool {
    let base = base_name(path);
    patterns
        .iter()
        .any(|pat| fnmatch_noflags(pat, path) || fnmatch_noflags(pat, base))
}

fn format_size(bytes_or_count: u128, cfg: &DuCfg) -> Vec<u8> {
    if cfg.inodes_mode {
        return format!("{bytes_or_count}").into_bytes();
    }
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
            return format!("{bytes_or_count}").into_bytes();
        }
        let tenths = (bytes_or_count * 10).div_ceil(div);
        if tenths < 100 {
            return format!("{}.{}{}", tenths / 10, tenths % 10, char::from(suffixes[idx])).into_bytes();
        }
        return format!("{}{}", tenths.div_ceil(10), char::from(suffixes[idx])).into_bytes();
    }
    let u = u128::from(cfg.block_size.max(1));
    format!("{}", bytes_or_count.div_ceil(u)).into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn walk_du(
    path: &[u8],
    depth: usize,
    root_dev: Option<u64>,
    cfg: &DuCfg,
    seen: &mut BTreeSet<(u64, u64)>,
    out: &mut Vec<u8>,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> (u128, bool) {
    if is_excluded(path, &cfg.excludes) {
        return (0, true);
    }
    let follow = cfg.deref_all || (depth == 0 && cfg.deref_args);
    let st = match sys.stat(path, follow) {
        Ok(s) => s,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot access "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(path, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return (0, false);
        }
    };
    let effective_root_dev = root_dev.or(Some(st.dev));
    if cfg.one_fs && depth > 0 && Some(st.dev) != effective_root_dev {
        return (0, true);
    }

    let is_dir = (st.mode & 0o170000) == 0o040000;
    if !cfg.count_links && !is_dir && !seen.insert((st.dev, st.ino)) {
        return (0, true);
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

    let mut total = self_units;
    let mut sub_sum = 0u128;
    let mut ok = true;

    if is_dir {
        match sys.read_dir(path) {
            Ok(mut entries) => {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, _) in entries {
                    let mut child = path.to_vec();
                    if !child.ends_with(b"/") {
                        child.push(b'/');
                    }
                    child.extend_from_slice(&name);
                    let (csize, cok) = walk_du(
                        &child,
                        depth + 1,
                        effective_root_dev,
                        cfg,
                        seen,
                        out,
                        program_name,
                        locale,
                        sys,
                    );
                    sub_sum += csize;
                    if !cok {
                        ok = false;
                    }
                }
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot read directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
    }

    if !cfg.separate_dirs {
        total += sub_sum;
    }
    let show = (is_dir || cfg.all_files || depth == 0)
        && cfg.max_depth.is_none_or(|md| depth <= md);
    if show {
        out.extend_from_slice(&format_size(total, cfg));
        out.push(b'\t');
        out.extend_from_slice(path);
        out.push(cfg.eol);
    }

    (if cfg.separate_dirs { self_units + sub_sum } else { total }, ok)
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
        separate_dirs: false,
        one_fs: false,
        deref_all: false,
        deref_args: false,
        max_depth: None,
        block_size: if posix_env { 512 } else { 1024 },
        human_1024: false,
        human_1000: false,
        excludes: Vec::new(),
        eol: b'\n',
    };
    let mut show_total = false;
    let _ = THRESHOLD_VAL;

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
                x if x == b'0' as i32 => cfg.eol = 0,
                x if x == b'a' as i32 => cfg.all_files = true,
                x if x == b'A' as i32 => cfg.apparent_size = true,
                x if x == b'b' as i32 => {
                    cfg.apparent_size = true;
                    cfg.block_size = 1;
                    cfg.human_1024 = false;
                    cfg.human_1000 = false;
                }
                x if x == b'B' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_unsigned_with_suffix(raw, b"kKMGTPEZYRQ", false) {
                        Ok(v) if v > 0 && v <= u64::MAX as u128 => {
                            cfg.block_size = v as u64;
                            cfg.human_1024 = false;
                            cfg.human_1000 = false;
                        }
                        _ => {
                            let mut msg = Vec::from(&b"invalid --block-size argument "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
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
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                    for &b in raw {
                        n = n.saturating_mul(10).saturating_add(usize::from(b - b'0'));
                    }
                    cfg.max_depth = Some(n);
                }
                x if x == b's' as i32 => cfg.max_depth = Some(0),
                x if x == b'h' as i32 => {
                    cfg.human_1024 = true;
                    cfg.human_1000 = false;
                }
                SI_VAL => {
                    cfg.human_1000 = true;
                    cfg.human_1024 = false;
                }
                INODES_VAL => cfg.inodes_mode = true,
                x if x == b'k' as i32 => {
                    cfg.block_size = 1024;
                    cfg.human_1024 = false;
                    cfg.human_1000 = false;
                }
                x if x == b'm' as i32 => {
                    cfg.block_size = 1024 * 1024;
                    cfg.human_1024 = false;
                    cfg.human_1000 = false;
                }
                x if x == b'l' as i32 => cfg.count_links = true,
                x if x == b'S' as i32 => cfg.separate_dirs = true,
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

    let targets: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b".".as_slice()]
    } else {
        parsed.operands
    };

    let mut seen: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut out = Vec::new();
    let mut grand_total = 0u128;
    let mut ok = true;

    for target in targets {
        let (sz, t_ok) = walk_du(target, 0, None, &cfg, &mut seen, &mut out, program_name, locale, sys);
        grand_total += sz;
        if !t_ok {
            ok = false;
        }
    }

    if show_total {
        out.extend_from_slice(&format_size(grand_total, &cfg));
        out.extend_from_slice(b"\ttotal");
        out.push(cfg.eol);
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
