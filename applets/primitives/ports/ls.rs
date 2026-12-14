// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use rustbox_core::argmatch::{ArgMatchError, argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::mode::{linux_major, linux_minor};
use rustbox_core::passwd::{lookup_group_by_gid, lookup_passwd_by_uid};
use rustbox_core::quote::{
    QuotingStyle, parse_quoting_style, quote_with_options, quote_with_style,
};
use rustbox_core::size::{RoundedUnit, autoscaled_size, grouped_decimal};
use rustbox_core::tz_datetime::TzRule;
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::{
    paths::{Status, device},
    primitives::{Listing, Sys},
};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};
use crate::sort::filevercmp;
use crate::stat::format_mode_string;

const AUTHOR_VAL: i32 = 256;
const BLOCK_SIZE_VAL: i32 = 257;
const COLOR_VAL: i32 = 258;
const FILE_TYPE_VAL: i32 = 259;
const FORMAT_VAL: i32 = 260;
const FULL_TIME_VAL: i32 = 261;
const GROUP_DIRS_FIRST_VAL: i32 = 262;
const HIDE_VAL: i32 = 263;
const HYPERLINK_VAL: i32 = 264;
const INDICATOR_STYLE_VAL: i32 = 265;
const QUOTING_STYLE_VAL: i32 = 266;
const SHOW_CONTROL_CHARS_VAL: i32 = 267;
const SI_VAL: i32 = 268;
const SORT_VAL: i32 = 269;
const TIME_VAL: i32 = 270;
const TIME_STYLE_VAL: i32 = 271;
const ZERO_VAL: i32 = 272;
const DEREF_CLI_SYMLINK_TO_DIR_VAL: i32 = 273;
const CLASSIFY_VAL: i32 = 274;

const LS_FAILURE: i32 = 2;
const LS_MINOR_PROBLEM: i32 = 1;
const LS_ARGMATCH_FAILURE: i32 = 1;

const DT_UNKNOWN: u8 = 0;
const DT_FIFO: u8 = 1;
const DT_CHR: u8 = 2;
const DT_DIR: u8 = 4;
const DT_BLK: u8 = 6;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;
const DT_SOCK: u8 = 12;

const SPECS: [OptSpec<'static>; 58] = [
    OptSpec::flag("all", b'a'),
    OptSpec::flag("almost-all", b'A'),
    OptSpec::long_flag("author", AUTHOR_VAL),
    OptSpec::flag("escape", b'b'),
    OptSpec::long_req("block-size", BLOCK_SIZE_VAL),
    OptSpec::flag("ignore-backups", b'B'),
    OptSpec::short_flag(b'c'),
    OptSpec::short_flag(b'C'),
    OptSpec::long_opt("color", COLOR_VAL),
    OptSpec::flag("directory", b'd'),
    OptSpec::flag("dired", b'D'),
    OptSpec::short_flag(b'f'),
    OptSpec::short_flag(b'F'),
    OptSpec::long_opt("classify", CLASSIFY_VAL),
    OptSpec::long_flag("file-type", FILE_TYPE_VAL),
    OptSpec::long_req("format", FORMAT_VAL),
    OptSpec::long_flag("full-time", FULL_TIME_VAL),
    OptSpec::short_flag(b'g'),
    OptSpec::long_flag("group-directories-first", GROUP_DIRS_FIRST_VAL),
    OptSpec::flag("no-group", b'G'),
    OptSpec::flag("human-readable", b'h'),
    OptSpec::long_flag("si", SI_VAL),
    OptSpec::flag("dereference-command-line", b'H'),
    OptSpec::long_flag(
        "dereference-command-line-symlink-to-dir",
        DEREF_CLI_SYMLINK_TO_DIR_VAL,
    ),
    OptSpec::long_req("hide", HIDE_VAL),
    OptSpec::long_opt("hyperlink", HYPERLINK_VAL),
    OptSpec::long_req("indicator-style", INDICATOR_STYLE_VAL),
    OptSpec::flag("inode", b'i'),
    OptSpec::req("ignore", b'I'),
    OptSpec::flag("kibibytes", b'k'),
    OptSpec::short_flag(b'l'),
    OptSpec::flag("dereference", b'L'),
    OptSpec::short_flag(b'm'),
    OptSpec::flag("numeric-uid-gid", b'n'),
    OptSpec::flag("literal", b'N'),
    OptSpec::short_flag(b'o'),
    OptSpec::short_flag(b'p'),
    OptSpec::flag("hide-control-chars", b'q'),
    OptSpec::long_flag("show-control-chars", SHOW_CONTROL_CHARS_VAL),
    OptSpec::flag("quote-name", b'Q'),
    OptSpec::long_req("quoting-style", QUOTING_STYLE_VAL),
    OptSpec::flag("reverse", b'r'),
    OptSpec::flag("recursive", b'R'),
    OptSpec::flag("size", b's'),
    OptSpec::short_flag(b'S'),
    OptSpec::long_req("sort", SORT_VAL),
    OptSpec::long_req("time", TIME_VAL),
    OptSpec::long_req("time-style", TIME_STYLE_VAL),
    OptSpec::short_flag(b't'),
    OptSpec::req("tabsize", b'T'),
    OptSpec::short_flag(b'u'),
    OptSpec::short_flag(b'U'),
    OptSpec::short_flag(b'v'),
    OptSpec::req("width", b'w'),
    OptSpec::short_flag(b'x'),
    OptSpec::short_flag(b'X'),
    OptSpec::flag("context", b'Z'),
    OptSpec::long_flag("zero", ZERO_VAL),
];
const ONE_SPEC: OptSpec<'static> = OptSpec::short_flag(b'1');

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LsPersonality {
    Ls,
    Dir,
    Vdir,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IgnoreMode {
    Default,
    AlmostAll,
    Minimal,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DerefMode {
    Undefined,
    Never,
    CliArgs,
    CliSymlinkToDir,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LsFormat {
    Long,
    SingleColumn,
    ManyPerLine,
    Horizontal,
    WithCommas,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IndicatorStyle {
    None,
    Slash,
    FileType,
    Classify,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortKind {
    None,
    Name,
    Size,
    Time,
    Version,
    Extension,
    Width,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimeKind {
    Mtime,
    Ctime,
    Atime,
    Btime,
}

#[derive(Clone, PartialEq, Eq)]
enum TimeStyle {
    FullIso,
    LongIso,
    Iso,
    Locale,
    Custom(Vec<u8>),
}

const FORMAT_ENTRIES: [(&[u8], LsFormat); 7] = [
    (b"across", LsFormat::Horizontal),
    (b"horizontal", LsFormat::Horizontal),
    (b"commas", LsFormat::WithCommas),
    (b"long", LsFormat::Long),
    (b"verbose", LsFormat::Long),
    (b"single-column", LsFormat::SingleColumn),
    (b"vertical", LsFormat::ManyPerLine),
];

const INDICATOR_ENTRIES: [(&[u8], IndicatorStyle); 4] = [
    (b"none", IndicatorStyle::None),
    (b"slash", IndicatorStyle::Slash),
    (b"file-type", IndicatorStyle::FileType),
    (b"classify", IndicatorStyle::Classify),
];

const SORT_ENTRIES: [(&[u8], SortKind); 7] = [
    (b"none", SortKind::None),
    (b"name", SortKind::Name),
    (b"size", SortKind::Size),
    (b"time", SortKind::Time),
    (b"version", SortKind::Version),
    (b"extension", SortKind::Extension),
    (b"width", SortKind::Width),
];

const TIME_ENTRIES: [(&[u8], TimeKind); 11] = [
    (b"atime", TimeKind::Atime),
    (b"access", TimeKind::Atime),
    (b"use", TimeKind::Atime),
    (b"ctime", TimeKind::Ctime),
    (b"status", TimeKind::Ctime),
    (b"mtime", TimeKind::Mtime),
    (b"modification", TimeKind::Mtime),
    (b"birth", TimeKind::Btime),
    (b"creation", TimeKind::Btime),
    (b"btime", TimeKind::Btime),
    (b"change", TimeKind::Ctime),
];

const WHEN_ENTRIES: [(&[u8], u8); 3] = [(b"never", 0), (b"auto", 1), (b"always", 2)];

const QUOTING_ENTRIES: [(&[u8], QuotingStyle); 10] = [
    (b"literal", QuotingStyle::Literal),
    (b"locale", QuotingStyle::Locale),
    (b"clocale", QuotingStyle::Clocale),
    (b"shell", QuotingStyle::Shell),
    (b"shell-always", QuotingStyle::ShellAlways),
    (b"shell-escape", QuotingStyle::ShellEscape),
    (b"shell-escape-always", QuotingStyle::ShellEscapeAlways),
    (b"c", QuotingStyle::C),
    (b"c-maybe", QuotingStyle::CMaybe),
    (b"escape", QuotingStyle::Escape),
];

fn quoting_style_name(qs: QuotingStyle) -> &'static str {
    match qs {
        QuotingStyle::Literal => "literal",
        QuotingStyle::Shell => "shell",
        QuotingStyle::ShellAlways => "shell-always",
        QuotingStyle::ShellEscape => "shell-escape",
        QuotingStyle::ShellEscapeAlways => "shell-escape-always",
        QuotingStyle::C => "c",
        QuotingStyle::CMaybe => "c-maybe",
        QuotingStyle::Escape => "escape",
        QuotingStyle::Locale => "locale",
        QuotingStyle::Clocale => "clocale",
    }
}

fn help_text(program_name: &[u8], _pers: LsPersonality) -> Vec<u8> {
    let doc_name = "ls";
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "List information about the FILEs (the current directory by default).\n",
            "Sort entries alphabetically if none of -cftuvSUX nor --sort is specified.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --all\n",
            "         do not ignore entries starting with .\n",
            "  -A, --almost-all\n",
            "         do not list implied . and ..\n",
            "      --author\n",
            "         with -l, print the author of each file\n",
            "  -b, --escape\n",
            "         print C-style escapes for nongraphic characters\n",
            "      --block-size=SIZE\n",
            "         with -l, scale sizes by SIZE when printing them;\n",
            "         e.g., '--block-size=M'; see SIZE format below\n",
            "  -B, --ignore-backups\n",
            "         do not list implied entries ending with ~\n",
            "  -c\n",
            "         with -lt: sort by, and show, ctime\n",
            "           (time of last change of file status information);\n",
            "         with -l: show ctime and sort by name;\n",
            "         otherwise: sort by ctime, newest first\n",
            "  -C\n",
            "         list entries by columns\n",
            "      --color[=WHEN]\n",
            "         color the output WHEN; more info below\n",
            "  -d, --directory\n",
            "         list directories themselves, not their contents\n",
            "  -D, --dired\n",
            "         generate output designed for Emacs' dired mode\n",
            "  -f\n",
            "         same as -a -U\n",
            "  -F, --classify[=WHEN]\n",
            "         append indicator (one of */=>@|) to entries WHEN\n",
            "      --file-type\n",
            "         like -F, except do not append '*'\n",
            "      --format=WORD\n",
            "         across,horizontal (-x), commas (-m), long (-l),\n",
            "         single-column (-1), verbose (-l), vertical (-C)\n",
            "      --full-time\n",
            "         like -l --time-style=full-iso\n",
            "  -g\n",
            "         like -l, but do not list owner\n",
            "      --group-directories-first\n",
            "         group directories before files\n",
            "  -G, --no-group\n",
            "         in a long listing, don't print group names\n",
            "  -h, --human-readable\n",
            "         with -l and -s, print sizes like 1K 234M 2G etc.\n",
            "      --si\n",
            "         likewise, but use powers of 1000 not 1024\n",
            "  -H, --dereference-command-line\n",
            "         follow symbolic links listed on the command line\n",
            "      --dereference-command-line-symlink-to-dir\n",
            "         follow each command line symbolic link that points to a directory\n",
            "      --hide=PATTERN\n",
            "         do not list implied entries matching shell PATTERN\n",
            "         (overridden by -a or -A)\n",
            "      --hyperlink[=WHEN]\n",
            "         hyperlink file names WHEN\n",
            "      --indicator-style=WORD\n",
            "         append indicator with style WORD to entry names:\n",
            "           none (default), slash (-p), file-type (--file-type), classify (-F)\n",
            "  -i, --inode\n",
            "         print the index number of each file\n",
            "  -I, --ignore=PATTERN\n",
            "         do not list implied entries matching shell PATTERN\n",
            "  -k, --kibibytes\n",
            "         default to 1024-byte blocks for file system usage;\n",
            "         used only with -s and per directory totals\n",
            "  -l\n",
            "         use a long listing format\n",
            "  -L, --dereference\n",
            "         when showing file information for a symbolic link,\n",
            "         show information for the file the link references\n",
            "         rather than for the link itself\n",
            "  -m\n",
            "         fill width with a comma separated list of entries\n",
            "  -n, --numeric-uid-gid\n",
            "         like -l, but list numeric user and group IDs\n",
            "  -N, --literal\n",
            "         print entry names without quoting\n",
            "  -o\n",
            "         like -l, but do not list group information\n",
            "  -p, --indicator-style=slash\n",
            "         append / indicator to directories\n",
            "  -q, --hide-control-chars\n",
            "         print ? instead of nongraphic characters\n",
            "      --show-control-chars\n",
            "         show nongraphic characters as-is;\n",
            "         the default, unless program is 'ls' and output is a terminal\n",
            "  -Q, --quote-name\n",
            "         enclose entry names in double quotes\n",
            "      --quoting-style=WORD\n",
            "         use quoting style WORD for entry names:\n",
            "           literal, locale, shell, shell-always,\n",
            "           shell-escape, shell-escape-always, c, escape\n",
            "         (overrides QUOTING_STYLE environment variable)\n",
            "  -r, --reverse\n",
            "         reverse order while sorting\n",
            "  -R, --recursive\n",
            "         list subdirectories recursively\n",
            "  -s, --size\n",
            "         print the allocated size of each file, in blocks\n",
            "  -S\n",
            "         sort by file size, largest first\n",
            "      --sort=WORD\n",
            "         change default 'name' sort to WORD:\n",
            "           none (-U), size (-S), time (-t),\n",
            "           version (-v), extension (-X), name, width\n",
            "      --time=WORD\n",
            "         select which timestamp used to display or sort;\n",
            "           access time (-u): atime, access, use;\n",
            "           metadata change time (-c): ctime, status;\n",
            "           modified time (default): mtime, modification;\n",
            "           birth time: birth, creation;\n",
            "         with -l, WORD determines which time to show;\n",
            "         with --sort=time, sort by WORD (newest first)\n",
            "      --time-style=TIME_STYLE\n",
            "         time/date format with -l; see TIME_STYLE below\n",
            "  -t\n",
            "         sort by time, newest first; see --time\n",
            "  -T, --tabsize=COLS\n",
            "         assume tab stops at each COLS instead of 8\n",
            "  -u\n",
            "         with -lt: sort by, and show, access time;\n",
            "         with -l: show access time and sort by name;\n",
            "         otherwise: sort by access time, newest first\n",
            "  -U\n",
            "         do not sort directory entries\n",
            "  -v\n",
            "         natural sort of (version) numbers within text\n",
            "  -w, --width=COLS\n",
            "         set output width to COLS.  0 means no limit\n",
            "  -x\n",
            "         list entries by lines instead of by columns\n",
            "  -X\n",
            "         sort alphabetically by entry extension\n",
            "  -Z, --context\n",
            "         print any security context of each file\n",
            "      --zero\n",
            "         end each output line with NUL, not newline\n",
            "  -1\n",
            "         list one file per line\n",
        )
        .as_bytes(),
    );
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nThe SIZE argument is an integer and optional unit (example: 10K is 10*1024).\n",
            "Units are K,M,G,T,P,E,Z,Y,R,Q (powers of 1024) or KB,MB,... (powers of 1000).\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n\n",
            "The TIME_STYLE argument can be full-iso, long-iso, iso, locale, or +FORMAT.\n",
            "FORMAT is interpreted like in date(1).  If FORMAT is FORMAT1<newline>FORMAT2,\n",
            "then FORMAT1 applies to non-recent files and FORMAT2 to recent files.\n",
            "TIME_STYLE prefixed with 'posix-' takes effect only outside the POSIX locale.\n",
            "Also the TIME_STYLE environment variable sets the default style to use.\n\n",
            "The WHEN argument defaults to 'always' and can also be 'auto' or 'never'.\n\n",
            "Using color to distinguish file types is disabled both by default and\n",
            "with --color=never.  With --color=auto, ls emits color codes only when\n",
            "standard output is connected to a terminal.  The LS_COLORS environment\n",
            "variable can change the settings.  Use the dircolors(1) command to set it.\n\n",
            "Exit status:\n",
            " 0  if OK,\n",
            " 1  if minor problems (e.g., cannot access subdirectory),\n",
            " 2  if serious trouble (e.g., cannot access command-line argument).\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, doc_name);
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct HumanOpts {
    block_size: u64,
    autoscale: bool,
    base_1000: bool,
    grouping: bool,
    unit_suffix: Option<u8>,
    si_b_suffix: bool,
}

impl Default for HumanOpts {
    fn default() -> Self {
        Self {
            block_size: 1024,
            autoscale: false,
            base_1000: false,
            grouping: false,
            unit_suffix: None,
            si_b_suffix: false,
        }
    }
}

fn parse_human_opts_spec(raw: &[u8]) -> Result<HumanOpts, ()> {
    let mut s = raw;
    let mut grouping = false;
    while let Some(rest) = s.strip_prefix(b"'") {
        grouping = true;
        s = rest;
    }
    if s == b"human-readable" {
        return Ok(HumanOpts {
            block_size: 1,
            autoscale: true,
            base_1000: false,
            grouping,
            unit_suffix: None,
            si_b_suffix: false,
        });
    }
    if s == b"si" {
        return Ok(HumanOpts {
            block_size: 1,
            autoscale: true,
            base_1000: true,
            grouping,
            unit_suffix: None,
            si_b_suffix: false,
        });
    }
    if s.is_empty() {
        return Err(());
    }
    let mut pos = 0usize;
    let mut has_digits = false;
    let mut num = 0u128;
    while pos < s.len() && s[pos].is_ascii_digit() {
        has_digits = true;
        num = num
            .saturating_mul(10)
            .saturating_add(u128::from(s[pos] - b'0'));
        pos += 1;
    }
    if !has_digits {
        num = 1;
    }
    if has_digits && num == 0 {
        return Err(());
    }
    let suf = &s[pos..];
    if suf.is_empty() {
        if !has_digits {
            return Err(());
        }
        let bs = u64::try_from(num).map_err(|_| ())?;
        return Ok(HumanOpts {
            block_size: bs,
            autoscale: false,
            base_1000: false,
            grouping,
            unit_suffix: None,
            si_b_suffix: false,
        });
    }
    let (pow, base, unit_char, add_b): (u32, u128, u8, bool) = match suf {
        b"c" => (0, 1, b'c', false),
        b"w" => {
            num = num.checked_mul(2).ok_or(())?;
            (0, 1, b'w', false)
        }
        b"b" => {
            num = num.checked_mul(512).ok_or(())?;
            (0, 1, b'b', false)
        }
        _ => {
            let p = match suf[0] {
                b'k' | b'K' => 1,
                b'M' => 2,
                b'G' => 3,
                b'T' => 4,
                b'P' => 5,
                b'E' => 6,
                b'Z' => 7,
                b'Y' => 8,
                b'R' => 9,
                b'Q' => 10,
                _ => return Err(()),
            };
            let rest = &suf[1..];
            let (base, add_b, uch) = if rest.is_empty() {
                (1024u128, false, if suf[0] == b'k' { b'K' } else { suf[0] })
            } else if rest == b"iB" {
                (1024u128, false, if suf[0] == b'k' { b'K' } else { suf[0] })
            } else if rest == b"B" {
                (1000u128, true, if p == 1 { b'k' } else { suf[0] })
            } else {
                return Err(());
            };
            (p, base, uch, add_b)
        }
    };
    let mut mul = 1u128;
    for _ in 0..pow {
        mul = mul.checked_mul(base).ok_or(())?;
    }
    let total = num.checked_mul(mul).ok_or(())?;
    let bs = u64::try_from(total).map_err(|_| ())?;
    Ok(HumanOpts {
        block_size: bs,
        autoscale: false,
        base_1000: base == 1000,
        grouping,
        unit_suffix: if !has_digits && pow > 0 {
            Some(unit_char)
        } else {
            None
        },
        si_b_suffix: !has_digits && pow > 0 && add_b,
    })
}

fn format_human_size(bytes: u64, opts: HumanOpts, thousands_sep: &[u8]) -> Vec<u8> {
    let separator = if opts.grouping { thousands_sep } else { b"" };
    if opts.autoscale {
        let scaled = bytes >= if opts.base_1000 { 1000 } else { 1024 };
        let mut out = autoscaled_size(
            u128::from(bytes),
            opts.base_1000,
            RoundedUnit::Promote,
            if scaled { b"" } else { separator },
        );
        if scaled && opts.base_1000 && opts.si_b_suffix {
            out.push(b'B');
        }
        return out;
    }
    let blocks = bytes.div_ceil(opts.block_size.max(1));
    let mut out = grouped_decimal(u128::from(blocks), separator);
    if let Some(u) = opts.unit_suffix {
        out.push(u);
        if opts.si_b_suffix {
            out.push(b'B');
        }
    }
    out
}

fn locale_env_bytes<'a>(vars: &[&[u8]], sys: &Sys) -> Option<Vec<u8>> {
    for v in vars {
        if let Some(val) = sys.env_var(v) {
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn is_posix_time_locale(sys: &Sys) -> bool {
    match locale_env_bytes(&[b"LC_ALL", b"LC_TIME", b"LANG"], sys) {
        None => true,
        Some(v) => v == b"C" || v == b"POSIX" || v.starts_with(b"C."),
    }
}

fn detect_lang_tag(vars: &[&[u8]], sys: &Sys) -> Vec<u8> {
    locale_env_bytes(vars, sys).unwrap_or_default()
}

fn locale_thousands_sep(sys: &Sys) -> &'static [u8] {
    let v = detect_lang_tag(&[b"LC_ALL", b"LC_NUMERIC", b"LANG"], sys);
    if v.is_empty() || v == b"C" || v == b"POSIX" || v.starts_with(b"C.") {
        return b"";
    }
    if v.starts_with(b"sv_") || v.starts_with(b"fi_") {
        return b" ";
    }
    if v.starts_with(b"fr_") {
        return "\u{202f}".as_bytes();
    }
    if v.starts_with(b"de_")
        || v.starts_with(b"es_")
        || v.starts_with(b"it_")
        || v.starts_with(b"tr_")
    {
        return b".";
    }
    b","
}

fn locale_month_abbr(month: u32, locale: LocaleKind, time_lang: &[u8]) -> &'static [u8] {
    let idx = month.saturating_sub(1).min(11) as usize;
    if time_lang
        .windows(5)
        .any(|w| w.eq_ignore_ascii_case(b"tr_tr"))
    {
        const TR_MON: [&[u8]; 12] = [
            b"Oca",
            b"\xc5\x9eub",
            b"Mar",
            b"Nis",
            b"May",
            b"Haz",
            b"Tem",
            b"A\xc4\x9fu",
            b"Eyl",
            b"Eki",
            b"Kas",
            b"Ara",
        ];
        return TR_MON[idx];
    }
    if time_lang.starts_with(b"fr_") && matches!(locale, LocaleKind::Iso88591) {
        const FR_MON: [&[u8]; 12] = [
            b"janv.",
            b"f\xe9vr.",
            b"mars ",
            b"avril",
            b"mai  ",
            b"juin ",
            b"juil.",
            b"ao\xfbt ",
            b"sept.",
            b"oct. ",
            b"nov. ",
            b"d\xe9c. ",
        ];
        return FR_MON[idx];
    }
    MONTH_ABBR[idx]
}

fn format_ls_time(
    sec: i64,
    nsec: i64,
    now_sec: i64,
    style: &TimeStyle,
    locale: LocaleKind,
    time_lang: &[u8],
    tz_rule: &TzRule,
) -> Vec<u8> {
    let (off, _, _) = tz_rule.resolve_utc(sec);
    let local_sec = sec + i64::from(off);
    let (year, month, day, hour, min, sec_s) = unix_to_ymd_hms_utc(local_sec);
    let ns = u32::try_from(nsec).unwrap_or(0).min(999_999_999);
    let recent = sec <= now_sec && now_sec.saturating_sub(sec) <= 15_778_476;
    match style {
        TimeStyle::FullIso => {
            let sign = if off < 0 { '-' } else { '+' };
            let abs = off.unsigned_abs();
            let zh = abs / 3600;
            let zm = (abs % 3600) / 60;
            format!(
                "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec_s:02}.{ns:09} {sign}{zh:02}{zm:02}"
            )
            .into_bytes()
        }
        TimeStyle::LongIso => {
            format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}").into_bytes()
        }
        TimeStyle::Iso => {
            if recent {
                format!("{month:02}-{day:02} {hour:02}:{min:02}").into_bytes()
            } else {
                format!("{year:04}-{month:02}-{day:02} ").into_bytes()
            }
        }
        TimeStyle::Locale => {
            let mut v = Vec::new();
            v.extend_from_slice(locale_month_abbr(u32::from(month), locale, time_lang));
            if recent {
                v.extend_from_slice(format!(" {day:2} {hour:02}:{min:02}").as_bytes());
            } else {
                v.extend_from_slice(format!(" {day:2}  {year:04}").as_bytes());
            }
            v
        }
        TimeStyle::Custom(spec) => {
            let pat = if let Some(nl) = spec.iter().position(|&b| b == b'\n') {
                if recent { &spec[nl + 1..] } else { &spec[..nl] }
            } else {
                spec.as_slice()
            };
            super::date::format_date_with_tz_rule(sec, i64::from(ns), pat, tz_rule)
        }
    }
}

fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if cp == 0x00ad {
        return 1;
    }
    rustbox_core::wc_core::unicode_char_width(cp)
}

fn display_width(bytes: &[u8], locale: LocaleKind) -> usize {
    let mut w = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if locale == LocaleKind::Utf8 {
            if b < 0x80 {
                if (0x20..=0x7e).contains(&b) {
                    w += 1;
                }
                i += 1;
            } else if let Some((ch, len)) = decode_utf8_char(&bytes[i..]) {
                w += char_display_width(ch);
                i += len;
            } else {
                w += 1;
                i += 1;
            }
        } else {
            if (0x20..=0x7e).contains(&b)
                || (locale == LocaleKind::Iso88591 && (0xa0..=0xff).contains(&b))
            {
                w += 1;
            }
            i += 1;
        }
    }
    w
}

fn qmark_sanitize(buf: Vec<u8>, qmark_funny: bool, qmark_nl: bool, locale: LocaleKind) -> Vec<u8> {
    if !qmark_funny && !qmark_nl {
        return buf;
    }
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0usize;
    while i < buf.len() {
        let b = buf[i];
        if b == b'\n' {
            out.push(if qmark_nl { b'?' } else { b'\n' });
            i += 1;
        } else if !qmark_funny {
            out.push(b);
            i += 1;
        } else if locale == LocaleKind::Utf8 {
            if b < 0x80 {
                out.push(if (0x20..=0x7e).contains(&b) { b } else { b'?' });
                i += 1;
            } else if let Some((ch, len)) = decode_utf8_char(&buf[i..]) {
                let cp = ch as u32;
                let printable = cp >= 0x20
                    && !(0x7f..=0x9f).contains(&cp)
                    && !matches!(cp, 0x00ad | 0x2028 | 0x2029);
                if printable {
                    out.extend_from_slice(&buf[i..i + len]);
                } else {
                    out.push(b'?');
                }
                i += len;
            } else {
                out.push(b'?');
                i += 1;
            }
        } else {
            let printable = (0x20..=0x7e).contains(&b)
                || (locale == LocaleKind::Iso88591 && (0xa0..=0xff).contains(&b));
            out.push(if printable { b } else { b'?' });
            i += 1;
        }
    }
    out
}

fn quote_ls_name(
    raw: &[u8],
    qs: QuotingStyle,
    locale: LocaleKind,
    extra_quoted: &[u8],
    qmark_funny: bool,
    qmark_nl: bool,
) -> (Vec<u8>, bool) {
    let (quoted, outer) = quote_with_options(raw, qs, locale, extra_quoted);
    let sanitized = if matches!(
        qs,
        QuotingStyle::Literal | QuotingStyle::Shell | QuotingStyle::ShellAlways
    ) {
        qmark_sanitize(quoted, qmark_funny, qmark_nl, locale)
    } else {
        quoted
    };
    (sanitized, outer)
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum ColorIdx {
    Left = 0,
    Right = 1,
    End = 2,
    Reset = 3,
    Norm = 4,
    File = 5,
    Dir = 6,
    Link = 7,
    Fifo = 8,
    Sock = 9,
    Blk = 10,
    Chr = 11,
    Missing = 12,
    Orphan = 13,
    Exec = 14,
    Door = 15,
    Setuid = 16,
    Setgid = 17,
    Sticky = 18,
    OtherWritable = 19,
    StickyOtherWritable = 20,
    Cap = 21,
    MultiHardlink = 22,
    ClrToEol = 23,
}

const INDICATOR_NAMES: [[u8; 2]; 24] = [
    *b"lc", *b"rc", *b"ec", *b"rs", *b"no", *b"fi", *b"di", *b"ln", *b"pi", *b"so", *b"bd", *b"cd",
    *b"mi", *b"or", *b"ex", *b"do", *b"su", *b"sg", *b"st", *b"ow", *b"tw", *b"ca", *b"mh", *b"cl",
];

#[derive(Clone)]
struct ColorExt {
    ext: Vec<u8>,
    seq: Vec<u8>,
    exact_match: bool,
    ignored: bool,
}

#[derive(Clone)]
struct LsColors {
    enabled: bool,
    indicators: [Option<Vec<u8>>; 24],
    ext_list: Vec<ColorExt>,
    color_symlink_as_referent: bool,
}

impl LsColors {
    fn defaults(enabled: bool) -> Self {
        let mut indicators: [Option<Vec<u8>>; 24] = core::array::from_fn(|_| None);
        indicators[ColorIdx::Left as usize] = Some(b"\x1b[".to_vec());
        indicators[ColorIdx::Right as usize] = Some(b"m".to_vec());
        indicators[ColorIdx::Reset as usize] = Some(b"0".to_vec());
        indicators[ColorIdx::Dir as usize] = Some(b"01;34".to_vec());
        indicators[ColorIdx::Link as usize] = Some(b"01;36".to_vec());
        indicators[ColorIdx::Fifo as usize] = Some(b"33".to_vec());
        indicators[ColorIdx::Sock as usize] = Some(b"01;35".to_vec());
        indicators[ColorIdx::Blk as usize] = Some(b"01;33".to_vec());
        indicators[ColorIdx::Chr as usize] = Some(b"01;33".to_vec());
        indicators[ColorIdx::Exec as usize] = Some(b"01;32".to_vec());
        indicators[ColorIdx::Door as usize] = Some(b"01;35".to_vec());
        indicators[ColorIdx::Setuid as usize] = Some(b"37;41".to_vec());
        indicators[ColorIdx::Setgid as usize] = Some(b"30;43".to_vec());
        indicators[ColorIdx::Sticky as usize] = Some(b"37;44".to_vec());
        indicators[ColorIdx::OtherWritable as usize] = Some(b"34;42".to_vec());
        indicators[ColorIdx::StickyOtherWritable as usize] = Some(b"30;42".to_vec());
        indicators[ColorIdx::ClrToEol as usize] = Some(b"\x1b[K".to_vec());
        Self {
            enabled,
            indicators,
            ext_list: Vec::new(),
            color_symlink_as_referent: false,
        }
    }

    fn is_colored(&self, idx: ColorIdx) -> bool {
        match &self.indicators[idx as usize] {
            None => false,
            Some(s) => {
                if s.is_empty() {
                    false
                } else if s.len() > 2 {
                    true
                } else {
                    s[0] != b'0' || s[s.len() - 1] != b'0'
                }
            }
        }
    }
}

fn known_term_type(term: &[u8]) -> bool {
    const KNOWN_TERMS: [&[u8]; 32] = [
        b"Eterm",
        b"ansi",
        b"*color*",
        b"con[0-9]*x[0-9]*",
        b"cons25",
        b"console",
        b"cygwin",
        b"dtterm",
        b"foot*",
        b"gnome*",
        b"hurd",
        b"jfbterm",
        b"konsole*",
        b"kterm",
        b"*direct*",
        b"linux",
        b"linux-c",
        b"mach-color",
        b"mach-gnu-color",
        b"mlterm",
        b"oka*",
        b"putty*",
        b"rxvt*",
        b"screen*",
        b"st",
        b"st-*",
        b"terminator",
        b"tmux*",
        b"vt100",
        b"wezterm*",
        b"xterm*",
        b"*256*",
    ];
    KNOWN_TERMS.iter().any(|pat| fnmatch_noflags(pat, term))
}

fn parse_funky_string(s: &[u8], pos: &mut usize, equals_end: bool) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    while *pos < s.len() {
        let b = s[*pos];
        if b == b':' || (equals_end && b == b'=') {
            return Ok(out);
        }
        if b == b'\\' {
            *pos += 1;
            if *pos >= s.len() {
                return Err(());
            }
            let esc = s[*pos];
            match esc {
                b'0'..=b'7' => {
                    let mut v = esc - b'0';
                    *pos += 1;
                    for _ in 0..2 {
                        if *pos < s.len() && (b'0'..=b'7').contains(&s[*pos]) {
                            v = v.wrapping_mul(8).wrapping_add(s[*pos] - b'0');
                            *pos += 1;
                        } else {
                            break;
                        }
                    }
                    out.push(v);
                }
                b'x' | b'X' => {
                    *pos += 1;
                    let mut v = 0u8;
                    let mut digits = 0;
                    while digits < 2 && *pos < s.len() {
                        let c = s[*pos];
                        let d = match c {
                            b'0'..=b'9' => c - b'0',
                            b'a'..=b'f' => c - b'a' + 10,
                            b'A'..=b'F' => c - b'A' + 10,
                            _ => break,
                        };
                        v = v.wrapping_mul(16).wrapping_add(d);
                        *pos += 1;
                        digits += 1;
                    }
                    if digits == 0 {
                        return Err(());
                    }
                    out.push(v);
                }
                _ => {
                    let ch = match esc {
                        b'a' => 0x07,
                        b'b' => 0x08,
                        b'e' => 0x1b,
                        b'f' => 0x0c,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'v' => 0x0b,
                        b'?' => 0x7f,
                        b'_' => b' ',
                        other => other,
                    };
                    out.push(ch);
                    *pos += 1;
                }
            }
        } else if b == b'^' {
            *pos += 1;
            if *pos >= s.len() {
                return Err(());
            }
            let c = s[*pos];
            if c == b'?' {
                out.push(0x7f);
            } else if (b'@'..=b'_').contains(&c) || (b'a'..=b'z').contains(&c) {
                out.push(c & 0x1f);
            } else {
                return Err(());
            }
            *pos += 1;
        } else {
            out.push(b);
            *pos += 1;
        }
    }
    Ok(out)
}

fn parse_ls_colors(program_name: &[u8], locale: LocaleKind, sys: &mut Sys) -> LsColors {
    let mut cfg = LsColors::defaults(true);
    let raw_env = sys.env_var(b"LS_COLORS").unwrap_or_default();
    if raw_env.is_empty() {
        let colorterm = sys.env_var(b"COLORTERM").unwrap_or_default();
        let term = sys.env_var(b"TERM").unwrap_or_default();
        if colorterm.is_empty() && !known_term_type(&term) {
            cfg.enabled = false;
        }
        return cfg;
    }

    let mut pos = 0usize;
    let mut unrecognized_prefix: Option<[u8; 2]> = None;
    let mut parse_failed = false;

    while pos < raw_env.len() {
        if raw_env[pos] == b':' {
            pos += 1;
            continue;
        }
        if raw_env[pos] == b'*' {
            pos += 1;
            let Ok(ext) = parse_funky_string(&raw_env, &mut pos, true) else {
                parse_failed = true;
                break;
            };
            if pos >= raw_env.len() || raw_env[pos] != b'=' {
                parse_failed = true;
                break;
            }
            pos += 1;
            let Ok(seq) = parse_funky_string(&raw_env, &mut pos, false) else {
                parse_failed = true;
                break;
            };
            cfg.ext_list.insert(
                0,
                ColorExt {
                    ext,
                    seq,
                    exact_match: false,
                    ignored: false,
                },
            );
        } else {
            let l0 = raw_env[pos];
            pos += 1;
            if pos >= raw_env.len() {
                parse_failed = true;
                break;
            }
            let l1 = raw_env[pos];
            pos += 1;
            if pos >= raw_env.len() || raw_env[pos] != b'=' {
                parse_failed = true;
                break;
            }
            pos += 1;
            if let Some(ind_idx) = INDICATOR_NAMES
                .iter()
                .position(|n| n[0] == l0 && n[1] == l1)
            {
                let Ok(val) = parse_funky_string(&raw_env, &mut pos, false) else {
                    parse_failed = true;
                    break;
                };
                cfg.indicators[ind_idx] = Some(val);
            } else {
                unrecognized_prefix = Some([l0, l1]);
                parse_failed = true;
                break;
            }
        }
    }

    if parse_failed {
        if let Some(pfx) = unrecognized_prefix {
            let mut m = Vec::from(&b"unrecognized prefix: "[..]);
            m.extend_from_slice(&quote_with_style(&pfx, QuotingStyle::Locale, locale));
            emit_stderr(sys, &format_error(program_name, None, &m));
        }
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"unparsable value for LS_COLORS environment variable",
            ),
        );
        return LsColors::defaults(false);
    }

    for i in 0..cfg.ext_list.len() {
        let mut case_ignored = false;
        let (ext1, seq1) = (cfg.ext_list[i].ext.clone(), cfg.ext_list[i].seq.clone());
        for j in (i + 1)..cfg.ext_list.len() {
            if cfg.ext_list[j].ignored || cfg.ext_list[j].ext.len() != ext1.len() {
                continue;
            }
            if cfg.ext_list[j].ext == ext1 {
                cfg.ext_list[j].ignored = true;
            } else if cfg.ext_list[j].ext.eq_ignore_ascii_case(&ext1) {
                if case_ignored {
                    cfg.ext_list[j].ignored = true;
                } else if cfg.ext_list[j].seq == seq1 {
                    cfg.ext_list[j].ignored = true;
                    case_ignored = true;
                } else {
                    cfg.ext_list[i].exact_match = true;
                    cfg.ext_list[j].exact_match = true;
                }
            }
        }
    }

    if cfg.indicators[ColorIdx::Link as usize].as_deref() == Some(b"target") {
        cfg.color_symlink_as_referent = true;
    }

    cfg
}

fn indicator_char(stat_ok: bool, mode: u32, d_type: u8, style: IndicatorStyle) -> Option<u8> {
    if style == IndicatorStyle::None {
        return None;
    }
    let ft = if stat_ok {
        mode & 0o170000
    } else {
        match d_type {
            DT_FIFO => 0o010000,
            DT_CHR => 0o020000,
            DT_DIR => 0o040000,
            DT_BLK => 0o060000,
            DT_REG => 0o100000,
            DT_LNK => 0o120000,
            DT_SOCK => 0o140000,
            _ => 0,
        }
    };
    match ft {
        0o040000 => Some(b'/'),
        0o120000 => (style != IndicatorStyle::Slash).then_some(b'@'),
        0o010000 => (style != IndicatorStyle::Slash).then_some(b'|'),
        0o140000 => (style != IndicatorStyle::Slash).then_some(b'='),
        0o100000 => {
            (stat_ok && style == IndicatorStyle::Classify && (mode & 0o111) != 0).then_some(b'*')
        }
        _ => None,
    }
}

fn locale_name_cmp(a: &[u8], b: &[u8], locale: LocaleKind) -> core::cmp::Ordering {
    fn key_primary(s: &[u8]) -> impl Iterator<Item = u8> + '_ {
        s.iter()
            .copied()
            .filter(|c| c.is_ascii_alphanumeric() || *c >= 0x80)
            .map(|c| c.to_ascii_lowercase())
    }
    if locale == LocaleKind::Posix {
        return a.cmp(b);
    }
    key_primary(a).cmp(key_primary(b)).then_with(|| a.cmp(b))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AclKind {
    None,
    Yes,
    LsmOnly,
    Unknown,
}

struct LsEntry {
    name: Vec<u8>,
    d_type: u8,
    stat: FileStat,
    stat_ok: bool,
    group_as_dir: bool,
    link_target: Option<Vec<u8>>,
    link_target_mode: u32,
    link_ok: i8, // 1 = ok/non-link, 0 = broken link, -1 = missing target for symlink_target
    has_capability: bool,
    acl: AclKind,
    absolute_name: Option<Vec<u8>>,
}

fn entry_timestamp(st: &FileStat, tk: TimeKind) -> (i64, i64) {
    match tk {
        TimeKind::Mtime => (st.mtime_sec, st.mtime_nsec),
        TimeKind::Ctime => (st.ctime_sec, st.ctime_nsec),
        TimeKind::Atime => (st.atime_sec, st.atime_nsec),
        TimeKind::Btime => (st.btime_sec.unwrap_or(st.mtime_sec), st.btime_nsec),
    }
}

fn entry_color<'a>(e: &LsEntry, symlink_target: bool, colors: &'a LsColors) -> Option<&'a [u8]> {
    if !colors.enabled {
        return None;
    }
    let (name, mode, stat_ok, link_ok, d_type) = if symlink_target {
        let nm = e.link_target.as_deref().unwrap_or(b"");
        let lok = if e.link_ok > 0 { 0i8 } else { -1i8 };
        (nm, e.link_target_mode, e.link_ok > 0, lok, DT_UNKNOWN)
    } else {
        let m = if !e.stat_ok {
            0
        } else if (e.stat.mode & 0o170000) == 0o120000
            && e.link_ok > 0
            && colors.color_symlink_as_referent
        {
            e.link_target_mode
        } else {
            e.stat.mode
        };
        (e.name.as_slice(), m, e.stat_ok, e.link_ok, e.d_type)
    };

    let mut idx = if link_ok == -1 && colors.is_colored(ColorIdx::Missing) {
        ColorIdx::Missing
    } else if !stat_ok {
        match d_type {
            DT_FIFO => ColorIdx::Fifo,
            DT_CHR => ColorIdx::Chr,
            DT_DIR => ColorIdx::Dir,
            DT_BLK => ColorIdx::Blk,
            DT_REG => ColorIdx::File,
            DT_LNK => ColorIdx::Link,
            DT_SOCK => ColorIdx::Sock,
            _ => ColorIdx::Orphan,
        }
    } else {
        match mode & 0o170000 {
            0o100000 => {
                if (mode & 0o4000) != 0 && colors.is_colored(ColorIdx::Setuid) {
                    ColorIdx::Setuid
                } else if (mode & 0o2000) != 0 && colors.is_colored(ColorIdx::Setgid) {
                    ColorIdx::Setgid
                } else if e.has_capability && !symlink_target {
                    ColorIdx::Cap
                } else if (mode & 0o111) != 0 && colors.is_colored(ColorIdx::Exec) {
                    ColorIdx::Exec
                } else if e.stat.nlink > 1
                    && colors.is_colored(ColorIdx::MultiHardlink)
                    && !symlink_target
                {
                    ColorIdx::MultiHardlink
                } else {
                    ColorIdx::File
                }
            }
            0o040000 => {
                if (mode & 0o1000) != 0
                    && (mode & 0o002) != 0
                    && colors.is_colored(ColorIdx::StickyOtherWritable)
                {
                    ColorIdx::StickyOtherWritable
                } else if (mode & 0o002) != 0 && colors.is_colored(ColorIdx::OtherWritable) {
                    ColorIdx::OtherWritable
                } else if (mode & 0o1000) != 0 && colors.is_colored(ColorIdx::Sticky) {
                    ColorIdx::Sticky
                } else {
                    ColorIdx::Dir
                }
            }
            0o120000 => ColorIdx::Link,
            0o010000 => ColorIdx::Fifo,
            0o140000 => ColorIdx::Sock,
            0o060000 => ColorIdx::Blk,
            0o020000 => ColorIdx::Chr,
            0o150000 => ColorIdx::Door,
            _ => ColorIdx::Orphan,
        }
    };

    if idx == ColorIdx::File {
        for ext in &colors.ext_list {
            if ext.ignored || ext.ext.len() > name.len() {
                continue;
            }
            let tail = &name[name.len() - ext.ext.len()..];
            let matched = if ext.exact_match {
                tail == ext.ext.as_slice()
            } else {
                tail.eq_ignore_ascii_case(&ext.ext)
            };
            if matched {
                return Some(ext.seq.as_slice());
            }
        }
    }

    if idx == ColorIdx::Link && link_ok <= 0 {
        if colors.color_symlink_as_referent || colors.is_colored(ColorIdx::Orphan) {
            idx = ColorIdx::Orphan;
        }
    }

    colors.indicators[idx as usize].as_deref()
}

fn push_indicator(out: &mut Vec<u8>, seq: &[u8], colors: &LsColors, used_color: &mut bool) {
    if !*used_color {
        *used_color = true;
        prep_non_filename_text(out, colors);
    }
    out.extend_from_slice(seq);
}

fn prep_non_filename_text(out: &mut Vec<u8>, colors: &LsColors) {
    if let Some(ec) = &colors.indicators[ColorIdx::End as usize] {
        out.extend_from_slice(ec);
    } else {
        if let Some(lc) = &colors.indicators[ColorIdx::Left as usize] {
            out.extend_from_slice(lc);
        }
        if let Some(rs) = &colors.indicators[ColorIdx::Reset as usize] {
            out.extend_from_slice(rs);
        }
        if let Some(rc) = &colors.indicators[ColorIdx::Right as usize] {
            out.extend_from_slice(rc);
        }
    }
}

fn restore_default_color(out: &mut Vec<u8>, colors: &LsColors, used_color: &mut bool) {
    if let Some(lc) = &colors.indicators[ColorIdx::Left as usize] {
        push_indicator(out, lc, colors, used_color);
    }
    if let Some(rc) = &colors.indicators[ColorIdx::Right as usize] {
        push_indicator(out, rc, colors, used_color);
    }
}

fn set_normal_color(out: &mut Vec<u8>, colors: &LsColors, used_color: &mut bool) {
    if colors.enabled && colors.is_colored(ColorIdx::Norm) {
        if let Some(lc) = &colors.indicators[ColorIdx::Left as usize] {
            push_indicator(out, lc, colors, used_color);
        }
        if let Some(no) = &colors.indicators[ColorIdx::Norm as usize] {
            push_indicator(out, no, colors, used_color);
        }
        if let Some(rc) = &colors.indicators[ColorIdx::Right as usize] {
            push_indicator(out, rc, colors, used_color);
        }
    }
}

fn print_color_indicator(
    out: &mut Vec<u8>,
    ind: Option<&[u8]>,
    colors: &LsColors,
    used_color: &mut bool,
) -> bool {
    let Some(code) = ind else {
        return false;
    };
    if colors.is_colored(ColorIdx::Norm) {
        restore_default_color(out, colors, used_color);
    }
    if let Some(lc) = &colors.indicators[ColorIdx::Left as usize] {
        push_indicator(out, lc, colors, used_color);
    }
    push_indicator(out, code, colors, used_color);
    if let Some(rc) = &colors.indicators[ColorIdx::Right as usize] {
        push_indicator(out, rc, colors, used_color);
    }
    true
}

fn file_escape_uri(raw: &[u8], convert_slashes: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    for &b in raw {
        if convert_slashes && b == b'/' {
            out.push(b'/');
        } else if matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~')
            || (convert_slashes && b == b'/')
        {
            out.push(b);
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push(b'%');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
    }
    out
}

fn normalize_logical_path(path: &[u8]) -> Vec<u8> {
    let mut comps: Vec<&[u8]> = Vec::new();
    for seg in path.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            comps.pop();
        } else {
            comps.push(seg);
        }
    }
    let mut out = Vec::new();
    if comps.is_empty() {
        out.push(b'/');
    } else {
        for c in comps {
            push_bytes!(out, b'/', c);
        }
    }
    out
}

fn join_path_bytes(base: &[u8], rel: &[u8]) -> Vec<u8> {
    if rel.starts_with(b"/") {
        return rel.to_vec();
    }
    let mut joined = base.to_vec();
    if !joined.ends_with(b"/") {
        joined.push(b'/');
    }
    joined.extend_from_slice(rel);
    joined
}

fn canonicalize_can_missing(path: &[u8], cwd: &[u8], sys: &mut View) -> Vec<u8> {
    let mut cur = if path.starts_with(b"/") {
        path.to_vec()
    } else {
        join_path_bytes(cwd, path)
    };
    for _ in 0..40 {
        let norm = normalize_logical_path(&cur);
        let mut prefix = Vec::new();
        let mut replaced = false;
        let parts: Vec<&[u8]> = norm
            .split(|&b| b == b'/')
            .filter(|s| !s.is_empty())
            .collect();
        for (idx, part) in parts.iter().enumerate() {
            push_bytes!(prefix, b'/', part);
            if let Ok(tgt) = sys.listing.readlink(&prefix) {
                let mut next = if tgt.starts_with(b"/") {
                    tgt
                } else {
                    let parent_len = prefix.iter().rposition(|&b| b == b'/').unwrap_or(0);
                    let parent = if parent_len == 0 {
                        b"/"
                    } else {
                        &prefix[..parent_len]
                    };
                    join_path_bytes(parent, &tgt)
                };
                for rem in &parts[idx + 1..] {
                    push_bytes!(next, b'/', rem);
                }
                cur = next;
                replaced = true;
                break;
            }
        }
        if !replaced {
            return norm;
        }
    }
    normalize_logical_path(&cur)
}

fn indent_columns(out: &mut Vec<u8>, mut from: usize, to: usize, tabsize: usize) {
    while from < to {
        if tabsize != 0 && to / tabsize > (from + 1) / tabsize {
            out.push(b'\t');
            from += tabsize - (from % tabsize);
        } else {
            out.push(b' ');
            from += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sort_entries(
    entries: &mut [LsEntry],
    sort_kind: SortKind,
    time_kind: TimeKind,
    reverse: bool,
    group_dirs_first: bool,
    locale: LocaleKind,
) {
    if sort_kind == SortKind::None {
        return;
    }
    entries.sort_by(|a, b| {
        if group_dirs_first && a.group_as_dir != b.group_as_dir {
            return b.group_as_dir.cmp(&a.group_as_dir);
        }
        let ord = match sort_kind {
            SortKind::None => core::cmp::Ordering::Equal,
            SortKind::Name => locale_name_cmp(&a.name, &b.name, locale),
            SortKind::Version => filevercmp(&a.name, &b.name),
            SortKind::Size => b
                .stat
                .size
                .cmp(&a.stat.size)
                .then_with(|| locale_name_cmp(&a.name, &b.name, locale)),
            SortKind::Time => {
                let (as_, an) = entry_timestamp(&a.stat, time_kind);
                let (bs, bn) = entry_timestamp(&b.stat, time_kind);
                bs.cmp(&as_)
                    .then_with(|| bn.cmp(&an))
                    .then_with(|| locale_name_cmp(&a.name, &b.name, locale))
            }
            SortKind::Extension => {
                fn ext_of(n: &[u8]) -> &[u8] {
                    if let Some(pos) = n.iter().rposition(|&c| c == b'.') {
                        if pos > 0 {
                            return &n[pos + 1..];
                        }
                    }
                    b""
                }
                locale_name_cmp(ext_of(&a.name), ext_of(&b.name), locale)
                    .then_with(|| locale_name_cmp(&a.name, &b.name, locale))
            }
            SortKind::Width => a
                .name
                .len()
                .cmp(&b.name.len())
                .then_with(|| locale_name_cmp(&a.name, &b.name, locale)),
        };
        if reverse { ord.reverse() } else { ord }
    });
}

struct LsConfig<'a> {
    format: LsFormat,
    ignore_mode: IgnoreMode,
    ignore_backups: bool,
    hide_pats: Vec<&'a [u8]>,
    ignore_pats: Vec<&'a [u8]>,
    deref: DerefMode,
    indicator: IndicatorStyle,
    quoting: QuotingStyle,
    qmark_funny: bool,
    qmark_nl: bool,
    align_var_quotes: bool,
    locale: LocaleKind,
    time_lang: Vec<u8>,
    thousands_sep: &'static [u8],
    sort_kind: SortKind,
    time_kind: TimeKind,
    time_style: TimeStyle,
    reverse: bool,
    group_dirs_first: bool,
    numeric_ids: bool,
    omit_owner: bool,
    omit_group: bool,
    show_author: bool,
    show_inode: bool,
    show_size_blocks: bool,
    block_opts: HumanOpts,
    file_opts: HumanOpts,
    line_width: usize,
    tabsize: usize,
    eol: u8,
    dired: bool,
    hyperlink: bool,
    hostname_esc: Vec<u8>,
    cwd: Vec<u8>,
    colors: LsColors,
    check_symlink_mode: bool,
    format_needs_stat: bool,
    format_needs_type: bool,
    format_needs_capability: bool,
    now_sec: i64,
    tz_rule: TzRule,
    passwd_db: Vec<u8>,
    group_db: Vec<u8>,
    used_color: bool,
    dired_offsets: Vec<(usize, usize)>,
    subdired_offsets: Vec<(usize, usize)>,
}

impl LsConfig<'_> {
    fn emit_dired_indent(&self, out: &mut Vec<u8>) {
        if self.dired {
            out.extend_from_slice(b"  ");
        }
    }
}

fn write_rendered_name(
    out: &mut Vec<u8>,
    raw: &[u8],
    quoted_buf: &[u8],
    pad_outer_space: bool,
    skip_quotes: bool,
    color_ind: Option<&[u8]>,
    abs_uri_path: Option<&[u8]>,
    start_col: usize,
    record_dired: bool,
    cfg: &mut LsConfig<'_>,
) -> usize {
    let qwidth = display_width(quoted_buf, cfg.locale);
    if pad_outer_space {
        out.push(b' ');
    }
    let _colored = if cfg.colors.enabled {
        print_color_indicator(out, color_ind, &cfg.colors, &mut cfg.used_color)
    } else {
        false
    };
    let used_color_here =
        cfg.colors.enabled && (color_ind.is_some() || cfg.colors.is_colored(ColorIdx::Norm));
    let outer_pair = skip_quotes && quoted_buf.len() >= 2;
    if outer_pair {
        out.push(quoted_buf[0]);
    }
    if let Some(abs) = abs_uri_path {
        let esc_path = file_escape_uri(abs, true);
        out.extend_from_slice(b"\x1b]8;;file://");
        out.extend_from_slice(&cfg.hostname_esc);
        if !esc_path.starts_with(b"/") {
            out.push(b'/');
        }
        push_bytes!(out, &esc_path, b"\x1b\\");
    }
    let start_pos = out.len();
    if outer_pair {
        out.extend_from_slice(&quoted_buf[1..quoted_buf.len() - 1]);
    } else {
        out.extend_from_slice(quoted_buf);
    }
    let end_pos = out.len();
    if record_dired && cfg.dired {
        cfg.dired_offsets.push((start_pos, end_pos));
    }
    if abs_uri_path.is_some() {
        out.extend_from_slice(b"\x1b]8;;\x1b\\");
    }
    if outer_pair {
        out.push(quoted_buf[quoted_buf.len() - 1]);
    }
    if used_color_here {
        prep_non_filename_text(out, &cfg.colors);
        if cfg.line_width > 0
            && (start_col / cfg.line_width
                != (start_col + qwidth.saturating_sub(1)) / cfg.line_width)
        {
            if let Some(cl) = &cfg.colors.indicators[ColorIdx::ClrToEol as usize] {
                out.extend_from_slice(cl);
            }
        }
    }
    let _ = raw;
    qwidth + usize::from(pad_outer_space)
}

fn format_long_size_field(st: &FileStat, stat_ok: bool, cfg: &LsConfig<'_>) -> Vec<u8> {
    if !stat_ok {
        return b"?".to_vec();
    }
    let ft = st.mode & 0o170000;
    if ft == 0o020000 || ft == 0o060000 {
        let maj = linux_major(st.rdev);
        let min = linux_minor(st.rdev);
        return format!("{maj}, {min}").into_bytes();
    }
    format_human_size(st.size.max(0) as u64, cfg.file_opts, cfg.thousands_sep)
}

fn format_blocks_field(e: &LsEntry, cfg: &LsConfig<'_>) -> Vec<u8> {
    if !e.stat_ok {
        return b"?".to_vec();
    }
    let bytes = (e.stat.blocks_512.max(0) as u64).saturating_mul(512);
    format_human_size(bytes, cfg.block_opts, cfg.thousands_sep)
}

fn name_extra_quoted(cfg: &LsConfig<'_>) -> &'static [u8] {
    let comma = cfg.format == LsFormat::WithCommas
        && matches!(
            cfg.quoting,
            QuotingStyle::Shell
                | QuotingStyle::ShellEscape
                | QuotingStyle::CMaybe
                | QuotingStyle::Escape
        );
    match (comma, cfg.indicator, cfg.quoting == QuotingStyle::Escape) {
        (true, IndicatorStyle::Classify | IndicatorStyle::FileType, true) => b" ,*=>@|",
        (true, IndicatorStyle::Slash, true) => b" ,/",
        (true, IndicatorStyle::None, true) => b" ,",
        (false, IndicatorStyle::Classify | IndicatorStyle::FileType, true) => b" *=>@|",
        (false, IndicatorStyle::Slash, true) => b" /",
        (false, IndicatorStyle::None, true) => b" ",
        (true, IndicatorStyle::Classify | IndicatorStyle::FileType, false) => b",*=>@|",
        (true, IndicatorStyle::Slash, false) => b",/",
        (true, IndicatorStyle::None, false) => b",",
        (false, IndicatorStyle::Classify | IndicatorStyle::FileType, false) => b"*=>@|",
        (false, IndicatorStyle::Slash, false) => b"/",
        (false, IndicatorStyle::None, false) => b"",
    }
}

fn render_entries(
    out: &mut Vec<u8>,
    entries: &[LsEntry],
    width_entries: &[LsEntry],
    cfg: &mut LsConfig<'_>,
    show_total: bool,
) {
    let extra = name_extra_quoted(cfg);
    let quoted_names: Vec<(Vec<u8>, bool)> = entries
        .iter()
        .map(|e| {
            quote_ls_name(
                &e.name,
                cfg.quoting,
                cfg.locale,
                extra,
                cfg.qmark_funny,
                cfg.qmark_nl,
            )
        })
        .collect();
    let some_quoted = cfg.align_var_quotes && quoted_names.iter().any(|(_, oq)| *oq);

    if show_total && (cfg.format == LsFormat::Long || cfg.show_size_blocks) {
        let tot_bytes: u64 = entries
            .iter()
            .filter(|e| e.stat_ok)
            .map(|e| (e.stat.blocks_512.max(0) as u64).saturating_mul(512))
            .sum();
        let tot_blocks = format_human_size(tot_bytes, cfg.block_opts, cfg.thousands_sep);
        cfg.emit_dired_indent(out);
        set_normal_color(out, &cfg.colors, &mut cfg.used_color);
        push_bytes!(out, b"total ", &tot_blocks);
        out.push(cfg.eol);
    }

    if cfg.format == LsFormat::Long {
        if entries.is_empty() {
            return;
        }

        let any_acl = entries.iter().any(|e| e.acl != AclKind::None);
        let mut ino_strs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut blk_strs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut nlink_strs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut owner_strs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut group_strs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut size_strs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());

        let mut max_ino = 0usize;
        let mut max_blk = 0usize;
        let mut max_nlink = 0usize;
        let mut max_owner = 0usize;
        let mut max_group = 0usize;
        let mut max_size = 0usize;

        let mut uid_cache: rustbox_core::fxhash::FxMap<u32, Vec<u8>> =
            rustbox_core::fxhash::FxMap::new();
        let mut gid_cache: rustbox_core::fxhash::FxMap<u32, Vec<u8>> =
            rustbox_core::fxhash::FxMap::new();

        for e in entries.iter().chain(width_entries) {
            let ino_s = if cfg.show_inode {
                if e.stat_ok {
                    format!("{}", e.stat.ino).into_bytes()
                } else {
                    b"?".to_vec()
                }
            } else {
                Vec::new()
            };
            max_ino = max_ino.max(ino_s.len());
            ino_strs.push(ino_s);

            let blk_s = if cfg.show_size_blocks {
                format_blocks_field(e, cfg)
            } else {
                Vec::new()
            };
            max_blk = max_blk.max(display_width(&blk_s, cfg.locale));
            blk_strs.push(blk_s);

            let nl_s = if e.stat_ok {
                format!("{}", e.stat.nlink).into_bytes()
            } else {
                b"?".to_vec()
            };
            max_nlink = max_nlink.max(nl_s.len());
            nlink_strs.push(nl_s);

            let ow_s = if !cfg.omit_owner {
                if !e.stat_ok {
                    b"?".to_vec()
                } else if cfg.numeric_ids {
                    format!("{}", e.stat.uid).into_bytes()
                } else {
                    uid_cache
                        .get_or_insert_with(e.stat.uid, || {
                            lookup_passwd_by_uid(&cfg.passwd_db, e.stat.uid)
                                .map(|r| r.name.to_vec())
                                .unwrap_or_else(|| format!("{}", e.stat.uid).into_bytes())
                        })
                        .clone()
                }
            } else {
                Vec::new()
            };
            max_owner = max_owner.max(display_width(&ow_s, cfg.locale));
            owner_strs.push(ow_s);

            let gr_s = if !cfg.omit_group {
                if !e.stat_ok {
                    b"?".to_vec()
                } else if cfg.numeric_ids {
                    format!("{}", e.stat.gid).into_bytes()
                } else {
                    gid_cache
                        .get_or_insert_with(e.stat.gid, || {
                            lookup_group_by_gid(&cfg.group_db, e.stat.gid)
                                .map(|g| g.to_vec())
                                .unwrap_or_else(|| format!("{}", e.stat.gid).into_bytes())
                        })
                        .clone()
                }
            } else {
                Vec::new()
            };
            max_group = max_group.max(display_width(&gr_s, cfg.locale));
            group_strs.push(gr_s);

            let sz_s = format_long_size_field(&e.stat, e.stat_ok, cfg);
            max_size = max_size.max(display_width(&sz_s, cfg.locale));
            size_strs.push(sz_s);
        }

        for (idx, e) in entries.iter().enumerate() {
            let line_start = out.len();
            cfg.emit_dired_indent(out);
            set_normal_color(out, &cfg.colors, &mut cfg.used_color);
            let mut vis_col = usize::from(cfg.dired) * 2;
            if cfg.show_inode {
                for _ in ino_strs[idx].len()..max_ino {
                    out.push(b' ');
                }
                push_bytes!(out, &ino_strs[idx], b' ');
                vis_col += max_ino + 1;
            }
            if cfg.show_size_blocks {
                let bw = display_width(&blk_strs[idx], cfg.locale);
                for _ in bw..max_blk {
                    out.push(b' ');
                }
                push_bytes!(out, &blk_strs[idx], b' ');
                vis_col += max_blk + 1;
            }
            if e.stat_ok {
                out.extend_from_slice(&format_mode_string(e.stat.mode));
            } else {
                out.extend_from_slice(b"?---------");
            }
            vis_col += 10;
            if any_acl {
                let ch = match e.acl {
                    AclKind::Yes => b'+',
                    AclKind::LsmOnly => b'.',
                    AclKind::Unknown => b'?',
                    AclKind::None => b' ',
                };
                out.push(ch);
                vis_col += 1;
            }
            out.push(b' ');
            vis_col += 1;

            for _ in nlink_strs[idx].len()..max_nlink {
                out.push(b' ');
            }
            push_bytes!(out, &nlink_strs[idx], b' ');
            vis_col += max_nlink + 1;

            if !cfg.omit_owner {
                let ow = display_width(&owner_strs[idx], cfg.locale);
                out.extend_from_slice(&owner_strs[idx]);
                for _ in ow..max_owner {
                    out.push(b' ');
                }
                out.push(b' ');
                vis_col += max_owner + 1;
            }
            if !cfg.omit_group {
                let gw = display_width(&group_strs[idx], cfg.locale);
                out.extend_from_slice(&group_strs[idx]);
                for _ in gw..max_group {
                    out.push(b' ');
                }
                out.push(b' ');
                vis_col += max_group + 1;
            }
            if cfg.show_author {
                let ow = display_width(&owner_strs[idx], cfg.locale);
                out.extend_from_slice(&owner_strs[idx]);
                for _ in ow..max_owner {
                    out.push(b' ');
                }
                out.push(b' ');
                vis_col += max_owner + 1;
            }
            let sw = display_width(&size_strs[idx], cfg.locale);
            for _ in sw..max_size {
                out.push(b' ');
            }
            push_bytes!(out, &size_strs[idx], b' ');
            vis_col += max_size + 1;

            let time_bytes = if e.stat_ok {
                let (ts, tns) = entry_timestamp(&e.stat, cfg.time_kind);
                format_ls_time(
                    ts,
                    tns,
                    cfg.now_sec,
                    &cfg.time_style,
                    cfg.locale,
                    &cfg.time_lang,
                    &cfg.tz_rule,
                )
            } else {
                b"            ?".to_vec()
            };
            vis_col += display_width(&time_bytes, cfg.locale) + 1;
            push_bytes!(out, &time_bytes, b' ');

            let _ = line_start;
            let (ref qn, oq) = quoted_names[idx];
            let pad = some_quoted && !oq;
            let skip_q = some_quoted && !pad && cfg.hyperlink;
            let color_ind = entry_color(e, false, &cfg.colors).map(|s| s.to_vec());
            let abs = e.absolute_name.as_deref().map(|a| a.to_vec());
            let nw = write_rendered_name(
                out,
                &e.name,
                qn,
                pad,
                skip_q,
                color_ind.as_deref(),
                abs.as_deref(),
                vis_col,
                true,
                cfg,
            );
            vis_col += nw;

            if let Some(tgt) = &e.link_target {
                out.extend_from_slice(b" -> ");
                vis_col += 4;
                let (qtgt, _) = quote_ls_name(
                    tgt,
                    cfg.quoting,
                    cfg.locale,
                    extra,
                    cfg.qmark_funny,
                    cfg.qmark_nl,
                );
                let tgt_ind = entry_color(e, true, &cfg.colors).map(|s| s.to_vec());
                let tw = write_rendered_name(
                    out,
                    tgt,
                    &qtgt,
                    false,
                    false,
                    tgt_ind.as_deref(),
                    None,
                    vis_col,
                    false,
                    cfg,
                );
                let _ = tw;
                if e.link_ok > 0 && cfg.indicator != IndicatorStyle::Slash {
                    if let Some(ind) =
                        indicator_char(true, e.link_target_mode, DT_UNKNOWN, cfg.indicator)
                    {
                        out.push(ind);
                    }
                }
            } else if let Some(ind) =
                indicator_char(e.stat_ok, e.stat.mode, e.d_type, cfg.indicator)
            {
                out.push(ind);
            }
            out.push(cfg.eol);
        }
        return;
    }

    if entries.is_empty() {
        return;
    }

    let ino_strs: Vec<Vec<u8>> = if cfg.show_inode {
        entries
            .iter()
            .map(|e| {
                if e.stat_ok {
                    format!("{}", e.stat.ino).into_bytes()
                } else {
                    b"?".to_vec()
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let max_ino = ino_strs.iter().map(|s| s.len()).max().unwrap_or(0);

    let blk_strs: Vec<Vec<u8>> = if cfg.show_size_blocks {
        entries
            .iter()
            .map(|e| format_blocks_field(e, cfg))
            .collect()
    } else {
        Vec::new()
    };
    let max_blk = blk_strs
        .iter()
        .map(|s| display_width(s, cfg.locale))
        .max()
        .unwrap_or(0);

    struct Cell {
        width: usize,
        pad_name: bool,
    }
    let mut cells: Vec<Cell> = Vec::with_capacity(entries.len());
    for (idx, e) in entries.iter().enumerate() {
        let mut w = 0usize;
        if cfg.show_inode {
            w += if cfg.format == LsFormat::WithCommas {
                ino_strs[idx].len()
            } else {
                max_ino
            } + 1;
        }
        if cfg.show_size_blocks {
            let bw = if cfg.format == LsFormat::WithCommas {
                display_width(&blk_strs[idx], cfg.locale)
            } else {
                max_blk
            };
            w += bw + 1;
        }
        let (ref qn, oq) = quoted_names[idx];
        let pad_name = some_quoted && !oq;
        w += display_width(qn, cfg.locale) + usize::from(pad_name);
        if indicator_char(e.stat_ok, e.stat.mode, e.d_type, cfg.indicator).is_some() {
            w += 1;
        }
        cells.push(Cell { width: w, pad_name });
    }

    let emit_cell =
        |out: &mut Vec<u8>, idx: usize, start_col: usize, cfg: &mut LsConfig<'_>| -> usize {
            set_normal_color(out, &cfg.colors, &mut cfg.used_color);
            let mut col = start_col;
            if cfg.show_inode {
                if cfg.format != LsFormat::WithCommas {
                    for _ in ino_strs[idx].len()..max_ino {
                        out.push(b' ');
                        col += 1;
                    }
                }
                push_bytes!(out, &ino_strs[idx], b' ');
                col += ino_strs[idx].len() + 1;
            }
            if cfg.show_size_blocks {
                let bw = display_width(&blk_strs[idx], cfg.locale);
                if cfg.format != LsFormat::WithCommas {
                    for _ in bw..max_blk {
                        out.push(b' ');
                        col += 1;
                    }
                }
                push_bytes!(out, &blk_strs[idx], b' ');
                col += bw + 1;
            }
            let e = &entries[idx];
            let (ref qn, _) = quoted_names[idx];
            let pad = cells[idx].pad_name;
            let skip_q = some_quoted && !pad && cfg.hyperlink;
            let color_ind = entry_color(e, false, &cfg.colors).map(|s| s.to_vec());
            let abs = e.absolute_name.as_deref().map(|a| a.to_vec());
            let nw = write_rendered_name(
                out,
                &e.name,
                qn,
                pad,
                skip_q,
                color_ind.as_deref(),
                abs.as_deref(),
                col,
                false,
                cfg,
            );
            col += nw;
            if let Some(ind) = indicator_char(e.stat_ok, e.stat.mode, e.d_type, cfg.indicator) {
                out.push(ind);
                col += 1;
            }
            col - start_col
        };

    match cfg.format {
        LsFormat::SingleColumn => {
            for idx in 0..entries.len() {
                emit_cell(out, idx, 0, cfg);
                out.push(cfg.eol);
            }
        }
        LsFormat::WithCommas => {
            let mut col = 0usize;
            for idx in 0..entries.len() {
                if idx > 0 {
                    let sep_w = cells[idx].width + usize::from(idx + 1 < entries.len());
                    if cfg.line_width > 0 && col + 2 + sep_w > cfg.line_width {
                        out.push(b',');
                        out.push(cfg.eol);
                        col = 0;
                    } else {
                        out.extend_from_slice(b", ");
                        col += 2;
                    }
                }
                col += emit_cell(out, idx, col, cfg);
            }
            out.push(cfg.eol);
        }
        LsFormat::ManyPerLine | LsFormat::Horizontal => {
            if cfg.line_width == 0 {
                let mut col = 0usize;
                for idx in 0..entries.len() {
                    if idx > 0 {
                        out.extend_from_slice(b"  ");
                        col += 2;
                    }
                    col += emit_cell(out, idx, col, cfg);
                }
                out.push(cfg.eol);
                return;
            }
            let n = cells.len();
            let horizontal = cfg.format == LsFormat::Horizontal;
            let mut chosen_cols = 1usize;
            let max_cols = (cfg.line_width / 3 + usize::from(cfg.line_width % 3 != 0))
                .max(1)
                .min(n);
            let mut col_w = alloc::vec![0usize; max_cols];
            for ncols in (1..=max_cols).rev() {
                let nrows = n.div_ceil(ncols);
                col_w[..ncols].fill(0);
                let mut total_w = ncols.saturating_sub(1) * 2;
                let mut fits = true;
                for i in 0..n {
                    let c = if horizontal { i % ncols } else { i / nrows };
                    let w = cells[i].width;
                    if w > col_w[c] {
                        total_w += w - col_w[c];
                        col_w[c] = w;
                        if cfg.line_width != 0 && ncols > 1 && total_w > cfg.line_width {
                            fits = false;
                            break;
                        }
                    }
                }
                if fits || ncols == 1 {
                    chosen_cols = ncols;
                    col_w.truncate(ncols);
                    break;
                }
            }
            let chosen_widths = col_w;
            let nrows = n.div_ceil(chosen_cols);
            for r in 0..nrows {
                let mut pos = 0usize;
                for c in 0..chosen_cols {
                    let idx = if horizontal {
                        r * chosen_cols + c
                    } else {
                        c * nrows + r
                    };
                    if idx >= n {
                        continue;
                    }
                    let has_next = if horizontal {
                        c + 1 < chosen_cols && (r * chosen_cols + c + 1) < n
                    } else {
                        c + 1 < chosen_cols && ((c + 1) * nrows + r) < n
                    };
                    let written_w = emit_cell(out, idx, pos, cfg);
                    pos += written_w;
                    if has_next {
                        let target = pos - written_w + chosen_widths[c] + 2;
                        indent_columns(out, pos, target, cfg.tabsize);
                        pos = target;
                    }
                }
                out.push(cfg.eol);
            }
        }
        LsFormat::Long => unreachable!(),
    }
}

fn ignorable_traversal_errno(errno: i32) -> bool {
    matches!(errno, 2 | 20 | 116)
}

fn should_hide(name: &[u8], cfg: &LsConfig<'_>) -> bool {
    if name == b"." || name == b".." {
        return cfg.ignore_mode != IgnoreMode::Minimal;
    }
    if name.starts_with(b".") && cfg.ignore_mode == IgnoreMode::Default {
        return true;
    }
    if cfg.ignore_backups && name.ends_with(b"~") {
        return true;
    }
    if cfg.ignore_mode == IgnoreMode::Default {
        for pat in &cfg.hide_pats {
            if fnmatch_noflags(pat, name) {
                return true;
            }
        }
    }
    for pat in &cfg.ignore_pats {
        if fnmatch_noflags(pat, name) {
            return true;
        }
    }
    false
}

fn link_target_full_path(full_path: &[u8], target: &[u8]) -> Vec<u8> {
    if target.starts_with(b"/") {
        return target.to_vec();
    }
    if let Some(pos) = full_path.iter().rposition(|&b| b == b'/') {
        let dir = if pos == 0 { b"/" } else { &full_path[..pos] };
        join_path_bytes(dir, target)
    } else {
        target.to_vec()
    }
}

fn detect_acl(full_path: &[u8], is_sym: bool, do_deref: bool, sys: &mut View) -> AclKind {
    let names = match sys.listing.xattr_names(full_path, do_deref) {
        Ok(n) => n,
        Err(13) => return AclKind::Unknown,
        Err(_) => return AclKind::None,
    };
    let mut has_acl = false;
    let mut has_lsm = false;
    for n in names {
        if !is_sym && (n == b"system.posix_acl_access" || n == b"system.posix_acl_default") {
            has_acl = true;
        } else if n == b"security.selinux" {
            has_lsm = true;
        }
    }
    if has_acl {
        AclKind::Yes
    } else if has_lsm {
        AclKind::LsmOnly
    } else {
        AclKind::None
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FileStat {
    dev: u64,
    ino: u64,
    nlink: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    size: i64,
    blocks_512: i64,
    atime_sec: i64,
    atime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    btime_sec: Option<i64>,
    btime_nsec: i64,
}
impl From<Status> for FileStat {
    fn from(s: Status) -> Self {
        Self {
            dev: device(s.stx_dev_major, s.stx_dev_minor),
            ino: s.stx_ino,
            nlink: u64::from(s.stx_nlink),
            mode: u32::from(s.stx_mode),
            uid: s.stx_uid,
            gid: s.stx_gid,
            rdev: device(s.stx_rdev_major, s.stx_rdev_minor),
            size: s.stx_size as i64,
            blocks_512: s.stx_blocks as i64,
            atime_sec: s.stx_atime.tv_sec,
            mtime_sec: s.stx_mtime.tv_sec,
            ctime_sec: s.stx_ctime.tv_sec,
            btime_sec: (s.stx_mask & 0x800 != 0).then_some(s.stx_btime.tv_sec),
            atime_nsec: s.stx_atime.tv_nsec.into(),
            mtime_nsec: s.stx_mtime.tv_nsec.into(),
            ctime_nsec: s.stx_ctime.tv_nsec.into(),
            btime_nsec: s.stx_btime.tv_nsec.into(),
        }
    }
}
struct View<'a> {
    listing: Listing,
    sys: &'a mut Sys,
}
impl Deref for View<'_> {
    type Target = Sys;
    fn deref(&self) -> &Sys {
        self.sys
    }
}
impl DerefMut for View<'_> {
    fn deref_mut(&mut self) -> &mut Sys {
        self.sys
    }
}
impl View<'_> {
    fn stat(&self, p: &[u8], follow: bool) -> Result<FileStat, i32> {
        self.listing.stat(p, follow).map(FileStat::from)
    }
}

fn stat_entry_with_type(
    full_path: &[u8],
    display_name: &[u8],
    d_type: u8,
    pre_stat: Option<FileStat>,
    is_cli: bool,
    cfg: &LsConfig<'_>,
    program_name: &[u8],
    exit_status: &mut i32,
    sys: &mut View,
) -> Option<LsEntry> {
    let is_reg_type = d_type == DT_REG || d_type == DT_UNKNOWN;
    let is_dir_type = d_type == DT_DIR || d_type == DT_UNKNOWN;
    let is_sym_type = d_type == DT_LNK || d_type == DT_UNKNOWN;

    let check_stat = is_cli
        || cfg.hyperlink
        || cfg.show_inode
        || cfg.format_needs_stat
        || (cfg.format_needs_type && d_type == DT_UNKNOWN)
        || (is_dir_type
            && cfg.colors.enabled
            && (cfg.colors.is_colored(ColorIdx::OtherWritable)
                || cfg.colors.is_colored(ColorIdx::Sticky)
                || cfg.colors.is_colored(ColorIdx::StickyOtherWritable)))
        || ((cfg.show_inode || cfg.format_needs_type)
            && is_sym_type
            && (cfg.deref == DerefMode::Always
                || cfg.colors.color_symlink_as_referent
                || cfg.check_symlink_mode))
        || (is_reg_type
            && (cfg.indicator == IndicatorStyle::Classify
                || (cfg.colors.enabled
                    && (cfg.colors.is_colored(ColorIdx::Exec)
                        || cfg.colors.is_colored(ColorIdx::Setuid)
                        || cfg.colors.is_colored(ColorIdx::Setgid)
                        || cfg.colors.is_colored(ColorIdx::MultiHardlink)))));

    let absolute_name = if cfg.hyperlink {
        Some(canonicalize_can_missing(full_path, &cfg.cwd, sys))
    } else {
        None
    };

    if !check_stat && pre_stat.is_none() {
        let has_capability = if cfg.format_needs_capability && d_type == DT_REG {
            sys.listing.has_capability(full_path, false)
        } else {
            false
        };
        return Some(LsEntry {
            name: display_name.to_vec(),
            d_type,
            stat: FileStat::default(),
            stat_ok: false,
            group_as_dir: d_type == DT_DIR,
            link_target: None,
            link_target_mode: 0,
            link_ok: 1,
            has_capability,
            acl: AclKind::None,
            absolute_name,
        });
    }

    let mut do_deref = false;
    let stat_res = if let Some(st) = pre_stat {
        do_deref = matches!(cfg.deref, DerefMode::Always | DerefMode::CliArgs);
        Ok(st)
    } else {
        match cfg.deref {
            DerefMode::Always => {
                do_deref = true;
                sys.stat(full_path, true)
            }
            DerefMode::CliArgs | DerefMode::CliSymlinkToDir if is_cli => {
                do_deref = true;
                let r = sys.stat(full_path, true);
                if cfg.deref == DerefMode::CliArgs {
                    r
                } else {
                    let need_lstat = match &r {
                        Ok(s) => (s.mode & 0o170000) != 0o040000,
                        Err(e) => *e == 2 || *e == 40,
                    };
                    if need_lstat {
                        do_deref = false;
                        sys.stat(full_path, false)
                    } else {
                        r
                    }
                }
            }
            _ => sys.stat(full_path, false),
        }
    };

    let st = match stat_res {
        Ok(s) => s,
        Err(errno) => {
            if !is_cli && ignorable_traversal_errno(errno) {
                let dangling_link = do_deref && is_sym_type && sys.stat(full_path, false).is_ok();
                if !dangling_link {
                    return None;
                }
            }
            let mut msg = Vec::from(&b"cannot access "[..]);
            msg.extend_from_slice(&quote_with_style(
                full_path,
                QuotingStyle::ShellEscapeAlways,
                cfg.locale,
            ));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            *exit_status = (*exit_status).max(if is_cli { LS_FAILURE } else { LS_MINOR_PROBLEM });
            if is_cli {
                return None;
            }
            return Some(LsEntry {
                name: display_name.to_vec(),
                d_type,
                stat: FileStat::default(),
                stat_ok: false,
                group_as_dir: false,
                link_target: None,
                link_target_mode: 0,
                link_ok: 0,
                has_capability: false,
                acl: AclKind::None,
                absolute_name,
            });
        }
    };

    let is_sym = (st.mode & 0o170000) == 0o120000;
    let eff_dtype = match st.mode & 0o170000 {
        0o010000 => DT_FIFO,
        0o020000 => DT_CHR,
        0o040000 => DT_DIR,
        0o060000 => DT_BLK,
        0o100000 => DT_REG,
        0o120000 => DT_LNK,
        0o140000 => DT_SOCK,
        _ => d_type,
    };

    let link_target = if cfg.format == LsFormat::Long && is_sym {
        sys.listing.readlink(full_path).ok()
    } else {
        None
    };

    let mut link_ok: i8 = 1;
    let mut link_target_mode = 0u32;
    if is_sym
        && (cfg.check_symlink_mode
            || (link_target.is_some()
                && matches!(
                    cfg.indicator,
                    IndicatorStyle::FileType | IndicatorStyle::Classify
                )))
    {
        let tgt_stat = match sys.stat(full_path, true) {
            Ok(ts) => Some(ts),
            Err(_) => {
                if let Some(ref rel) = link_target {
                    sys.stat(&link_target_full_path(full_path, rel), true).ok()
                } else {
                    None
                }
            }
        };
        if let Some(ts) = tgt_stat {
            link_target_mode = ts.mode;
            link_ok = 1;
        } else {
            link_ok = 0;
        }
    }

    let group_as_dir = (st.mode & 0o170000) == 0o040000
        || (is_sym && link_ok > 0 && (link_target_mode & 0o170000) == 0o040000);

    let has_capability = if cfg.format_needs_capability && eff_dtype == DT_REG {
        sys.listing.has_capability(full_path, do_deref)
    } else {
        false
    };

    let acl = if cfg.format == LsFormat::Long {
        detect_acl(full_path, is_sym, do_deref, sys)
    } else {
        AclKind::None
    };

    Some(LsEntry {
        name: display_name.to_vec(),
        d_type: eff_dtype,
        stat: st,
        stat_ok: true,
        group_as_dir,
        link_target,
        link_target_mode,
        link_ok,
        has_capability,
        acl,
        absolute_name,
    })
}

#[allow(clippy::too_many_arguments)]
fn list_directory(
    dir_path: &[u8],
    print_header: bool,
    recursive: bool,
    cfg: &mut LsConfig<'_>,
    out: &mut Vec<u8>,
    first_section: &mut bool,
    exit_status: &mut i32,
    program_name: &[u8],
    is_cli: bool,
    active_dirs: &mut BTreeSet<(u64, u64)>,
    sys: &mut View,
) -> Result<(), i32> {
    if active_dirs.len() >= 128 {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"recursive directory depth exceeds 128"),
        );
        *exit_status = LS_FAILURE;
        return Ok(());
    }
    let mut visited_key: Option<(u64, u64)> = None;
    if recursive {
        if let Ok(dst) = sys.stat(dir_path, is_cli || cfg.deref == DerefMode::Always) {
            let k = (dst.dev, dst.ino);
            if !active_dirs.insert(k) {
                let mut msg = quote_with_style(dir_path, QuotingStyle::ShellEscape, cfg.locale);
                msg.extend_from_slice(b": not listing already-listed directory");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                *exit_status = (*exit_status).max(LS_FAILURE);
                return Ok(());
            }
            visited_key = Some(k);
        }
    }

    let raw_entries = match sys
        .listing
        .read_dir(dir_path, cfg.ignore_mode == IgnoreMode::Minimal)
    {
        Ok(e) => e,
        Err(errno) => {
            if let Some(k) = visited_key {
                active_dirs.remove(&k);
            }
            if is_cli || !ignorable_traversal_errno(errno) {
                let mut msg = Vec::from(&b"cannot open directory "[..]);
                msg.extend_from_slice(&quote_with_style(
                    dir_path,
                    QuotingStyle::ShellEscapeAlways,
                    cfg.locale,
                ));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                *exit_status =
                    (*exit_status).max(if is_cli { LS_FAILURE } else { LS_MINOR_PROBLEM });
            }
            return Ok(());
        }
    };

    let mut filtered: Vec<(Vec<u8>, u8)> = Vec::with_capacity(raw_entries.len() + 2);
    for (n, dt) in raw_entries {
        if !should_hide(&n, cfg) {
            filtered.push((n, dt));
        }
    }

    let mut entries: Vec<LsEntry> = Vec::with_capacity(filtered.len());
    for (name, dt) in filtered {
        let mut full = dir_path.to_vec();
        if !full.ends_with(b"/") {
            full.push(b'/');
        }
        full.extend_from_slice(&name);
        if let Some(ent) = stat_entry_with_type(
            &full,
            &name,
            dt,
            None,
            false,
            cfg,
            program_name,
            exit_status,
            sys,
        ) {
            entries.push(ent);
        }
    }

    sort_entries(
        &mut entries,
        cfg.sort_kind,
        cfg.time_kind,
        cfg.reverse,
        cfg.group_dirs_first,
        cfg.locale,
    );

    if !*first_section {
        out.push(b'\n');
    }
    *first_section = false;
    if print_header {
        cfg.emit_dired_indent(out);
        let dir_extra: &[u8] = if cfg.quoting == QuotingStyle::Escape {
            b" :"
        } else {
            b":"
        };
        let (qdir, oq) = quote_ls_name(
            dir_path,
            cfg.quoting,
            cfg.locale,
            dir_extra,
            cfg.qmark_funny,
            cfg.qmark_nl,
        );
        let abs_hdr = if cfg.hyperlink {
            Some(canonicalize_can_missing(dir_path, &cfg.cwd, sys))
        } else {
            None
        };
        if let Some(abs) = abs_hdr {
            let esc = file_escape_uri(&abs, true);
            out.extend_from_slice(b"\x1b]8;;file://");
            out.extend_from_slice(&cfg.hostname_esc);
            if !esc.starts_with(b"/") {
                out.push(b'/');
            }
            push_bytes!(out, &esc, b"\x1b\\");
        }
        let _ = oq;
        let hdr_start = out.len();
        out.extend_from_slice(&qdir);
        let hdr_end = out.len();
        if cfg.dired {
            cfg.subdired_offsets.push((hdr_start, hdr_end));
        }
        if cfg.hyperlink {
            out.extend_from_slice(b"\x1b]8;;\x1b\\");
        }
        out.extend_from_slice(b":\n");
    }
    render_entries(
        out,
        &entries,
        &[],
        cfg,
        cfg.format == LsFormat::Long || cfg.show_size_blocks,
    );

    if recursive && !cfg.dired {
        write_stdout_checked(sys, program_name, out, LS_FAILURE)?;
        out.clear();
    }
    if recursive {
        let mut subdirs: Vec<Vec<u8>> = Vec::new();
        for e in &entries {
            if e.name == b"." || e.name == b".." {
                continue;
            }
            let is_dir = if e.stat_ok {
                (e.stat.mode & 0o170000) == 0o040000
            } else {
                e.d_type == DT_DIR
            };
            if is_dir {
                let mut sub = dir_path.to_vec();
                if !sub.ends_with(b"/") {
                    sub.push(b'/');
                }
                sub.extend_from_slice(&e.name);
                subdirs.push(sub);
            }
        }
        for sub in subdirs {
            list_directory(
                &sub,
                true,
                true,
                cfg,
                out,
                first_section,
                exit_status,
                program_name,
                false,
                active_dirs,
                sys,
            )?;
        }
    }

    if let Some(k) = visited_key {
        active_dirs.remove(&k);
    }
    Ok(())
}

fn parse_c_uint_auto(raw: &[u8]) -> Result<u64, bool> {
    if raw.is_empty() || raw.starts_with(b"-") || raw.starts_with(b"+") {
        return Err(false);
    }
    let (radix, digits) =
        if let Some(rest) = raw.strip_prefix(b"0x").or_else(|| raw.strip_prefix(b"0X")) {
            (16u64, rest)
        } else if raw.len() > 1 && raw.starts_with(b"0") {
            (8u64, &raw[1..])
        } else {
            (10u64, raw)
        };
    if digits.is_empty() {
        return Err(false);
    }
    let mut acc = 0u64;
    let mut overflow = false;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' if radix == 16 => b - b'a' + 10,
            b'A'..=b'F' if radix == 16 => b - b'A' + 10,
            _ => return Err(false),
        };
        if u64::from(d) >= radix {
            return Err(false);
        }
        if let Some(next) = acc
            .checked_mul(radix)
            .and_then(|v| v.checked_add(u64::from(d)))
        {
            acc = next;
        } else {
            overflow = true;
        }
    }
    if overflow { Err(true) } else { Ok(acc) }
}

fn emit_time_style_invalid(
    program_name: &[u8],
    raw: &[u8],
    ambig: bool,
    locale: LocaleKind,
    sys: &mut Sys,
) {
    let mut msg = Vec::new();
    push_bytes!(
        msg,
        if ambig {
            b"ambiguous argument ".as_slice()
        } else {
            b"invalid argument "
        },
        &quote_with_style(raw, QuotingStyle::Locale, locale),
        b" for 'time style'\n"
    );
    msg.extend_from_slice(
        concat!(
            "Valid arguments are:\n",
            "  - [posix-]full-iso\n",
            "  - [posix-]long-iso\n",
            "  - [posix-]iso\n",
            "  - [posix-]locale\n",
            "  - +FORMAT (e.g., +%H:%M) for a 'date'-style format",
        )
        .as_bytes(),
    );
    let mut full = format_error(program_name, None, &msg);
    append_try_help(&mut full, program_name);
    emit_stderr(sys, &full);
}

fn parse_time_style_env_or_cli(raw: &[u8], posix_time: bool) -> Result<TimeStyle, bool> {
    let mut s = raw;
    let mut had_posix = false;
    while let Some(rest) = s.strip_prefix(b"posix-") {
        had_posix = true;
        s = rest;
    }
    if had_posix && posix_time {
        return Ok(TimeStyle::Locale);
    }
    if let Some(fmt) = s.strip_prefix(b"+") {
        let mut nl_count = 0usize;
        for &b in fmt {
            if b == b'\n' {
                nl_count += 1;
            }
        }
        if nl_count > 1 {
            return Err(false);
        }
        return Ok(TimeStyle::Custom(fmt.to_vec()));
    }
    const STYLES: [(&[u8], u8); 4] = [
        (b"full-iso", 0),
        (b"long-iso", 1),
        (b"iso", 2),
        (b"locale", 3),
    ];
    match argmatch(s, &STYLES) {
        Ok(0) => Ok(TimeStyle::FullIso),
        Ok(1) => Ok(TimeStyle::LongIso),
        Ok(2) => Ok(TimeStyle::Iso),
        Ok(_) => Ok(TimeStyle::Locale),
        Err(ArgMatchError::Ambiguous) => Err(true),
        Err(ArgMatchError::Invalid) => Err(false),
    }
}

pub(crate) fn run_with_personality(
    pers: LsPersonality,
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut Sys,
) -> i32 {
    let locale = current_locale(sys);
    let mut all_specs = SPECS.to_vec();
    all_specs.push(ONE_SPEC);

    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &all_specs,
        GetoptMode::Permute,
        locale,
        LS_FAILURE,
        sys
    );

    let stdout_tty = sys.is_tty(1);
    let mut format_opt: Option<LsFormat> = None;
    let mut ignore_mode = IgnoreMode::Default;
    let mut ignore_backups = false;
    let mut hide_pats: Vec<&[u8]> = Vec::new();
    let mut ignore_pats: Vec<&[u8]> = Vec::new();
    let mut dir_as_file = false;
    let mut deref = DerefMode::Undefined;
    let mut indicator = IndicatorStyle::None;
    let mut sort_opt: Option<SortKind> = None;
    let mut time_kind = TimeKind::Mtime;
    let mut explicit_time = false;
    let mut time_style_opt: Option<&[u8]> = None;
    let mut reverse = false;
    let mut recursive = false;
    let mut group_dirs_first = false;
    let mut numeric_ids = false;
    let mut omit_owner = false;
    let mut omit_group = false;
    let mut show_author = false;
    let mut show_inode = false;
    let mut show_size_blocks = false;
    let mut kibibytes_specified = false;
    let mut cli_block_opts: Option<HumanOpts> = None;
    let mut width_opt: Option<usize> = None;
    let mut tabsize_opt: Option<usize> = None;
    let mut eol = b'\n';
    let mut dired = false;
    let mut hyperlink = false;
    let mut print_with_color = false;
    let mut hide_control_chars_opt: Option<bool> = None;
    let mut quoting_opt: Option<QuotingStyle> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name, pers),
                    LS_FAILURE,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version(
                        core::str::from_utf8(program_name).unwrap_or("ls"),
                        &["Richard M. Stallman", "David MacKenzie"],
                    ),
                    LS_FAILURE,
                );
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => ignore_mode = IgnoreMode::Minimal,
                x if x == b'A' as i32 => ignore_mode = IgnoreMode::AlmostAll,
                AUTHOR_VAL => show_author = true,
                x if x == b'b' as i32 => quoting_opt = Some(QuotingStyle::Escape),
                BLOCK_SIZE_VAL => {
                    let raw = arg.unwrap_or_default();
                    match parse_human_opts_spec(raw) {
                        Ok(o) => cli_block_opts = Some(o),
                        Err(()) => {
                            let mut msg = Vec::from(&b"invalid --block-size argument "[..]);
                            msg.extend_from_slice(&quote_with_style(
                                raw,
                                QuotingStyle::Locale,
                                locale,
                            ));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return LS_FAILURE;
                        }
                    }
                }
                x if x == b'B' as i32 => {
                    ignore_backups = true;
                    hide_pats.push(b"*~");
                    hide_pats.push(b".*~");
                }
                x if x == b'c' as i32 => {
                    time_kind = TimeKind::Ctime;
                    explicit_time = true;
                }
                x if x == b'C' as i32 => format_opt = Some(LsFormat::ManyPerLine),
                COLOR_VAL => {
                    let raw = arg.unwrap_or(b"always");
                    match argmatch(raw, &WHEN_ENTRIES) {
                        Ok(w) => print_with_color = w == 2 || (w == 1 && stdout_tty),
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--color",
                                    raw,
                                    &WHEN_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return LS_ARGMATCH_FAILURE;
                        }
                    }
                }
                x if x == b'd' as i32 => dir_as_file = true,
                x if x == b'D' as i32 => {
                    format_opt = Some(LsFormat::Long);
                    hyperlink = false;
                    dired = true;
                }
                x if x == b'f' as i32 => {
                    ignore_mode = IgnoreMode::Minimal;
                    sort_opt = Some(SortKind::None);
                }
                x if x == b'F' as i32 => indicator = IndicatorStyle::Classify,
                CLASSIFY_VAL => {
                    let raw = arg.unwrap_or(b"always");
                    match argmatch(raw, &WHEN_ENTRIES) {
                        Ok(w) => {
                            if w == 2 || (w == 1 && stdout_tty) {
                                indicator = IndicatorStyle::Classify;
                            } else {
                                indicator = IndicatorStyle::None;
                            }
                        }
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--classify",
                                    raw,
                                    &WHEN_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return LS_ARGMATCH_FAILURE;
                        }
                    }
                }
                FILE_TYPE_VAL => indicator = IndicatorStyle::FileType,
                FORMAT_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &FORMAT_ENTRIES) {
                        Ok(f) => format_opt = Some(f),
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--format",
                                    raw,
                                    &FORMAT_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return LS_ARGMATCH_FAILURE;
                        }
                    }
                }
                FULL_TIME_VAL => {
                    format_opt = Some(LsFormat::Long);
                    time_style_opt = Some(b"full-iso");
                }
                x if x == b'g' as i32 => {
                    format_opt = Some(LsFormat::Long);
                    omit_owner = true;
                }
                GROUP_DIRS_FIRST_VAL => group_dirs_first = true,
                x if x == b'G' as i32 => omit_group = true,
                x if x == b'h' as i32 => {
                    cli_block_opts = Some(HumanOpts {
                        block_size: 1,
                        autoscale: true,
                        base_1000: false,
                        grouping: false,
                        unit_suffix: None,
                        si_b_suffix: false,
                    });
                }
                SI_VAL => {
                    cli_block_opts = Some(HumanOpts {
                        block_size: 1,
                        autoscale: true,
                        base_1000: true,
                        grouping: false,
                        unit_suffix: None,
                        si_b_suffix: false,
                    });
                }
                x if x == b'H' as i32 => deref = DerefMode::CliArgs,
                DEREF_CLI_SYMLINK_TO_DIR_VAL => deref = DerefMode::CliSymlinkToDir,
                HIDE_VAL => {
                    if let Some(p) = arg {
                        hide_pats.push(p);
                    }
                }
                HYPERLINK_VAL => {
                    let raw = arg.unwrap_or(b"always");
                    match argmatch(raw, &WHEN_ENTRIES) {
                        Ok(w) => hyperlink = w == 2 || (w == 1 && stdout_tty),
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--hyperlink",
                                    raw,
                                    &WHEN_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return LS_ARGMATCH_FAILURE;
                        }
                    }
                }
                INDICATOR_STYLE_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &INDICATOR_ENTRIES) {
                        Ok(ind) => indicator = ind,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--indicator-style",
                                    raw,
                                    &INDICATOR_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return LS_ARGMATCH_FAILURE;
                        }
                    }
                }
                x if x == b'i' as i32 => show_inode = true,
                x if x == b'I' as i32 => {
                    if let Some(p) = arg {
                        ignore_pats.push(p);
                    }
                }
                x if x == b'k' as i32 => kibibytes_specified = true,
                x if x == b'l' as i32 => format_opt = Some(LsFormat::Long),
                x if x == b'L' as i32 => deref = DerefMode::Always,
                x if x == b'm' as i32 => format_opt = Some(LsFormat::WithCommas),
                x if x == b'n' as i32 => {
                    format_opt = Some(LsFormat::Long);
                    numeric_ids = true;
                }
                x if x == b'N' as i32 => quoting_opt = Some(QuotingStyle::Literal),
                x if x == b'o' as i32 => {
                    format_opt = Some(LsFormat::Long);
                    omit_group = true;
                }
                x if x == b'p' as i32 => indicator = IndicatorStyle::Slash,
                x if x == b'q' as i32 => hide_control_chars_opt = Some(true),
                SHOW_CONTROL_CHARS_VAL => hide_control_chars_opt = Some(false),
                x if x == b'Q' as i32 => quoting_opt = Some(QuotingStyle::C),
                QUOTING_STYLE_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &QUOTING_ENTRIES) {
                        Ok(st) => quoting_opt = Some(st),
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--quoting-style",
                                    raw,
                                    &QUOTING_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return LS_ARGMATCH_FAILURE;
                        }
                    }
                }
                x if x == b'r' as i32 => reverse = true,
                x if x == b'R' as i32 => recursive = true,
                x if x == b's' as i32 => show_size_blocks = true,
                x if x == b'S' as i32 => sort_opt = Some(SortKind::Size),
                SORT_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &SORT_ENTRIES) {
                        Ok(sk) => sort_opt = Some(sk),
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--sort",
                                    raw,
                                    &SORT_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return LS_ARGMATCH_FAILURE;
                        }
                    }
                }
                TIME_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &TIME_ENTRIES) {
                        Ok(tk) => {
                            time_kind = tk;
                            explicit_time = true;
                        }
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
                            return LS_ARGMATCH_FAILURE;
                        }
                    }
                }
                TIME_STYLE_VAL => time_style_opt = arg,
                x if x == b't' as i32 => sort_opt = Some(SortKind::Time),
                x if x == b'T' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_c_uint_auto(raw) {
                        Ok(v) => tabsize_opt = Some(usize::try_from(v).unwrap_or(usize::MAX)),
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid tab size: "[..]);
                            msg.extend_from_slice(&quote_with_style(
                                raw,
                                QuotingStyle::Locale,
                                locale,
                            ));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return LS_FAILURE;
                        }
                    }
                }
                x if x == b'u' as i32 => {
                    time_kind = TimeKind::Atime;
                    explicit_time = true;
                }
                x if x == b'U' as i32 => sort_opt = Some(SortKind::None),
                x if x == b'v' as i32 => sort_opt = Some(SortKind::Version),
                x if x == b'w' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_c_uint_auto(raw) {
                        Ok(v) => width_opt = Some(usize::try_from(v).unwrap_or(0)),
                        Err(true) => width_opt = Some(0), // SIZE_MAX capped to unlimited
                        Err(false) => {
                            let mut msg = Vec::from(&b"invalid line width: "[..]);
                            msg.extend_from_slice(&quote_with_style(
                                raw,
                                QuotingStyle::Locale,
                                locale,
                            ));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return LS_FAILURE;
                        }
                    }
                }
                x if x == b'x' as i32 => format_opt = Some(LsFormat::Horizontal),
                x if x == b'X' as i32 => sort_opt = Some(SortKind::Extension),
                ZERO_VAL => {
                    eol = 0;
                    hide_control_chars_opt = Some(false);
                    if format_opt != Some(LsFormat::Long) {
                        format_opt = Some(LsFormat::SingleColumn);
                    }
                    print_with_color = false;
                    quoting_opt = Some(QuotingStyle::Literal);
                }
                x if x == b'1' as i32 => {
                    if format_opt != Some(LsFormat::Long) {
                        format_opt = Some(LsFormat::SingleColumn);
                    }
                }
                _ => {}
            },
        }
    }

    let (block_opts, file_opts) = if let Some(co) = cli_block_opts {
        (co, co)
    } else {
        let env_ls = sys.env_var(b"LS_BLOCK_SIZE");
        let env_bs = sys.env_var(b"BLOCK_SIZE");
        let env_b = sys.env_var(b"BLOCKSIZE");
        let chosen_env = env_ls.as_deref().or(env_bs.as_deref()).or(env_b.as_deref());
        let env_opts = chosen_env
            .and_then(|v| parse_human_opts_spec(v).ok())
            .unwrap_or_else(|| HumanOpts {
                block_size: if is_posixly_correct(sys) { 512 } else { 1024 },
                ..HumanOpts::default()
            });
        let file_o = if env_ls.is_some() || env_bs.is_some() {
            env_opts
        } else {
            HumanOpts {
                block_size: 1,
                ..HumanOpts::default()
            }
        };
        let block_o = if kibibytes_specified {
            HumanOpts {
                block_size: 1024,
                ..HumanOpts::default()
            }
        } else {
            env_opts
        };
        (block_o, file_o)
    };

    let format = format_opt.unwrap_or(if pers == LsPersonality::Vdir {
        LsFormat::Long
    } else if stdout_tty || pers == LsPersonality::Dir {
        LsFormat::ManyPerLine
    } else {
        LsFormat::SingleColumn
    });

    let dired = dired && format == LsFormat::Long && !hyperlink;
    if eol == 0 && dired {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"--dired and --zero are incompatible"),
        );
        return LS_FAILURE;
    }

    let sort_kind = sort_opt.unwrap_or(if format != LsFormat::Long && explicit_time {
        SortKind::Time
    } else {
        SortKind::Name
    });

    let posix_time = is_posix_time_locale(sys);
    let time_style = if format == LsFormat::Long {
        if let Some(raw) = time_style_opt {
            match parse_time_style_env_or_cli(raw, posix_time) {
                Ok(ts) => ts,
                Err(ambig) => {
                    emit_time_style_invalid(program_name, raw, ambig, locale, sys);
                    return LS_FAILURE;
                }
            }
        } else if let Some(env_ts) = sys.env_var(b"TIME_STYLE") {
            match parse_time_style_env_or_cli(&env_ts, posix_time) {
                Ok(ts) => ts,
                Err(_) => TimeStyle::Locale,
            }
        } else {
            TimeStyle::Locale
        }
    } else {
        TimeStyle::Locale
    };

    let line_width = if let Some(w) = width_opt {
        w
    } else if format == LsFormat::ManyPerLine
        || format == LsFormat::Horizontal
        || format == LsFormat::WithCommas
        || print_with_color
    {
        if stdout_tty {
            if let Some(cols) = sys.terminal_columns() {
                if cols > 0 { usize::from(cols) } else { 80 }
            } else {
                80
            }
        } else if let Some(cols_env) = sys.env_var(b"COLUMNS").filter(|v| !v.is_empty()) {
            match parse_c_uint_auto(&cols_env) {
                Ok(v) => usize::try_from(v).unwrap_or(0),
                Err(true) => 0,
                Err(false) => {
                    let mut m =
                        Vec::from(&b"ignoring invalid width in environment variable COLUMNS: "[..]);
                    m.extend_from_slice(&quote_with_style(&cols_env, QuotingStyle::Locale, locale));
                    emit_stderr(sys, &format_error(program_name, None, &m));
                    80
                }
            }
        } else {
            80
        }
    } else {
        80
    };

    let colors = if print_with_color {
        parse_ls_colors(program_name, locale, sys)
    } else {
        LsColors::defaults(false)
    };

    let tabsize = if colors.enabled {
        0
    } else if let Some(t) = tabsize_opt {
        t
    } else if matches!(
        format,
        LsFormat::ManyPerLine | LsFormat::Horizontal | LsFormat::WithCommas
    ) {
        if let Some(ts_env) = sys.env_var(b"TABSIZE").filter(|v| !v.is_empty()) {
            match parse_c_uint_auto(&ts_env) {
                Ok(v) => usize::try_from(v).unwrap_or(usize::MAX),
                Err(_) => {
                    let mut m = Vec::from(
                        &b"ignoring invalid tab size in environment variable TABSIZE: "[..],
                    );
                    m.extend_from_slice(&quote_with_style(&ts_env, QuotingStyle::Locale, locale));
                    emit_stderr(sys, &format_error(program_name, None, &m));
                    8
                }
            }
        } else {
            8
        }
    } else {
        8
    };

    let quoting = quoting_opt
        .or_else(|| {
            sys.env_var(b"QUOTING_STYLE")
                .and_then(|v| parse_quoting_style(&v))
        })
        .unwrap_or(if pers != LsPersonality::Ls {
            QuotingStyle::Escape
        } else if stdout_tty {
            QuotingStyle::ShellEscape
        } else {
            QuotingStyle::Literal
        });

    let qmark_funny =
        hide_control_chars_opt.unwrap_or(matches!(pers, LsPersonality::Ls) && stdout_tty);
    let qmark_nl = !dired
        && hide_control_chars_opt != Some(false)
        && eol == b'\n'
        && ((line_width > 0
            && matches!(
                format,
                LsFormat::WithCommas | LsFormat::ManyPerLine | LsFormat::Horizontal
            ))
            || matches!(format, LsFormat::SingleColumn | LsFormat::Long));

    let align_var_quotes = (format == LsFormat::Long
        || (matches!(format, LsFormat::ManyPerLine | LsFormat::Horizontal) && line_width > 0))
        && matches!(
            quoting,
            QuotingStyle::Shell | QuotingStyle::ShellEscape | QuotingStyle::CMaybe
        );

    let deref = if deref == DerefMode::Undefined {
        if dir_as_file || indicator == IndicatorStyle::Classify || format == LsFormat::Long {
            DerefMode::Never
        } else {
            DerefMode::CliSymlinkToDir
        }
    } else {
        deref
    };

    let check_symlink_mode = group_dirs_first
        || (colors.enabled
            && (colors.is_colored(ColorIdx::Orphan)
                || (colors.is_colored(ColorIdx::Exec) && colors.color_symlink_as_referent)
                || (colors.is_colored(ColorIdx::Missing) && format == LsFormat::Long)));

    let format_needs_stat = sort_kind == SortKind::Time
        || sort_kind == SortKind::Size
        || format == LsFormat::Long
        || show_size_blocks
        || hyperlink;
    let format_needs_type = !format_needs_stat
        && (recursive || colors.enabled || group_dirs_first || indicator != IndicatorStyle::None);
    let format_needs_capability = colors.enabled && colors.is_colored(ColorIdx::Cap);

    let hostname_esc = if hyperlink {
        sys.uname()
            .map(|u| file_escape_uri(&u.nodename, false))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let cwd = if hyperlink {
        sys.cwd().unwrap_or_else(|_| b"/".to_vec())
    } else {
        Vec::new()
    };

    let mut cfg = LsConfig {
        format,
        ignore_mode,
        ignore_backups,
        hide_pats,
        ignore_pats,
        deref,
        indicator,
        quoting,
        qmark_funny,
        qmark_nl,
        align_var_quotes,
        locale,
        time_lang: detect_lang_tag(&[b"LC_ALL", b"LC_TIME", b"LANG"], sys),
        thousands_sep: locale_thousands_sep(sys),
        sort_kind,
        time_kind,
        time_style,
        reverse,
        group_dirs_first,
        numeric_ids,
        omit_owner,
        omit_group,
        show_author,
        show_inode,
        show_size_blocks,
        block_opts,
        file_opts,
        line_width,
        tabsize,
        eol,
        dired,
        hyperlink,
        hostname_esc,
        cwd,
        colors,
        check_symlink_mode,
        format_needs_stat,
        format_needs_type,
        format_needs_capability,
        now_sec: Sys::wall_time().map_or(0, |t| t.0),
        tz_rule: if format == LsFormat::Long {
            match sys.env_var(b"TZ") {
                Some(tz) => rustbox_core::tz_datetime::load_tz_rule(&tz, &mut |p| {
                    Sys::timezone_bytes(p).ok()
                }),
                None => TzRule::from_env_or_zoneinfo(
                    b"localtime",
                    Sys::timezone_bytes(b"/etc/localtime").ok().as_deref(),
                ),
            }
        } else {
            TzRule::utc()
        },
        passwd_db: if format == LsFormat::Long && !numeric_ids && !omit_owner {
            Sys::named_read(b"/etc/passwd").unwrap_or_default()
        } else {
            Vec::new()
        },
        group_db: if format == LsFormat::Long && !numeric_ids && !omit_group {
            Sys::named_read(b"/etc/group").unwrap_or_default()
        } else {
            Vec::new()
        },
        used_color: false,
        dired_offsets: Vec::new(),
        subdired_offsets: Vec::new(),
    };

    let targets: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b".".as_slice()]
    } else {
        parsed.operands
    };

    let listing = match Listing::prepare(
        &targets,
        !dir_as_file,
        cfg.ignore_mode == IgnoreMode::Minimal,
        matches!(
            cfg.deref,
            DerefMode::Always | DerefMode::CliArgs | DerefMode::CliSymlinkToDir
        ),
    ) {
        Ok(l) => l,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return LS_FAILURE;
        }
    };
    let sys = &mut View { sys, listing };
    let mut file_entries: Vec<LsEntry> = Vec::new();
    let mut dir_targets = Vec::new();
    let mut exit_status = 0i32;

    for &t in &targets {
        let cli_follow = match cfg.deref {
            DerefMode::Always | DerefMode::CliArgs | DerefMode::CliSymlinkToDir => true,
            _ => false,
        };
        let stat_res = sys.stat(t, cli_follow);
        match stat_res {
            Ok(st) => {
                let is_dir = (st.mode & 0o170000) == 0o040000;
                if is_dir && !dir_as_file {
                    if let Some(ent) = stat_entry_with_type(
                        t,
                        t,
                        DT_DIR,
                        Some(st),
                        true,
                        &cfg,
                        program_name,
                        &mut exit_status,
                        sys,
                    ) {
                        dir_targets.push(ent)
                    }
                } else if cfg.deref == DerefMode::CliSymlinkToDir && !is_dir {
                    // Command line target wasn't a dir; stat_entry will use lstat.
                    if let Some(ent) = stat_entry_with_type(
                        t,
                        t,
                        DT_UNKNOWN,
                        None,
                        true,
                        &cfg,
                        program_name,
                        &mut exit_status,
                        sys,
                    ) {
                        file_entries.push(ent);
                    }
                } else if let Some(ent) = stat_entry_with_type(
                    t,
                    t,
                    DT_UNKNOWN,
                    Some(st),
                    true,
                    &cfg,
                    program_name,
                    &mut exit_status,
                    sys,
                ) {
                    file_entries.push(ent);
                }
            }
            Err(errno) if cfg.deref == DerefMode::CliSymlinkToDir && matches!(errno, 2 | 40) => {
                // Dangling or looped symlink on CLI: fall back to lstat.
                match sys.stat(t, false) {
                    Ok(lst) => {
                        if let Some(ent) = stat_entry_with_type(
                            t,
                            t,
                            DT_UNKNOWN,
                            Some(lst),
                            true,
                            &cfg,
                            program_name,
                            &mut exit_status,
                            sys,
                        ) {
                            file_entries.push(ent);
                        }
                    }
                    Err(e2) => {
                        let mut msg = Vec::from(&b"cannot access "[..]);
                        msg.extend_from_slice(&quote_with_style(
                            t,
                            QuotingStyle::ShellEscapeAlways,
                            locale,
                        ));
                        emit_stderr(sys, &format_error(program_name, Some(e2), &msg));
                        exit_status = LS_FAILURE;
                    }
                }
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot access "[..]);
                msg.extend_from_slice(&quote_with_style(
                    t,
                    QuotingStyle::ShellEscapeAlways,
                    locale,
                ));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                exit_status = LS_FAILURE;
            }
        }
    }

    let mut out = Vec::new();
    let mut first_section = true;

    if !file_entries.is_empty() {
        sort_entries(
            &mut file_entries,
            cfg.sort_kind,
            cfg.time_kind,
            cfg.reverse,
            cfg.group_dirs_first,
            cfg.locale,
        );
        render_entries(&mut out, &file_entries, &dir_targets, &mut cfg, false);
        first_section = false;
    }

    let show_headers = recursive || !file_entries.is_empty() || targets.len() > 1;
    sort_entries(
        &mut dir_targets,
        cfg.sort_kind,
        cfg.time_kind,
        cfg.reverse,
        cfg.group_dirs_first,
        cfg.locale,
    );
    let mut active_dirs: BTreeSet<(u64, u64)> = BTreeSet::new();
    for dir in dir_targets {
        if let Err(code) = list_directory(
            &dir.name,
            show_headers,
            recursive,
            &mut cfg,
            &mut out,
            &mut first_section,
            &mut exit_status,
            program_name,
            true,
            &mut active_dirs,
            sys,
        ) {
            return code;
        }
    }

    if cfg.dired {
        if !cfg.dired_offsets.is_empty() {
            out.extend_from_slice(b"//DIRED//");
            for (s, e) in &cfg.dired_offsets {
                out.extend_from_slice(format!(" {s} {e}").as_bytes());
            }
            out.push(b'\n');
        }
        if !cfg.subdired_offsets.is_empty() {
            out.extend_from_slice(b"//SUBDIRED//");
            for (s, e) in &cfg.subdired_offsets {
                out.extend_from_slice(format!(" {s} {e}").as_bytes());
            }
            out.push(b'\n');
        }
        out.extend_from_slice(b"//DIRED-OPTIONS// --quoting-style=");
        push_bytes!(out, quoting_style_name(cfg.quoting).as_bytes(), b'\n');
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, LS_FAILURE) {
            return code;
        }
    }
    exit_status
}

pub fn run_ls(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_with_personality(
        match program_name {
            b"dir" => LsPersonality::Dir,
            b"vdir" => LsPersonality::Vdir,
            _ => LsPersonality::Ls,
        },
        program_name,
        args,
        sys,
    )
}
