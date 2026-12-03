// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{linux_major, linux_minor};
use rustbox_core::passwd::{lookup_group_by_gid, lookup_passwd_by_uid};
use rustbox_core::quote::{QuotingStyle, parse_quoting_style, quote_with_style};
use rustbox_core::size::parse_unsigned_with_suffix;
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::{FileStat, Sys};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};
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

const LS_FAILURE: i32 = 2;
const LS_MINOR_PROBLEM: i32 = 1;

const SPECS: [OptSpec<'static>; 55] = [
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "almost-all", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "author", short: None, arg_kind: OptArgKind::None, val: AUTHOR_VAL },
    OptSpec { long: "escape", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "block-size", short: None, arg_kind: OptArgKind::Required, val: BLOCK_SIZE_VAL },
    OptSpec { long: "ignore-backups", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
    OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "", short: Some(b'C'), arg_kind: OptArgKind::None, val: b'C' as i32 },
    OptSpec { long: "color", short: None, arg_kind: OptArgKind::Optional, val: COLOR_VAL },
    OptSpec { long: "directory", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "dired", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "classify", short: Some(b'F'), arg_kind: OptArgKind::Optional, val: b'F' as i32 },
    OptSpec { long: "file-type", short: None, arg_kind: OptArgKind::None, val: FILE_TYPE_VAL },
    OptSpec { long: "format", short: None, arg_kind: OptArgKind::Required, val: FORMAT_VAL },
    OptSpec { long: "full-time", short: None, arg_kind: OptArgKind::None, val: FULL_TIME_VAL },
    OptSpec { long: "", short: Some(b'g'), arg_kind: OptArgKind::None, val: b'g' as i32 },
    OptSpec { long: "group-directories-first", short: None, arg_kind: OptArgKind::None, val: GROUP_DIRS_FIRST_VAL },
    OptSpec { long: "no-group", short: Some(b'G'), arg_kind: OptArgKind::None, val: b'G' as i32 },
    OptSpec { long: "human-readable", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "si", short: None, arg_kind: OptArgKind::None, val: SI_VAL },
    OptSpec { long: "dereference-command-line", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "dereference-command-line-symlink-to-dir", short: None, arg_kind: OptArgKind::None, val: DEREF_CLI_SYMLINK_TO_DIR_VAL },
    OptSpec { long: "hide", short: None, arg_kind: OptArgKind::Required, val: HIDE_VAL },
    OptSpec { long: "hyperlink", short: None, arg_kind: OptArgKind::Optional, val: HYPERLINK_VAL },
    OptSpec { long: "indicator-style", short: None, arg_kind: OptArgKind::Required, val: INDICATOR_STYLE_VAL },
    OptSpec { long: "inode", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "ignore", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
    OptSpec { long: "kibibytes", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "dereference", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "numeric-uid-gid", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "literal", short: Some(b'N'), arg_kind: OptArgKind::None, val: b'N' as i32 },
    OptSpec { long: "", short: Some(b'o'), arg_kind: OptArgKind::None, val: b'o' as i32 },
    OptSpec { long: "indicator-style", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "hide-control-chars", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "show-control-chars", short: None, arg_kind: OptArgKind::None, val: SHOW_CONTROL_CHARS_VAL },
    OptSpec { long: "quote-name", short: Some(b'Q'), arg_kind: OptArgKind::None, val: b'Q' as i32 },
    OptSpec { long: "quoting-style", short: None, arg_kind: OptArgKind::Required, val: QUOTING_STYLE_VAL },
    OptSpec { long: "reverse", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "recursive", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "size", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "sort", short: None, arg_kind: OptArgKind::Required, val: SORT_VAL },
    OptSpec { long: "time", short: None, arg_kind: OptArgKind::Required, val: TIME_VAL },
    OptSpec { long: "time-style", short: None, arg_kind: OptArgKind::Required, val: TIME_STYLE_VAL },
    OptSpec { long: "", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "tabsize", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b'T' as i32 },
    OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "", short: Some(b'U'), arg_kind: OptArgKind::None, val: b'U' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
];

const SHORT_Z_SPEC: OptSpec<'static> = OptSpec { long: "context", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 };
const ZERO_SPEC: OptSpec<'static> = OptSpec { long: "zero", short: None, arg_kind: OptArgKind::None, val: ZERO_VAL };
const ONE_SPEC: OptSpec<'static> = OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 };

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LsPersonality {
    Ls,
    Dir,
    Vdir,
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

const SORT_ENTRIES: [(&[u8], SortKind); 6] = [
    (b"none", SortKind::None),
    (b"name", SortKind::Name),
    (b"size", SortKind::Size),
    (b"time", SortKind::Time),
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

const WHEN_ENTRIES: [(&[u8], u8); 3] = [
    (b"never", 0),
    (b"auto", 1),
    (b"always", 2),
];

const QUOTING_ENTRIES: [(&[u8], QuotingStyle); 8] = [
    (b"literal", QuotingStyle::Literal),
    (b"locale", QuotingStyle::Locale),
    (b"shell", QuotingStyle::Shell),
    (b"shell-always", QuotingStyle::ShellAlways),
    (b"shell-escape", QuotingStyle::ShellEscape),
    (b"shell-escape-always", QuotingStyle::ShellEscapeAlways),
    (b"c", QuotingStyle::C),
    (b"escape", QuotingStyle::C),
];

fn help_text(program_name: &[u8], pers: LsPersonality) -> Vec<u8> {
    let doc_name = match pers {
        LsPersonality::Ls => "ls",
        LsPersonality::Dir => "dir",
        LsPersonality::Vdir => "vdir",
    };
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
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
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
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
enum QuoteMode {
    Literal,
    EscapeNoQuotes,
    CQuotes,
    Style(QuotingStyle),
}

fn quote_c_escaped(raw: &[u8], with_quotes: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 8);
    if with_quotes {
        out.push(b'"');
    }
    for &b in raw {
        match b {
            b'\x07' => out.extend_from_slice(b"\\a"),
            b'\x08' => out.extend_from_slice(b"\\b"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\x0b' => out.extend_from_slice(b"\\v"),
            b'\x0c' => out.extend_from_slice(b"\\f"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b' ' if !with_quotes => out.extend_from_slice(b"\\ "),
            b'"' if with_quotes => out.extend_from_slice(b"\\\""),
            0x20..=0x7e => out.push(b),
            _ => out.extend_from_slice(format!("\\{:03o}", b).as_bytes()),
        }
    }
    if with_quotes {
        out.push(b'"');
    }
    out
}

fn format_ls_name(raw: &[u8], qm: QuoteMode, locale: LocaleKind) -> Vec<u8> {
    match qm {
        QuoteMode::Literal => raw.to_vec(),
        QuoteMode::EscapeNoQuotes => quote_c_escaped(raw, false),
        QuoteMode::CQuotes => quote_c_escaped(raw, true),
        QuoteMode::Style(st) => quote_with_style(raw, st, locale),
    }
}

fn is_tr_locale(sys: &dyn Sys) -> bool {
    for var in [b"LC_ALL".as_slice(), b"LC_TIME", b"LANG"] {
        if let Some(v) = sys.env_var(var) {
            if !v.is_empty() {
                return v.windows(5).any(|w| w.eq_ignore_ascii_case(b"tr_tr"));
            }
        }
    }
    false
}

fn locale_month_abbr(month: u32, locale: LocaleKind, tr_locale: bool) -> &'static [u8] {
    let idx = month.saturating_sub(1).min(11) as usize;
    if tr_locale {
        const TR_MON: [&[u8]; 12] = [
            b"Oca", b"\xc5\x9eub", b"Mar", b"Nis", b"May", b"Haz",
            b"Tem", b"A\xc4\x9fu", b"Eyl", b"Eki", b"Kas", b"Ara",
        ];
        return TR_MON[idx];
    }
    match locale {
        LocaleKind::Iso88591 => {
            const FR_MON: [&[u8]; 12] = [
                b"janv.", b"f\xe9vr.", b"mars ", b"avril", b"mai  ", b"juin ",
                b"juil.", b"ao\xfbt ", b"sept.", b"oct. ", b"nov. ", b"d\xe9c. ",
            ];
            FR_MON[idx]
        }
        LocaleKind::EucJp => {
            const JA_MON: [&[u8]; 12] = [
                b" 1\xb7\xee", b" 2\xb7\xee", b" 3\xb7\xee", b" 4\xb7\xee",
                b" 5\xb7\xee", b" 6\xb7\xee", b" 7\xb7\xee", b" 8\xb7\xee",
                b" 9\xb7\xee", b"10\xb7\xee", b"11\xb7\xee", b"12\xb7\xee",
            ];
            JA_MON[idx]
        }
        LocaleKind::Posix | LocaleKind::Utf8 | LocaleKind::Gb18030 => MONTH_ABBR[idx],
    }
}

fn format_ls_time(
    sec: i64,
    nsec: i64,
    now_sec: i64,
    style: &TimeStyle,
    locale: LocaleKind,
    tr_locale: bool,
) -> Vec<u8> {
    let (year, month, day, hour, min, sec_s) = unix_to_ymd_hms_utc(sec);
    let ns = u32::try_from(nsec).unwrap_or(0).min(999_999_999);
    let recent = sec <= now_sec && now_sec.saturating_sub(sec) <= 15_778_476;
    match style {
        TimeStyle::FullIso => format!(
            "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec_s:02}.{ns:09} +0000"
        )
        .into_bytes(),
        TimeStyle::LongIso => format!(
            "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}"
        )
        .into_bytes(),
        TimeStyle::Iso => {
            if recent {
                format!("{month:02}-{day:02} {hour:02}:{min:02}").into_bytes()
            } else {
                format!("{year:04}-{month:02}-{day:02} ").into_bytes()
            }
        }
        TimeStyle::Locale => {
            let mut v = Vec::new();
            v.extend_from_slice(locale_month_abbr(u32::from(month), locale, tr_locale));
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
            let mut out = Vec::new();
            let mut i = 0usize;
            while i < pat.len() {
                if pat[i] == b'%' && i + 1 < pat.len() {
                    i += 1;
                    match pat[i] {
                        b'%' => out.push(b'%'),
                        b'Y' => out.extend_from_slice(format!("{year:04}").as_bytes()),
                        b'm' => out.extend_from_slice(format!("{month:02}").as_bytes()),
                        b'd' => out.extend_from_slice(format!("{day:02}").as_bytes()),
                        b'e' => out.extend_from_slice(format!("{day:2}").as_bytes()),
                        b'H' => out.extend_from_slice(format!("{hour:02}").as_bytes()),
                        b'M' => out.extend_from_slice(format!("{min:02}").as_bytes()),
                        b'S' => out.extend_from_slice(format!("{sec_s:02}").as_bytes()),
                        b'N' => out.extend_from_slice(format!("{ns:09}").as_bytes()),
                        b's' => out.extend_from_slice(format!("{sec}").as_bytes()),
                        b'z' => out.extend_from_slice(b"+0000"),
                        b'b' | b'h' => out.extend_from_slice(locale_month_abbr(u32::from(month), locale, tr_locale)),
                        other => {
                            out.push(b'%');
                            out.push(other);
                        }
                    }
                } else {
                    out.push(pat[i]);
                }
                i += 1;
            }
            out
        }
    }
}

fn indicator_char(mode: u32, style: IndicatorStyle) -> Option<u8> {
    if style == IndicatorStyle::None {
        return None;
    }
    match mode & 0o170000 {
        0o040000 => Some(b'/'),
        0o120000 => (style != IndicatorStyle::Slash).then_some(b'@'),
        0o010000 => (style != IndicatorStyle::Slash).then_some(b'|'),
        0o140000 => (style != IndicatorStyle::Slash).then_some(b'='),
        0o100000 => (style == IndicatorStyle::Classify && (mode & 0o111) != 0).then_some(b'*'),
        _ => None,
    }
}

fn locale_name_cmp(a: &[u8], b: &[u8], locale: LocaleKind) -> core::cmp::Ordering {
    if matches!(locale, LocaleKind::Posix | LocaleKind::EucJp) {
        return a.cmp(b);
    }
    // Primary collation key matching glibc strcoll (en_US/fr_FR/tr_TR): skip punctuation, fold ASCII case.
    let key_primary = |s: &[u8]| -> Vec<u8> {
        s.iter()
            .copied()
            .filter(|c| c.is_ascii_alphanumeric() || *c >= 0x80)
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    key_primary(a)
        .cmp(&key_primary(b))
        .then_with(|| a.cmp(b))
}

struct LsEntry {
    name: Vec<u8>,
    stat: FileStat,
    stat_ok: bool,
    link_target: Option<Vec<u8>>,
    link_target_mode: Option<u32>,
}

fn entry_timestamp(st: &FileStat, tk: TimeKind) -> (i64, i64) {
    match tk {
        TimeKind::Mtime => (st.mtime_sec, st.mtime_nsec),
        TimeKind::Ctime => (st.ctime_sec, st.ctime_nsec),
        TimeKind::Atime => (st.atime_sec, st.atime_nsec),
        TimeKind::Btime => (st.btime_sec.unwrap_or(st.mtime_sec), st.btime_nsec),
    }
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
    if sort_kind == SortKind::None && !group_dirs_first {
        if reverse {
            entries.reverse();
        }
        return;
    }
    entries.sort_by(|a, b| {
        if group_dirs_first {
            let ad = a.stat_ok && (a.stat.mode & 0o170000) == 0o040000;
            let bd = b.stat_ok && (b.stat.mode & 0o170000) == 0o040000;
            if ad != bd {
                return bd.cmp(&ad);
            }
        }
        let ord = match sort_kind {
            SortKind::None => core::cmp::Ordering::Equal,
            SortKind::Name => locale_name_cmp(&a.name, &b.name, locale),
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

#[derive(Clone)]
struct LsConfig<'a> {
    format: LsFormat,
    show_all: bool,
    almost_all: bool,
    ignore_backups: bool,
    hide_pats: Vec<&'a [u8]>,
    ignore_pats: Vec<&'a [u8]>,
    deref_all: bool,
    deref_cli: bool,
    deref_cli_dir: bool,
    indicator: IndicatorStyle,
    quoting: QuoteMode,
    locale: LocaleKind,
    tr_locale: bool,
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
    block_size: u64,
    human_1024: bool,
    human_1000: bool,
    line_width: usize,
    tabsize: usize,
    eol: u8,
    now_sec: i64,
    passwd_db: Vec<u8>,
    group_db: Vec<u8>,
}

fn format_size_field(st: &FileStat, cfg: &LsConfig<'_>) -> Vec<u8> {
    let ft = st.mode & 0o170000;
    if ft == 0o020000 || ft == 0o060000 {
        let maj = linux_major(st.rdev);
        let min = linux_minor(st.rdev);
        return format!("{maj}, {min}").into_bytes();
    }
    let bytes = st.size.max(0) as u64;
    if cfg.human_1024 || cfg.human_1000 {
        let base = if cfg.human_1000 { 1000.0 } else { 1024.0 };
        if bytes < base as u64 {
            return format!("{bytes}").into_bytes();
        }
        let units = if cfg.human_1000 {
            b"kMGTPEZYRQ"
        } else {
            b"KMGTPEZYRQ"
        };
        let mut val = bytes as f64;
        let mut idx = 0usize;
        while val >= base && idx + 1 < units.len() {
            val /= base;
            idx += 1;
        }
        let uch = char::from(units[idx.saturating_sub(1)]);
        if val < 10.0 {
            format!("{val:.1}{uch}").into_bytes()
        } else {
            format!("{:.0}{uch}", val).into_bytes()
        }
    } else {
        format!("{bytes}").into_bytes()
    }
}

fn format_blocks_field(blocks_512: i64, block_size: u64) -> Vec<u8> {
    let bytes = (blocks_512.max(0) as u64).saturating_mul(512);
    let bs = block_size.max(1);
    format!("{}", bytes.div_ceil(bs)).into_bytes()
}

fn render_entries(out: &mut Vec<u8>, entries: &[LsEntry], cfg: &LsConfig<'_>, show_total: bool) {
    if cfg.format == LsFormat::Long {
        if show_total {
            let tot_512: i64 = entries.iter().filter(|e| e.stat_ok).map(|e| e.stat.blocks_512).sum();
            let tot_blocks = format_blocks_field(tot_512, cfg.block_size.max(1024));
            out.extend_from_slice(b"total ");
            out.extend_from_slice(&tot_blocks);
            out.push(cfg.eol);
        }
        if entries.is_empty() {
            return;
        }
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

        for e in entries {
            let ino_s = if cfg.show_inode {
                format!("{}", e.stat.ino).into_bytes()
            } else {
                Vec::new()
            };
            max_ino = max_ino.max(ino_s.len());
            ino_strs.push(ino_s);

            let blk_s = if cfg.show_size_blocks {
                format_blocks_field(e.stat.blocks_512, cfg.block_size)
            } else {
                Vec::new()
            };
            max_blk = max_blk.max(blk_s.len());
            blk_strs.push(blk_s);

            let nl_s = format!("{}", e.stat.nlink).into_bytes();
            max_nlink = max_nlink.max(nl_s.len());
            nlink_strs.push(nl_s);

            let ow_s = if !cfg.omit_owner {
                if cfg.numeric_ids {
                    format!("{}", e.stat.uid).into_bytes()
                } else {
                    lookup_passwd_by_uid(&cfg.passwd_db, e.stat.uid)
                        .map(|r| r.name.to_vec())
                        .unwrap_or_else(|| format!("{}", e.stat.uid).into_bytes())
                }
            } else {
                Vec::new()
            };
            max_owner = max_owner.max(ow_s.len());
            owner_strs.push(ow_s);

            let gr_s = if !cfg.omit_group {
                if cfg.numeric_ids {
                    format!("{}", e.stat.gid).into_bytes()
                } else {
                    lookup_group_by_gid(&cfg.group_db, e.stat.gid)
                        .map(|g| g.to_vec())
                        .unwrap_or_else(|| format!("{}", e.stat.gid).into_bytes())
                }
            } else {
                Vec::new()
            };
            max_group = max_group.max(gr_s.len());
            group_strs.push(gr_s);

            let sz_s = format_size_field(&e.stat, cfg);
            max_size = max_size.max(sz_s.len());
            size_strs.push(sz_s);
        }

        for (idx, e) in entries.iter().enumerate() {
            if cfg.show_inode {
                for _ in ino_strs[idx].len()..max_ino {
                    out.push(b' ');
                }
                out.extend_from_slice(&ino_strs[idx]);
                out.push(b' ');
            }
            if cfg.show_size_blocks {
                for _ in blk_strs[idx].len()..max_blk {
                    out.push(b' ');
                }
                out.extend_from_slice(&blk_strs[idx]);
                out.push(b' ');
            }
            out.extend_from_slice(&format_mode_string(e.stat.mode));
            out.push(b' ');
            for _ in nlink_strs[idx].len()..max_nlink {
                out.push(b' ');
            }
            out.extend_from_slice(&nlink_strs[idx]);
            out.push(b' ');
            if !cfg.omit_owner {
                out.extend_from_slice(&owner_strs[idx]);
                for _ in owner_strs[idx].len()..max_owner {
                    out.push(b' ');
                }
                out.push(b' ');
            }
            if !cfg.omit_group {
                out.extend_from_slice(&group_strs[idx]);
                for _ in group_strs[idx].len()..max_group {
                    out.push(b' ');
                }
                out.push(b' ');
            }
            if cfg.show_author {
                out.extend_from_slice(&owner_strs[idx]);
                for _ in owner_strs[idx].len()..max_owner {
                    out.push(b' ');
                }
                out.push(b' ');
            }
            for _ in size_strs[idx].len()..max_size {
                out.push(b' ');
            }
            out.extend_from_slice(&size_strs[idx]);
            out.push(b' ');
            let (ts, tns) = entry_timestamp(&e.stat, cfg.time_kind);
            out.extend_from_slice(&format_ls_time(
                ts,
                tns,
                cfg.now_sec,
                &cfg.time_style,
                cfg.locale,
                cfg.tr_locale,
            ));
            out.push(b' ');
            out.extend_from_slice(&format_ls_name(&e.name, cfg.quoting, cfg.locale));
            if let Some(tgt) = &e.link_target {
                out.extend_from_slice(b" -> ");
                out.extend_from_slice(&format_ls_name(tgt, cfg.quoting, cfg.locale));
                if let Some(tm) = e.link_target_mode {
                    if let Some(ind) = indicator_char(tm, cfg.indicator) {
                        out.push(ind);
                    }
                }
            } else if let Some(ind) = indicator_char(e.stat.mode, cfg.indicator) {
                out.push(ind);
            }
            out.push(cfg.eol);
        }
        return;
    }

    let formatted: Vec<Vec<u8>> = entries
        .iter()
        .map(|e| {
            let mut cell = Vec::new();
            if cfg.show_inode {
                cell.extend_from_slice(format!("{} ", e.stat.ino).as_bytes());
            }
            if cfg.show_size_blocks {
                cell.extend_from_slice(&format_blocks_field(e.stat.blocks_512, cfg.block_size));
                cell.push(b' ');
            }
            cell.extend_from_slice(&format_ls_name(&e.name, cfg.quoting, cfg.locale));
            if let Some(ind) = indicator_char(e.stat.mode, cfg.indicator) {
                cell.push(ind);
            }
            cell
        })
        .collect();

    if formatted.is_empty() {
        return;
    }

    match cfg.format {
        LsFormat::SingleColumn => {
            for cell in formatted {
                out.extend_from_slice(&cell);
                out.push(cfg.eol);
            }
        }
        LsFormat::WithCommas => {
            let mut col = 0usize;
            for (idx, cell) in formatted.iter().enumerate() {
                if idx > 0 {
                    if cfg.line_width > 0 && col + 2 + cell.len() >= cfg.line_width {
                        out.extend_from_slice(b",\n");
                        col = 0;
                    } else {
                        out.extend_from_slice(b", ");
                        col += 2;
                    }
                }
                out.extend_from_slice(cell);
                col += cell.len();
            }
            out.push(cfg.eol);
        }
        LsFormat::ManyPerLine | LsFormat::Horizontal => {
            let n = formatted.len();
            let horizontal = cfg.format == LsFormat::Horizontal;
            let mut chosen_cols = 1usize;
            let mut chosen_widths = Vec::new();
            let max_cols = if cfg.line_width == 0 {
                n
            } else {
                (cfg.line_width / 3).max(1).min(n)
            };
            for ncols in (1..=max_cols).rev() {
                let nrows = n.div_ceil(ncols);
                let mut col_w = alloc::vec![0usize; ncols];
                for i in 0..n {
                    let c = if horizontal { i % ncols } else { i / nrows };
                    col_w[c] = col_w[c].max(formatted[i].len());
                }
                let total_w: usize = col_w.iter().sum::<usize>() + ncols.saturating_sub(1) * 2;
                if cfg.line_width == 0 || total_w <= cfg.line_width || ncols == 1 {
                    chosen_cols = ncols;
                    chosen_widths = col_w;
                    break;
                }
            }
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
                    out.extend_from_slice(&formatted[idx]);
                    pos += formatted[idx].len();
                    if has_next {
                        let target = pos - formatted[idx].len() + chosen_widths[c] + 2;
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

fn should_hide(name: &[u8], is_cli: bool, cfg: &LsConfig<'_>) -> bool {
    if is_cli {
        return false;
    }
    if name == b"." || name == b".." {
        return !cfg.show_all;
    }
    if name.starts_with(b".") && !cfg.show_all && !cfg.almost_all {
        return true;
    }
    if cfg.ignore_backups && name.ends_with(b"~") {
        return true;
    }
    if !cfg.show_all && !cfg.almost_all {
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

fn stat_entry(
    full_path: &[u8],
    display_name: &[u8],
    is_cli: bool,
    cfg: &LsConfig<'_>,
    sys: &dyn Sys,
) -> Result<LsEntry, i32> {
    let follow = cfg.deref_all
        || (is_cli && (cfg.deref_cli || cfg.deref_cli_dir))
        || (cfg.format == LsFormat::Long && cfg.deref_all);
    let st = sys.stat(full_path, follow)?;
    let is_sym = (st.mode & 0o170000) == 0o120000;
    let link_target = if cfg.format == LsFormat::Long && is_sym {
        sys.readlink(full_path).ok()
    } else {
        None
    };
    let link_target_mode = if link_target.is_some() && cfg.indicator != IndicatorStyle::None {
        sys.stat(full_path, true).ok().map(|s| s.mode)
    } else {
        None
    };
    Ok(LsEntry {
        name: display_name.to_vec(),
        stat: st,
        stat_ok: true,
        link_target,
        link_target_mode,
    })
}

fn list_directory(
    dir_path: &[u8],
    print_header: bool,
    recursive: bool,
    cfg: &LsConfig<'_>,
    out: &mut Vec<u8>,
    first_section: &mut bool,
    exit_status: &mut i32,
    program_name: &[u8],
    is_cli: bool,
    sys: &mut dyn Sys,
) {
    let raw_entries = match sys.read_dir(dir_path) {
        Ok(e) => e,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot open directory "[..]);
            msg.extend_from_slice(&quote_with_style(dir_path, QuotingStyle::ShellEscapeAlways, cfg.locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            *exit_status = (*exit_status).max(if is_cli { LS_FAILURE } else { LS_MINOR_PROBLEM });
            return;
        }
    };

    let mut names: Vec<Vec<u8>> = Vec::with_capacity(raw_entries.len() + 2);
    if cfg.show_all {
        names.push(b".".to_vec());
        names.push(b"..".to_vec());
    }
    for (n, _) in raw_entries {
        if !should_hide(&n, false, cfg) {
            names.push(n);
        }
    }

    let mut entries: Vec<LsEntry> = Vec::with_capacity(names.len());
    for name in names {
        let mut full = dir_path.to_vec();
        if !full.ends_with(b"/") {
            full.push(b'/');
        }
        full.extend_from_slice(&name);
        match stat_entry(&full, &name, false, cfg, sys) {
            Ok(e) => entries.push(e),
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot access "[..]);
                msg.extend_from_slice(&quote_with_style(&full, QuotingStyle::ShellEscapeAlways, cfg.locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                *exit_status = (*exit_status).max(LS_MINOR_PROBLEM);
            }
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
        out.extend_from_slice(&format_ls_name(dir_path, cfg.quoting, cfg.locale));
        out.extend_from_slice(b":\n");
    }
    render_entries(out, &entries, cfg, true);

    if recursive {
        for e in &entries {
            if e.name == b"." || e.name == b".." {
                continue;
            }
            if e.stat_ok && (e.stat.mode & 0o170000) == 0o040000 {
                let mut sub = dir_path.to_vec();
                if !sub.ends_with(b"/") {
                    sub.push(b'/');
                }
                sub.extend_from_slice(&e.name);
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
                    sys,
                );
            }
        }
    }
}

pub(crate) fn run_with_personality(
    pers: LsPersonality,
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> i32 {
    let locale = current_locale(sys);
    let mut all_specs = SPECS.to_vec();
    all_specs.push(SHORT_Z_SPEC);
    all_specs.push(ZERO_SPEC);
    all_specs.push(ONE_SPEC);

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &all_specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return LS_FAILURE;
        }
    };

    let stdout_tty = matches!(pers, LsPersonality::Ls) && sys.is_tty(1);
    let mut format = match pers {
        LsPersonality::Ls => {
            if stdout_tty {
                LsFormat::ManyPerLine
            } else {
                LsFormat::SingleColumn
            }
        }
        LsPersonality::Dir => LsFormat::ManyPerLine,
        LsPersonality::Vdir => LsFormat::Long,
    };
    let mut quoting = match pers {
        LsPersonality::Ls => {
            if let Some(qs) = sys.env_var(b"QUOTING_STYLE") {
                parse_quoting_style(&qs).map(QuoteMode::Style).unwrap_or(QuoteMode::Literal)
            } else if stdout_tty {
                QuoteMode::Style(QuotingStyle::ShellEscape)
            } else {
                QuoteMode::Literal
            }
        }
        LsPersonality::Dir | LsPersonality::Vdir => QuoteMode::EscapeNoQuotes,
    };

    let mut show_all = false;
    let mut almost_all = false;
    let mut ignore_backups = false;
    let mut hide_pats: Vec<&[u8]> = Vec::new();
    let mut ignore_pats: Vec<&[u8]> = Vec::new();
    let mut dir_as_file = false;
    let mut deref_all = false;
    let mut deref_cli = false;
    let mut deref_cli_dir = false;
    let mut indicator = IndicatorStyle::None;
    let mut sort_kind = SortKind::Name;
    let mut time_kind = TimeKind::Mtime;
    let mut time_style = match sys.env_var(b"TIME_STYLE") {
        Some(ts) => parse_time_style(&ts).unwrap_or(TimeStyle::Locale),
        None => TimeStyle::Locale,
    };
    let mut reverse = false;
    let mut recursive = false;
    let mut group_dirs_first = false;
    let mut numeric_ids = false;
    let mut omit_owner = false;
    let mut omit_group = false;
    let mut show_author = false;
    let mut show_inode = false;
    let mut show_size_blocks = false;
    let mut block_size = if sys.env_var(b"POSIXLY_CORRECT").is_some() { 512 } else { 1024 };
    let mut human_1024 = false;
    let mut human_1000 = false;
    let mut line_width = sys
        .env_var(b"COLUMNS")
        .and_then(|v| parse_usize_ascii(&v))
        .unwrap_or(80);
    let mut tabsize = 8usize;
    let mut eol = b'\n';

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name, pers);
                return match write_stdout_checked(sys, program_name, &text, LS_FAILURE) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let prog = match pers {
                    LsPersonality::Ls => "ls",
                    LsPersonality::Dir => "dir",
                    LsPersonality::Vdir => "vdir",
                };
                let text = format_version(prog, &["Richard M. Stallman", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, LS_FAILURE) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => show_all = true,
                x if x == b'A' as i32 => almost_all = true,
                AUTHOR_VAL => show_author = true,
                x if x == b'b' as i32 => quoting = QuoteMode::EscapeNoQuotes,
                BLOCK_SIZE_VAL => {
                    let raw = arg.unwrap_or_default();
                    if let Ok(sz) = parse_unsigned_with_suffix(raw, b"kKMGTPEZYRQ", false) {
                        block_size = u64::try_from(sz).unwrap_or(1024).max(1);
                    }
                }
                x if x == b'B' as i32 => ignore_backups = true,
                x if x == b'c' as i32 => {
                    time_kind = TimeKind::Ctime;
                    if format != LsFormat::Long {
                        sort_kind = SortKind::Time;
                    }
                }
                x if x == b'C' as i32 => format = LsFormat::ManyPerLine,
                COLOR_VAL => {
                    let raw = arg.unwrap_or(b"always");
                    if let Err(err) = argmatch(raw, &WHEN_ENTRIES) {
                        let out = format_argmatch_error(program_name, b"--color", raw, &WHEN_ENTRIES, err, locale);
                        emit_stderr(sys, &out);
                        return LS_FAILURE;
                    }
                }
                x if x == b'd' as i32 => dir_as_file = true,
                x if x == b'D' as i32 => format = LsFormat::Long,
                x if x == b'f' as i32 => {
                    show_all = true;
                    sort_kind = SortKind::None;
                }
                x if x == b'F' as i32 => {
                    if let Some(raw) = arg {
                        match argmatch(raw, &WHEN_ENTRIES) {
                            Ok(0) => indicator = IndicatorStyle::None,
                            Ok(_) => indicator = IndicatorStyle::Classify,
                            Err(err) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(program_name, b"--classify", raw, &WHEN_ENTRIES, err, locale),
                                );
                                return LS_FAILURE;
                            }
                        }
                    } else {
                        indicator = IndicatorStyle::Classify;
                    }
                }
                FILE_TYPE_VAL => indicator = IndicatorStyle::FileType,
                FORMAT_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &FORMAT_ENTRIES) {
                        Ok(f) => format = f,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(program_name, b"--format", raw, &FORMAT_ENTRIES, err, locale),
                            );
                            return LS_FAILURE;
                        }
                    }
                }
                FULL_TIME_VAL => {
                    format = LsFormat::Long;
                    time_style = TimeStyle::FullIso;
                }
                x if x == b'g' as i32 => {
                    format = LsFormat::Long;
                    omit_owner = true;
                }
                GROUP_DIRS_FIRST_VAL => group_dirs_first = true,
                x if x == b'G' as i32 => omit_group = true,
                x if x == b'h' as i32 => {
                    human_1024 = true;
                    human_1000 = false;
                }
                SI_VAL => {
                    human_1000 = true;
                    human_1024 = false;
                }
                x if x == b'H' as i32 => deref_cli = true,
                DEREF_CLI_SYMLINK_TO_DIR_VAL => deref_cli_dir = true,
                HIDE_VAL => {
                    if let Some(p) = arg {
                        hide_pats.push(p);
                    }
                }
                HYPERLINK_VAL => {}
                INDICATOR_STYLE_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &INDICATOR_ENTRIES) {
                        Ok(ind) => indicator = ind,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(program_name, b"--indicator-style", raw, &INDICATOR_ENTRIES, err, locale),
                            );
                            return LS_FAILURE;
                        }
                    }
                }
                x if x == b'i' as i32 => show_inode = true,
                x if x == b'I' as i32 => {
                    if let Some(p) = arg {
                        ignore_pats.push(p);
                    }
                }
                x if x == b'k' as i32 => {
                    block_size = 1024;
                    human_1024 = false;
                    human_1000 = false;
                }
                x if x == b'l' as i32 => format = LsFormat::Long,
                x if x == b'L' as i32 => deref_all = true,
                x if x == b'm' as i32 => format = LsFormat::WithCommas,
                x if x == b'n' as i32 => {
                    format = LsFormat::Long;
                    numeric_ids = true;
                }
                x if x == b'N' as i32 => quoting = QuoteMode::Literal,
                x if x == b'o' as i32 => {
                    format = LsFormat::Long;
                    omit_group = true;
                }
                x if x == b'p' as i32 => indicator = IndicatorStyle::Slash,
                x if x == b'q' as i32 || x == SHOW_CONTROL_CHARS_VAL => {}
                x if x == b'Q' as i32 => quoting = QuoteMode::CQuotes,
                QUOTING_STYLE_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &QUOTING_ENTRIES) {
                        Ok(st) => quoting = QuoteMode::Style(st),
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(program_name, b"--quoting-style", raw, &QUOTING_ENTRIES, err, locale),
                            );
                            return LS_FAILURE;
                        }
                    }
                }
                x if x == b'r' as i32 => reverse = true,
                x if x == b'R' as i32 => recursive = true,
                x if x == b's' as i32 => show_size_blocks = true,
                x if x == b'S' as i32 => sort_kind = SortKind::Size,
                SORT_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &SORT_ENTRIES) {
                        Ok(sk) => sort_kind = sk,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(program_name, b"--sort", raw, &SORT_ENTRIES, err, locale),
                            );
                            return LS_FAILURE;
                        }
                    }
                }
                TIME_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &TIME_ENTRIES) {
                        Ok(tk) => time_kind = tk,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(program_name, b"--time", raw, &TIME_ENTRIES, err, locale),
                            );
                            return LS_FAILURE;
                        }
                    }
                }
                TIME_STYLE_VAL => {
                    let raw = arg.unwrap_or_default();
                    if let Some(ts) = parse_time_style(raw) {
                        time_style = ts;
                    } else {
                        let mut full = format_error(
                            program_name,
                            None,
                            format!(
                                "invalid argument '{}' for 'time style'",
                                core::str::from_utf8(raw).unwrap_or("")
                            )
                            .as_bytes(),
                        );
                        append_try_help(&mut full, program_name);
                        emit_stderr(sys, &full);
                        return LS_FAILURE;
                    }
                }
                x if x == b't' as i32 => sort_kind = SortKind::Time,
                x if x == b'T' as i32 => {
                    if let Some(t) = arg.and_then(parse_usize_ascii) {
                        tabsize = t;
                    }
                }
                x if x == b'u' as i32 => {
                    time_kind = TimeKind::Atime;
                    if format != LsFormat::Long {
                        sort_kind = SortKind::Time;
                    }
                }
                x if x == b'U' as i32 => sort_kind = SortKind::None,
                x if x == b'v' as i32 => sort_kind = SortKind::Name,
                x if x == b'w' as i32 => {
                    if let Some(w) = arg.and_then(parse_usize_ascii) {
                        line_width = w;
                    }
                }
                x if x == b'x' as i32 => format = LsFormat::Horizontal,
                x if x == b'X' as i32 => sort_kind = SortKind::Extension,
                ZERO_VAL => eol = 0,
                x if x == b'1' as i32 => format = LsFormat::SingleColumn,
                _ => {}
            },
        }
    }

    let cfg = LsConfig {
        format,
        show_all,
        almost_all,
        ignore_backups,
        hide_pats,
        ignore_pats,
        deref_all,
        deref_cli,
        deref_cli_dir,
        indicator,
        quoting,
        locale,
        tr_locale: is_tr_locale(sys),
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
        block_size,
        human_1024,
        human_1000,
        line_width,
        tabsize,
        eol,
        now_sec: sys.clock_realtime_sec().unwrap_or(0),
        passwd_db: sys.read_file(b"/etc/passwd").unwrap_or_default(),
        group_db: sys.read_file(b"/etc/group").unwrap_or_default(),
    };

    let targets: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b".".as_slice()]
    } else {
        parsed.operands
    };

    let mut file_entries: Vec<LsEntry> = Vec::new();
    let mut dir_targets: Vec<&[u8]> = Vec::new();
    let mut exit_status = 0i32;

    for &t in &targets {
        let follow = cfg.deref_all || cfg.deref_cli;
        match sys.stat(t, follow) {
            Ok(st) => {
                let mut is_dir = (st.mode & 0o170000) == 0o040000;
                if !is_dir && cfg.deref_cli_dir && (st.mode & 0o170000) == 0o120000 {
                    if let Ok(tgt_st) = sys.stat(t, true) {
                        if (tgt_st.mode & 0o170000) == 0o040000 {
                            is_dir = true;
                        }
                    }
                }
                if is_dir && !dir_as_file {
                    dir_targets.push(t);
                } else {
                    match stat_entry(t, t, true, &cfg, sys) {
                        Ok(e) => file_entries.push(e),
                        Err(errno) => {
                            let mut msg = Vec::from(&b"cannot access "[..]);
                            msg.extend_from_slice(&quote_with_style(t, QuotingStyle::ShellEscapeAlways, locale));
                            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                            exit_status = LS_FAILURE;
                        }
                    }
                }
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot access "[..]);
                msg.extend_from_slice(&quote_with_style(t, QuotingStyle::ShellEscapeAlways, locale));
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
        render_entries(&mut out, &file_entries, &cfg, false);
        first_section = false;
    }

    let show_headers = recursive || !file_entries.is_empty() || targets.len() > 1;
    if cfg.sort_kind == SortKind::Name {
        dir_targets.sort_by(|a, b| locale_name_cmp(a, b, cfg.locale));
        if cfg.reverse {
            dir_targets.reverse();
        }
    }
    for d in dir_targets {
        list_directory(
            d,
            show_headers,
            recursive,
            &cfg,
            &mut out,
            &mut first_section,
            &mut exit_status,
            program_name,
            true,
            sys,
        );
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, LS_FAILURE) {
            return code;
        }
    }
    exit_status
}

fn parse_usize_ascii(raw: &[u8]) -> Option<usize> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0usize;
    for &b in raw {
        v = v.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_time_style(raw: &[u8]) -> Option<TimeStyle> {
    let stripped = raw.strip_prefix(b"posix-").unwrap_or(raw);
    if let Some(fmt) = stripped.strip_prefix(b"+") {
        return Some(TimeStyle::Custom(fmt.to_vec()));
    }
    match stripped {
        b"full-iso" => Some(TimeStyle::FullIso),
        b"long-iso" => Some(TimeStyle::LongIso),
        b"iso" => Some(TimeStyle::Iso),
        b"locale" => Some(TimeStyle::Locale),
        _ => None,
    }
}

pub fn run_ls(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_with_personality(LsPersonality::Ls, program_name, args, sys)
}

pub fn run_dir(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_with_personality(LsPersonality::Dir, program_name, args, sys)
}

pub fn run_vdir(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_with_personality(LsPersonality::Vdir, program_name, args, sys)
}
