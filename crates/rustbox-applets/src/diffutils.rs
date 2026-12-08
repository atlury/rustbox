// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::append_strerror;
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::quote::{QuotingStyle, quote_locale, quote_with_style};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_core::size::parse_unsigned_with_suffix;
use rustbox_core::text_diff::{
    DiffHunk, DiffOp, ascii_fold_lower, cmp_octal_hi, cmp_octal_lo, cmp_octal_mid, diff_by,
    diff_change_hunks, diff_merge_status, split_lines_no_eol,
};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_core::wc_core::unicode_char_width;
use rustbox_sys::{FileStat, Sys};

use crate::common::{current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked};

fn parse_size(s: &[u8]) -> Result<u128, ()> {
    parse_unsigned_with_suffix(s, b"bkKMGTPEZY", false).map_err(|_| ())
}

fn parse_cmp_size(s: &[u8]) -> Result<Option<u64>, ()> {
    if !s.is_empty() && s.iter().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = core::str::from_utf8(s).unwrap_or("").parse::<u64>() {
            return Ok(Some(v));
        }
        return Ok(None);
    }
    match parse_size(s) {
        Ok(v) if v <= u64::MAX as u128 => Ok(Some(v as u64)),
        Ok(_) => Ok(None),
        Err(()) => Err(()),
    }
}

fn cmp_close_fds(sys: &mut dyn Sys, fd1: Option<i32>, fd2: Option<i32>) {
    if let Some(fd) = fd1 {
        let _ = sys.close_fd(fd);
    }
    if let Some(fd) = fd2 {
        let _ = sys.close_fd(fd);
    }
}

fn cmp_skip_bytes(sys: &mut dyn Sys, fd_opt: Option<i32>, st_opt: Option<&FileStat>, skip: u64) {
    if skip == 0 {
        return;
    }
    if let Some(fd) = fd_opt {
        if let Some(st) = st_opt {
            if (st.mode & 0o170000) == 0o100000 && st.size >= 0 {
                let target = (skip as u128).min(st.size as u128) as i64;
                if sys.lseek_set(fd, target).is_ok() {
                    return;
                }
            }
        }
    }
    let mut rem = skip;
    let mut scratch = [0u8; 8192];
    while rem > 0 {
        let want = (rem.min(scratch.len() as u64)) as usize;
        let got = match fd_opt {
            Some(fd) => sys.read_fd(fd, &mut scratch[..want]),
            None => sys.read_stdin(&mut scratch[..want]),
        };
        match got {
            Ok(0) | Err(_) => break,
            Ok(n) => rem -= n as u64,
        }
    }
}

fn cmp_read_chunk(sys: &mut dyn Sys, fd_opt: Option<i32>, buf: &mut [u8]) -> usize {
    let mut filled = 0usize;
    while filled < buf.len() {
        let res = match fd_opt {
            Some(fd) => sys.read_fd(fd, &mut buf[filled..]),
            None => sys.read_stdin(&mut buf[filled..]),
        };
        match res {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    filled
}

const CMP_VERSION: &[u8] = b"\
cmp (GNU diffutils) 3.12
Copyright (C) 2025 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Torbjorn Granlund and David MacKenzie.
";

const CMP_HELP_TAIL: &[u8] = b"\
 [OPTION]... FILE1 [FILE2 [SKIP1 [SKIP2]]]
Compare two files byte by byte.

The optional SKIP1 and SKIP2 specify the number of bytes to skip
at the beginning of each file (zero by default).

Mandatory arguments to long options are mandatory for short options too.
  -b, --print-bytes          print differing bytes
  -i, --ignore-initial=SKIP         skip first SKIP bytes of both inputs
  -i, --ignore-initial=SKIP1:SKIP2  skip first SKIP1 bytes of FILE1 and
                                      first SKIP2 bytes of FILE2
  -l, --verbose              output byte numbers and differing byte values
  -n, --bytes=LIMIT          compare at most LIMIT bytes
  -s, --quiet, --silent      suppress all normal output
      --help                 display this help and exit
  -v, --version              output version information and exit

SKIP values may be followed by the following multiplicative suffixes:
kB 1000, K 1024, MB 1,000,000, M 1,048,576,
GB 1,000,000,000, G 1,073,741,824, and so on for T, P, E, Z, Y.

If a FILE is '-' or missing, read standard input.
Exit status is 0 if inputs are the same, 1 if different, 2 if trouble.

Report bugs to: bug-diffutils@gnu.org
GNU diffutils home page: <https://www.gnu.org/software/diffutils/>
General help using GNU software: <https://www.gnu.org/gethelp/>
";

const DIFF_VERSION: &[u8] = b"\
diff (GNU diffutils) 3.12
Copyright (C) 2025 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Paul Eggert, Mike Haertel, David Hayes,
Richard Stallman, and Len Tower.
";

const DIFF_HELP_TAIL: &[u8] = b"\
 [OPTION]... FILES
Compare FILES line by line.

Mandatory arguments to long options are mandatory for short options too.
      --normal                  output a normal diff (the default)
  -q, --brief                   report only when files differ
  -s, --report-identical-files  report when two files are the same
  -c, -C NUM, --context[=NUM]   output NUM (default 3) lines of copied context
  -u, -U NUM, --unified[=NUM]   output NUM (default 3) lines of unified context
  -e, --ed                      output an ed script
  -n, --rcs                     output an RCS format diff
  -y, --side-by-side            output in two columns
  -W, --width=NUM               output at most NUM (default 130) print columns
      --left-column             output only the left column of common lines
      --suppress-common-lines   do not output common lines

  -p, --show-c-function         show which C function each change is in
  -F, --show-function-line=RE   show the most recent line matching RE
      --label LABEL             use LABEL instead of file name and timestamp
                                  (can be repeated)

  -t, --expand-tabs             expand tabs to spaces in output
  -T, --initial-tab             make tabs line up by prepending a tab
      --tabsize=NUM             tab stops every NUM (default 8) print columns
      --suppress-blank-empty    suppress space or tab before empty output lines
  -l, --paginate                pass output through 'pr' to paginate it

  -r, --recursive                 recursively compare any subdirectories found
      --no-dereference            don't follow symbolic links
  -N, --new-file                  treat absent files as empty
      --unidirectional-new-file   treat absent first files as empty
      --ignore-file-name-case     ignore case when comparing file names
      --no-ignore-file-name-case  consider case when comparing file names
  -x, --exclude=PAT               exclude files that match PAT
  -X, --exclude-from=FILE         exclude files that match any pattern in FILE
  -S, --starting-file=FILE        start with FILE when comparing directories
      --from-file=FILE1           compare FILE1 to all operands;
                                    FILE1 can be a directory
      --to-file=FILE2             compare all operands to FILE2;
                                    FILE2 can be a directory

  -i, --ignore-case               ignore case differences in file contents
  -E, --ignore-tab-expansion      ignore changes due to tab expansion
  -Z, --ignore-trailing-space     ignore white space at line end
  -b, --ignore-space-change       ignore changes in the amount of white space
  -w, --ignore-all-space          ignore all white space
  -B, --ignore-blank-lines        ignore changes where lines are all blank
  -I, --ignore-matching-lines=RE  ignore changes where all lines match RE

  -a, --text                      treat all files as text
      --strip-trailing-cr         strip trailing carriage return on input

  -D, --ifdef=NAME                output merged file with '#ifdef NAME' diffs
      --GTYPE-group-format=GFMT   format GTYPE input groups with GFMT
      --line-format=LFMT          format all input lines with LFMT
      --LTYPE-line-format=LFMT    format LTYPE input lines with LFMT
    These format options provide fine-grained control over the output
      of diff, generalizing -D/--ifdef.
    LTYPE is 'old', 'new', or 'unchanged'.  GTYPE is LTYPE or 'changed'.
    GFMT (only) may contain:
      %<  lines from FILE1
      %>  lines from FILE2
      %=  lines common to FILE1 and FILE2
      %[-][WIDTH][.[PREC]]{doxX}LETTER  printf-style spec for LETTER
        LETTERs are as follows for new group, lower case for old group:
          F  first line number
          L  last line number
          N  number of lines = L-F+1
          E  F-1
          M  L+1
      %(A=B?T:E)  if A equals B then T else E
    LFMT (only) may contain:
      %L  contents of line
      %l  contents of line, excluding any trailing newline
      %[-][WIDTH][.[PREC]]{doxX}n  printf-style spec for input line number
    Both GFMT and LFMT may contain:
      %%  %
      %c'C'  the single character C
      %c'\\OOO'  the character with octal code OOO
      C    the character C (other characters represent themselves)

  -d, --minimal            try hard to find a smaller set of changes
      --horizon-lines=NUM  keep NUM lines of the common prefix and suffix
      --speed-large-files  assume large files and many scattered small changes
      --color[=WHEN]       color output; WHEN is 'never', 'always', or 'auto';
                             plain --color means --color='auto'
      --palette=PALETTE    the colors to use when --color is active; PALETTE is
                             a colon-separated list of terminfo capabilities

      --help               display this help and exit
  -v, --version            output version information and exit

FILES are 'FILE1 FILE2' or 'DIR1 DIR2' or 'DIR FILE' or 'FILE DIR'.
If --from-file or --to-file is given, there are no restrictions on FILE(s).
If a FILE is '-', read standard input.
Exit status is 0 if inputs are the same, 1 if different, 2 if trouble.

Report bugs to: bug-diffutils@gnu.org
GNU diffutils home page: <https://www.gnu.org/software/diffutils/>
General help using GNU software: <https://www.gnu.org/gethelp/>
";

const DIFF3_VERSION: &[u8] = b"\
diff3 (GNU diffutils) 3.12
Copyright (C) 2025 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Randy Smith.
";

const DIFF3_HELP_TAIL: &[u8] = b"\
 [OPTION]... MYFILE OLDFILE YOURFILE
Compare three files line by line.

Mandatory arguments to long options are mandatory for short options too.
  -A, --show-all              output all changes, bracketing conflicts

  -e, --ed                    output ed script incorporating changes
                                from OLDFILE to YOURFILE into MYFILE
  -E, --show-overlap          like -e, but bracket conflicts
  -3, --easy-only             like -e, but incorporate only nonoverlapping changes
  -x, --overlap-only          like -e, but incorporate only overlapping changes
  -X                          like -x, but bracket conflicts
  -i                          append 'w' and 'q' commands to ed scripts

  -m, --merge                 output actual merged file, according to
                                -A if no other options are given

  -a, --text                  treat all files as text
      --strip-trailing-cr     strip trailing carriage return on input
  -T, --initial-tab           make tabs line up by prepending a tab
      --diff-program=PROGRAM  use PROGRAM to compare files
  -L, --label=LABEL           use LABEL instead of file name
                                (can be repeated up to three times)

      --help                  display this help and exit
  -v, --version               output version information and exit

The default output format is a somewhat human-readable representation of
the changes.

The -e, -E, -x, -X (and corresponding long) options cause an ed script
to be output instead of the default.

Finally, the -m (--merge) option causes diff3 to do the merge internally
and output the actual merged file.  For unusual input, this is more
robust than using ed.

If a FILE is '-', read standard input.
Exit status is 0 if successful, 1 if conflicts, 2 if trouble.

Report bugs to: bug-diffutils@gnu.org
GNU diffutils home page: <https://www.gnu.org/software/diffutils/>
General help using GNU software: <https://www.gnu.org/gethelp/>
";

const SDIFF_VERSION: &[u8] = b"\
sdiff (GNU diffutils) 3.12
Copyright (C) 2025 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Thomas Lord.
";

const SDIFF_HELP_TAIL: &[u8] = b"\
 [OPTION]... FILE1 FILE2
Side-by-side merge of differences between FILE1 and FILE2.

Mandatory arguments to long options are mandatory for short options too.
  -o, --output=FILE            operate interactively, sending output to FILE

  -i, --ignore-case            consider upper- and lower-case to be the same
  -E, --ignore-tab-expansion   ignore changes due to tab expansion
  -Z, --ignore-trailing-space  ignore white space at line end
  -b, --ignore-space-change    ignore changes in the amount of white space
  -W, --ignore-all-space       ignore all white space
  -B, --ignore-blank-lines     ignore changes whose lines are all blank
  -I, --ignore-matching-lines=RE  ignore changes all whose lines match RE
      --strip-trailing-cr      strip trailing carriage return on input
  -a, --text                   treat all files as text

  -w, --width=NUM              output at most NUM (default 130) print columns
  -l, --left-column            output only the left column of common lines
  -s, --suppress-common-lines  do not output common lines

  -t, --expand-tabs            expand tabs to spaces in output
      --tabsize=NUM            tab stops at every NUM (default 8) print columns

  -d, --minimal                try hard to find a smaller set of changes
  -H, --speed-large-files      assume large files, many scattered small changes
      --diff-program=PROGRAM   use PROGRAM to compare files

      --help                   display this help and exit
  -v, --version                output version information and exit

If a FILE is '-', read standard input.
Exit status is 0 if inputs are the same, 1 if different, 2 if trouble.

Report bugs to: bug-diffutils@gnu.org
GNU diffutils home page: <https://www.gnu.org/software/diffutils/>
General help using GNU software: <https://www.gnu.org/gethelp/>
";

const WD_ABBR: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];

fn emit_diffutils_getopt_err(sys: &mut dyn Sys, prog: &[u8], raw: &[u8]) {
    let needle = b"\nTry '";
    if let Some(pos) = raw.windows(needle.len()).position(|w| w == needle) {
        let mut msg = Vec::new();
        msg.extend_from_slice(&raw[..=pos]);
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(&raw[pos + 1..]);
        emit_stderr(sys, &msg);
    } else {
        emit_stderr(sys, raw);
    }
}

fn emit_missing_operand(sys: &mut dyn Sys, prog: &[u8]) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": missing operand\n");
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": Try '");
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b" --help' for more information.\n");
    emit_stderr(sys, &msg);
    2
}

fn emit_path_errno(sys: &mut dyn Sys, prog: &[u8], path: &[u8], errno: i32) {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(path);
    msg.extend_from_slice(b": ");
    append_strerror(&mut msg, errno);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
}

fn read_stdin_all(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sys.read_stdin(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn format_octal_padded(b: u8) -> [u8; 3] {
    let hi = cmp_octal_hi(b);
    let mid = cmp_octal_mid(b);
    let lo = cmp_octal_lo(b);
    let d0 = if hi == 0 { b' ' } else { b'0' + hi };
    let d1 = if hi == 0 && mid == 0 { b' ' } else { b'0' + mid };
    [d0, d1, b'0' + lo]
}

fn format_cmp_byte_char(b: u8) -> Vec<u8> {
    if b == 0x7f {
        b"^?".to_vec()
    } else if b < 0x20 {
        alloc::vec![b'^', b + 0x40]
    } else if b < 0x7f {
        alloc::vec![b]
    } else {
        let low = b & 0x7f;
        let mut out = b"M-".to_vec();
        out.extend_from_slice(&format_cmp_byte_char(low));
        out
    }
}

pub fn run_cmp(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 6] = [
        OptSpec { long: "print-bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "print-chars", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "ignore-initial", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
        OptSpec { long: "verbose", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "bytes", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "quiet", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    ];
    const EXTRA: [OptSpec<'static>; 2] = [
        OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    ];
    let mut all = Vec::with_capacity(SPECS.len() + EXTRA.len());
    all.extend_from_slice(&SPECS);
    all.extend_from_slice(&EXTRA);

    let mut print_bytes = false;
    let mut verbose = false;
    let mut quiet = false;
    let mut skip1: u64 = 0;
    let mut skip2: u64 = 0;
    let mut limit: Option<u64> = None;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &all,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_diffutils_getopt_err(sys, program_name, &err.stderr);
            return 2;
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, .. } if val == b'b' as i32 || val == b'c' as i32 => {
                print_bytes = true
            }
            OptEvent::Option { val, .. } if val == b'l' as i32 => {
                if quiet {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": options -l and -s are incompatible\n");
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": Try '");
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b" --help' for more information.\n");
                    emit_stderr(sys, &msg);
                    return 2;
                }
                verbose = true;
            }
            OptEvent::Option { val, .. } if val == b's' as i32 => {
                if verbose {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": options -l and -s are incompatible\n");
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": Try '");
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b" --help' for more information.\n");
                    emit_stderr(sys, &msg);
                    return 2;
                }
                quiet = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'i' as i32 => {
                if let Some(colon) = a.iter().position(|&b| b == b':') {
                    skip1 = parse_cmp_size(&a[..colon]).ok().flatten().unwrap_or(u64::MAX);
                    skip2 = parse_cmp_size(&a[colon + 1..]).ok().flatten().unwrap_or(u64::MAX);
                } else {
                    let s = parse_cmp_size(a).ok().flatten().unwrap_or(u64::MAX);
                    skip1 = s;
                    skip2 = s;
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'n' as i32 => {
                limit = match parse_cmp_size(a) {
                    Ok(v) => v,
                    Err(()) => Some(0),
                };
            }
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                return match write_stdout_checked(sys, program_name, CMP_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, CMP_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                let mut msg = Vec::new();
                msg.extend_from_slice(b"Usage: ");
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(CMP_HELP_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    if operands.is_empty() || operands.len() > 4 {
        return emit_missing_operand(sys, program_name);
    }

    let f1 = operands[0];
    let f2 = operands.get(1).copied().unwrap_or(b"-");
    if let Some(s1) = operands.get(2) {
        skip1 = parse_cmp_size(s1).ok().flatten().unwrap_or(u64::MAX);
    }
    if let Some(s2) = operands.get(3) {
        skip2 = parse_cmp_size(s2).ok().flatten().unwrap_or(u64::MAX);
    }

    let fd1 = if f1 == b"-" {
        None
    } else {
        match sys.open_file_read(f1) {
            Ok(fd) => Some(fd),
            Err(e) => {
                if !quiet {
                    emit_path_errno(sys, program_name, f1, e);
                }
                return 2;
            }
        }
    };
    let fd2 = if f2 == b"-" {
        None
    } else {
        match sys.open_file_read(f2) {
            Ok(fd) => Some(fd),
            Err(e) => {
                cmp_close_fds(sys, fd1, None);
                if !quiet {
                    emit_path_errno(sys, program_name, f2, e);
                }
                return 2;
            }
        }
    };

    if f1 == b"-" && f2 == b"-" && skip1 == skip2 {
        cmp_close_fds(sys, fd1, fd2);
        return 0;
    }

    let st1 = fd1.and_then(|fd| sys.fstat_fd(fd).ok());
    let st2 = fd2.and_then(|fd| sys.fstat_fd(fd).ok());

    if let (Some(a), Some(b)) = (&st1, &st2) {
        if a.dev != 0 && a.dev == b.dev && a.ino == b.ino && skip1 == skip2 {
            cmp_close_fds(sys, fd1, fd2);
            return 0;
        }
    }

    let stdout_is_devnull = if !quiet {
        if let (Ok(out_st), Ok(null_st)) = (sys.fstat_fd(1), sys.stat(b"/dev/null", true)) {
            (out_st.mode & 0o170000) == 0o020000
                && out_st.dev == null_st.dev
                && out_st.ino == null_st.ino
        } else {
            false
        }
    } else {
        false
    };

    if (quiet || stdout_is_devnull)
        && let (Some(a), Some(b)) = (&st1, &st2)
        && (a.mode & 0o170000) == 0o100000
        && (b.mode & 0o170000) == 0o100000
        && a.size > 0
        && b.size > 0
    {
        let rem1 = (a.size as u64).saturating_sub(skip1);
        let rem2 = (b.size as u64).saturating_sub(skip2);
        let min_rem = rem1.min(rem2);
        if rem1 != rem2 && limit.map_or(true, |l| min_rem < l) {
            cmp_close_fds(sys, fd1, fd2);
            return 1;
        }
    }

    cmp_skip_bytes(sys, fd1, st1.as_ref(), skip1);
    cmp_skip_bytes(sys, fd2, st2.as_ref(), skip2);

    let est_max = match (&st1, &st2) {
        (Some(a), Some(b))
            if (a.mode & 0o170000) == 0o100000
                && (b.mode & 0o170000) == 0o100000
                && a.size >= 0
                && b.size >= 0 =>
        {
            let rem1 = (a.size as u64).saturating_sub(skip1);
            let rem2 = (b.size as u64).saturating_sub(skip2);
            let m = rem1.min(rem2);
            limit.map_or(m, |l| l.min(m))
        }
        _ => limit.unwrap_or(0),
    };
    let width = if est_max > 0 {
        format!("{est_max}").len().max(1)
    } else {
        1
    };

    let mut compared_bytes: u64 = 0;
    let mut newlines_seen: u64 = 0;
    let mut last_byte: Option<u8> = None;
    let mut differ = false;
    let mut out = Vec::new();
    let mut buf1 = [0u8; 32768];
    let mut buf2 = [0u8; 32768];
    let mut eof_shorter: Option<&[u8]> = None;

    loop {
        let want = match limit {
            Some(l) if compared_bytes >= l => 0,
            Some(l) => ((l - compared_bytes).min(buf1.len() as u64)) as usize,
            None => buf1.len(),
        };
        if want == 0 {
            break;
        }
        let n1 = cmp_read_chunk(sys, fd1, &mut buf1[..want]);
        let n2 = cmp_read_chunk(sys, fd2, &mut buf2[..want]);
        let n = n1.min(n2);

        for i in 0..n {
            let a = buf1[i];
            let b = buf2[i];
            compared_bytes += 1;
            if a != b {
                differ = true;
                if quiet {
                    cmp_close_fds(sys, fd1, fd2);
                    return 1;
                }
                let line_num = newlines_seen + 1;
                if verbose {
                    let oa = format_octal_padded(a);
                    let ob = format_octal_padded(b);
                    out.extend_from_slice(
                        format!("{:>width$} ", compared_bytes, width = width).as_bytes(),
                    );
                    out.extend_from_slice(&oa);
                    if print_bytes {
                        out.push(b' ');
                        let ca = format_cmp_byte_char(a);
                        let pad = 4usize.saturating_sub(ca.len());
                        out.extend_from_slice(&ca);
                        for _ in 0..pad {
                            out.push(b' ');
                        }
                        out.push(b' ');
                        out.extend_from_slice(&ob);
                        out.push(b' ');
                        out.extend_from_slice(&format_cmp_byte_char(b));
                    } else {
                        out.push(b' ');
                        out.extend_from_slice(&ob);
                    }
                    out.push(b'\n');
                    if out.len() >= 32768 {
                        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
                            cmp_close_fds(sys, fd1, fd2);
                            return c;
                        }
                        out.clear();
                    }
                } else {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(f1);
                    msg.extend_from_slice(b" ");
                    msg.extend_from_slice(f2);
                    let unit = if print_bytes { "byte" } else { "char" };
                    msg.extend_from_slice(
                        format!(" differ: {unit} {compared_bytes}, line {line_num}").as_bytes(),
                    );
                    if print_bytes {
                        let oa = format_octal_padded(a);
                        let ob = format_octal_padded(b);
                        let ca = format_cmp_byte_char(a);
                        let cb = format_cmp_byte_char(b);
                        msg.extend_from_slice(b" is ");
                        msg.extend_from_slice(&oa);
                        msg.push(b' ');
                        msg.extend_from_slice(&ca);
                        msg.push(b' ');
                        msg.extend_from_slice(&ob);
                        msg.push(b' ');
                        msg.extend_from_slice(&cb);
                    }
                    msg.push(b'\n');
                    cmp_close_fds(sys, fd1, fd2);
                    if let Err(c) = write_stdout_checked(sys, program_name, &msg, 2) {
                        return c;
                    }
                    return 1;
                }
            }
            if a == b'\n' {
                newlines_seen += 1;
            }
            last_byte = Some(a);
        }

        if n1 != n2 {
            eof_shorter = Some(if n1 < n2 { f1 } else { f2 });
            break;
        }
        if n == 0 {
            break;
        }
    }

    cmp_close_fds(sys, fd1, fd2);

    if let Some(shorter) = eof_shorter {
        if !verbose {
            out.clear();
        }
        if verbose && !out.is_empty() {
            if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
                return c;
            }
            out.clear();
        }
        if !quiet {
            let loc = current_locale(sys);
            let qshorter = quote_with_style(shorter, QuotingStyle::ShellAlways, loc);
            let mut msg = Vec::new();
            msg.extend_from_slice(program_name);
            msg.extend_from_slice(b": EOF on ");
            msg.extend_from_slice(&qshorter);
            if compared_bytes == 0 {
                msg.extend_from_slice(b" which is empty\n");
            } else if verbose {
                msg.extend_from_slice(format!(" after byte {compared_bytes}\n").as_bytes());
            } else if last_byte == Some(b'\n') {
                msg.extend_from_slice(
                    format!(" after byte {compared_bytes}, line {newlines_seen}\n").as_bytes(),
                );
            } else {
                msg.extend_from_slice(
                    format!(
                        " after byte {compared_bytes}, in line {}\n",
                        newlines_seen + 1
                    )
                    .as_bytes(),
                );
            }
            emit_stderr(sys, &msg);
        }
        return 1;
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    finish_stdout(sys, program_name, if differ { 1 } else { 0 }, 2)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffFormat {
    Normal,
    Unified(usize),
    Context(usize),
    SideBySide,
    Ed,
    ForwardEd,
    Rcs,
    Ifdef,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColorMode {
    Never,
    Auto,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColorCtx {
    Reset,
    Header,
    LineNumber,
    Add,
    Delete,
}

#[derive(Clone)]
struct ColorPalette {
    lc: Vec<u8>,
    rc: Vec<u8>,
    ec: Vec<u8>,
    rs: Vec<u8>,
    hd: Vec<u8>,
    ad: Vec<u8>,
    de: Vec<u8>,
    ln: Vec<u8>,
}

impl Default for ColorPalette {
    fn default() -> Self {
        Self {
            lc: b"\x1b[".to_vec(),
            rc: b"m".to_vec(),
            ec: Vec::new(),
            rs: b"0".to_vec(),
            hd: b"1".to_vec(),
            ad: b"32".to_vec(),
            de: b"31".to_vec(),
            ln: b"36".to_vec(),
        }
    }
}

fn parse_palette_funky(src: &[u8], pos: &mut usize, equals_end: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while *pos < src.len() {
        let b = src[*pos];
        if b == b':' || (equals_end && b == b'=') {
            return Some(out);
        }
        if b == b'\\' {
            *pos += 1;
            if *pos >= src.len() {
                return None;
            }
            let esc = src[*pos];
            match esc {
                b'0'..=b'7' => {
                    let mut val = esc - b'0';
                    *pos += 1;
                    while *pos < src.len() && (b'0'..=b'7').contains(&src[*pos]) {
                        val = val.wrapping_shl(3).wrapping_add(src[*pos] - b'0');
                        *pos += 1;
                    }
                    out.push(val);
                    continue;
                }
                b'x' | b'X' => {
                    *pos += 1;
                    let mut val = 0u8;
                    while *pos < src.len() {
                        let d = match src[*pos] {
                            b'0'..=b'9' => src[*pos] - b'0',
                            b'a'..=b'f' => src[*pos] - b'a' + 10,
                            b'A'..=b'F' => src[*pos] - b'A' + 10,
                            _ => break,
                        };
                        val = val.wrapping_shl(4).wrapping_add(d);
                        *pos += 1;
                    }
                    out.push(val);
                    continue;
                }
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'e' => out.push(0x1b),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'v' => out.push(0x0b),
                b'?' => out.push(0x7f),
                b'_' => out.push(b' '),
                other => out.push(other),
            }
            *pos += 1;
        } else if b == b'^' {
            *pos += 1;
            if *pos >= src.len() {
                return None;
            }
            let ch = src[*pos];
            if (b'@'..=b'~').contains(&ch) {
                out.push(ch & 0o37);
                *pos += 1;
            } else if ch == b'?' {
                out.push(0x7f);
                *pos += 1;
            } else {
                return None;
            }
        } else {
            out.push(b);
            *pos += 1;
        }
    }
    Some(out)
}

enum PaletteErr {
    Prefix([u8; 2]),
    Unparsable,
}

impl ColorPalette {
    fn parse(&mut self, palette: &[u8]) -> Result<(), PaletteErr> {
        if palette.is_empty() {
            return Ok(());
        }
        let mut p = 0usize;
        while p < palette.len() {
            let b = palette[p];
            if b == b':' {
                p += 1;
                continue;
            }
            if b == b'*' {
                p += 1;
                if parse_palette_funky(palette, &mut p, true).is_none() {
                    return Err(PaletteErr::Unparsable);
                }
                if p >= palette.len() || palette[p] != b'=' {
                    return Err(PaletteErr::Unparsable);
                }
                p += 1;
                if parse_palette_funky(palette, &mut p, false).is_none() {
                    return Err(PaletteErr::Unparsable);
                }
                continue;
            }
            if p + 2 >= palette.len() || palette[p + 2] != b'=' {
                return Err(PaletteErr::Unparsable);
            }
            let lbl = [palette[p], palette[p + 1]];
            p += 3;
            let Some(val) = parse_palette_funky(palette, &mut p, false) else {
                return Err(PaletteErr::Unparsable);
            };
            match &lbl {
                b"lc" => self.lc = val,
                b"rc" => self.rc = val,
                b"ec" => self.ec = val,
                b"rs" => self.rs = val,
                b"hd" => self.hd = val,
                b"ad" => self.ad = val,
                b"de" => self.de = val,
                b"ln" => self.ln = val,
                _ => return Err(PaletteErr::Prefix(lbl)),
            }
        }
        Ok(())
    }

    fn set(&self, out: &mut Vec<u8>, last: &mut ColorCtx, next: ColorCtx, enabled: bool) {
        if !enabled || *last == next {
            return;
        }
        if next == ColorCtx::Reset && !self.ec.is_empty() {
            out.extend_from_slice(&self.ec);
        } else {
            out.extend_from_slice(&self.lc);
            let code = match next {
                ColorCtx::Reset => &self.rs,
                ColorCtx::Header => &self.hd,
                ColorCtx::LineNumber => &self.ln,
                ColorCtx::Add => &self.ad,
                ColorCtx::Delete => &self.de,
            };
            out.extend_from_slice(code);
            out.extend_from_slice(&self.rc);
        }
        *last = next;
    }
}

#[derive(Clone, Default)]
struct IfdefFormats {
    // 0: unchanged, 1: old, 2: new, 3: changed
    group_format: [Option<Vec<u8>>; 4],
    // 0: unchanged, 1: old, 2: new
    line_format: [Option<Vec<u8>>; 3],
}

impl IfdefFormats {
    fn set_ifdef_symbol(&mut self, sym: &[u8]) {
        self.group_format[0] = Some(b"%=".to_vec());
        let mut old_fmt = b"#ifndef ".to_vec();
        old_fmt.extend_from_slice(sym);
        old_fmt.extend_from_slice(b"\n%<#endif /* ! ");
        old_fmt.extend_from_slice(sym);
        old_fmt.extend_from_slice(b" */\n");
        self.group_format[1] = Some(old_fmt);

        let mut new_fmt = b"#ifdef ".to_vec();
        new_fmt.extend_from_slice(sym);
        new_fmt.extend_from_slice(b"\n%>#endif /* ");
        new_fmt.extend_from_slice(sym);
        new_fmt.extend_from_slice(b" */\n");
        self.group_format[2] = Some(new_fmt);

        let mut chg_fmt = b"#ifndef ".to_vec();
        chg_fmt.extend_from_slice(sym);
        chg_fmt.extend_from_slice(b"\n%<#else /* ");
        chg_fmt.extend_from_slice(sym);
        chg_fmt.extend_from_slice(b" */\n%>#endif /* ");
        chg_fmt.extend_from_slice(sym);
        chg_fmt.extend_from_slice(b" */\n");
        self.group_format[3] = Some(chg_fmt);
    }

    fn finalized(&self) -> ResolvedIfdefFormats {
        let line_unch = self.line_format[0].clone().unwrap_or_else(|| b"%l\n".to_vec());
        let line_old = self.line_format[1].clone().unwrap_or_else(|| b"%l\n".to_vec());
        let line_new = self.line_format[2].clone().unwrap_or_else(|| b"%l\n".to_vec());
        let grp_unch = self.group_format[0].clone().unwrap_or_else(|| b"%=".to_vec());
        let grp_old = self.group_format[1].clone().unwrap_or_else(|| {
            self.group_format[3].clone().unwrap_or_else(|| b"%<".to_vec())
        });
        let grp_new = self.group_format[2].clone().unwrap_or_else(|| {
            self.group_format[3].clone().unwrap_or_else(|| b"%>".to_vec())
        });
        let grp_chg = self.group_format[3].clone().unwrap_or_else(|| {
            let mut v = grp_old.clone();
            v.extend_from_slice(&grp_new);
            v
        });
        ResolvedIfdefFormats {
            group: [grp_unch, grp_old, grp_new, grp_chg],
            line: [line_unch, line_old, line_new],
        }
    }
}

struct ResolvedIfdefFormats {
    group: [Vec<u8>; 4],
    line: [Vec<u8>; 3],
}

impl ResolvedIfdefFormats {
    fn no_diff_means_no_output(&self) -> bool {
        self.group[0].is_empty() || (self.group[0] == b"%=" && self.line[0].is_empty())
    }
}

#[derive(Clone, Copy, Default)]
struct CompareOpts {
    ignore_case: bool,
    ignore_all_space: bool,
    ignore_space_change: bool,
    ignore_blank_lines: bool,
    ignore_tab_expansion: bool,
    ignore_trailing_space: bool,
    text: bool,
    strip_trailing_cr: bool,
}

#[derive(Clone)]
struct ExcludePattern {
    pattern: Vec<u8>,
    casefold: bool,
}

#[derive(Clone, Default)]
struct TzSpec {
    std_offset_secs: i64,
    dst_offset_secs: Option<i64>,
    dst_rules: Option<(TzRule, TzRule)>,
    transitions: Vec<(i64, i64)>,
}

#[derive(Clone, Copy)]
enum TzRuleKind {
    MonthWeekDay { month: u8, week: u8, dow: u8 },
    Julian1(u16),
    Julian0(u16),
}

#[derive(Clone, Copy)]
struct TzRule {
    kind: TzRuleKind,
    secs_of_day: i64,
}

impl TzSpec {
    fn from_sys(sys: &dyn Sys) -> Self {
        if let Some(raw) = sys.env_var(b"TZ") {
            let trimmed = raw.strip_prefix(b":").unwrap_or(&raw);
            if trimmed.is_empty() {
                return Self::default();
            }
            if trimmed.starts_with(b"/") {
                if let Ok(bytes) = sys.read_file(trimmed) {
                    if let Some(tz) = Self::parse_tzif(&bytes) {
                        return tz;
                    }
                }
            }
            if let Some(tz) = Self::parse_posix(trimmed) {
                return tz;
            }
            let mut zi_path = b"/usr/share/zoneinfo/".to_vec();
            zi_path.extend_from_slice(trimmed);
            if let Ok(bytes) = sys.read_file(&zi_path) {
                if let Some(tz) = Self::parse_tzif(&bytes) {
                    return tz;
                }
            }
            return Self::default();
        }
        if let Ok(bytes) = sys.read_file(b"/etc/localtime") {
            if let Some(tz) = Self::parse_tzif(&bytes) {
                return tz;
            }
        }
        Self::default()
    }

    fn parse_tz_name(s: &[u8], pos: &mut usize) -> bool {
        if *pos >= s.len() {
            return false;
        }
        if s[*pos] == b'<' {
            let mut i = *pos + 1;
            while i < s.len() && s[i] != b'>' {
                i += 1;
            }
            if i >= s.len() || i == *pos + 1 {
                return false;
            }
            *pos = i + 1;
            true
        } else {
            let start = *pos;
            while *pos < s.len() && s[*pos].is_ascii_alphabetic() {
                *pos += 1;
            }
            *pos - start >= 3
        }
    }

    fn parse_hms_offset(s: &[u8], pos: &mut usize, allow_sign: bool) -> Option<i64> {
        if *pos >= s.len() {
            return None;
        }
        let mut sign = 1i64;
        if allow_sign && (s[*pos] == b'+' || s[*pos] == b'-') {
            if s[*pos] == b'-' {
                sign = -1;
            }
            *pos += 1;
        }
        let parse_u = |s: &[u8], pos: &mut usize| -> Option<i64> {
            let start = *pos;
            while *pos < s.len() && s[*pos].is_ascii_digit() {
                *pos += 1;
            }
            if *pos == start {
                return None;
            }
            core::str::from_utf8(&s[start..*pos]).ok()?.parse::<i64>().ok()
        };
        let hh = parse_u(s, pos)?;
        let mut mm = 0i64;
        let mut ss = 0i64;
        if *pos < s.len() && s[*pos] == b':' {
            *pos += 1;
            mm = parse_u(s, pos)?;
            if *pos < s.len() && s[*pos] == b':' {
                *pos += 1;
                ss = parse_u(s, pos)?;
            }
        }
        Some(sign * (hh * 3600 + mm * 60 + ss))
    }

    fn parse_rule(s: &[u8], pos: &mut usize) -> Option<TzRule> {
        let kind = if *pos < s.len() && s[*pos] == b'M' {
            *pos += 1;
            let parse_u = |s: &[u8], pos: &mut usize| -> Option<u8> {
                let start = *pos;
                while *pos < s.len() && s[*pos].is_ascii_digit() {
                    *pos += 1;
                }
                if *pos == start {
                    return None;
                }
                core::str::from_utf8(&s[start..*pos]).ok()?.parse::<u8>().ok()
            };
            let month = parse_u(s, pos)?;
            if *pos >= s.len() || s[*pos] != b'.' {
                return None;
            }
            *pos += 1;
            let week = parse_u(s, pos)?;
            if *pos >= s.len() || s[*pos] != b'.' {
                return None;
            }
            *pos += 1;
            let dow = parse_u(s, pos)?;
            TzRuleKind::MonthWeekDay { month, week, dow }
        } else if *pos < s.len() && s[*pos] == b'J' {
            *pos += 1;
            let start = *pos;
            while *pos < s.len() && s[*pos].is_ascii_digit() {
                *pos += 1;
            }
            let d = core::str::from_utf8(&s[start..*pos]).ok()?.parse::<u16>().ok()?;
            TzRuleKind::Julian1(d)
        } else {
            let start = *pos;
            while *pos < s.len() && s[*pos].is_ascii_digit() {
                *pos += 1;
            }
            if *pos == start {
                return None;
            }
            let d = core::str::from_utf8(&s[start..*pos]).ok()?.parse::<u16>().ok()?;
            TzRuleKind::Julian0(d)
        };
        let secs_of_day = if *pos < s.len() && s[*pos] == b'/' {
            *pos += 1;
            Self::parse_hms_offset(s, pos, true)?
        } else {
            2 * 3600
        };
        Some(TzRule { kind, secs_of_day })
    }

    fn parse_posix(s: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        if !Self::parse_tz_name(s, &mut pos) {
            return None;
        }
        let west_std = Self::parse_hms_offset(s, &mut pos, true)?;
        let std_offset_secs = -west_std;
        if pos == s.len() {
            return Some(Self {
                std_offset_secs,
                dst_offset_secs: None,
                dst_rules: None,
                transitions: Vec::new(),
            });
        }
        if !Self::parse_tz_name(s, &mut pos) {
            return None;
        }
        let dst_offset_secs = if pos < s.len() && s[pos] != b',' {
            -Self::parse_hms_offset(s, &mut pos, true)?
        } else {
            std_offset_secs + 3600
        };
        let dst_rules = if pos < s.len() && s[pos] == b',' {
            pos += 1;
            let start = Self::parse_rule(s, &mut pos)?;
            if pos >= s.len() || s[pos] != b',' {
                return None;
            }
            pos += 1;
            let end = Self::parse_rule(s, &mut pos)?;
            Some((start, end))
        } else {
            None
        };
        if pos != s.len() {
            return None;
        }
        Some(Self {
            std_offset_secs,
            dst_offset_secs: Some(dst_offset_secs),
            dst_rules,
            transitions: Vec::new(),
        })
    }

    fn parse_tzif(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 44 || &bytes[0..4] != b"TZif" {
            return None;
        }
        let ver = bytes[4];
        let be32 = |off: usize| -> Option<usize> {
            let b: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
            Some(u32::from_be_bytes(b) as usize)
        };
        let be_i32 = |off: usize| -> Option<i32> {
            let b: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
            Some(i32::from_be_bytes(b))
        };
        let be_i64 = |off: usize| -> Option<i64> {
            let b: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
            Some(i64::from_be_bytes(b))
        };

        let mut hdr_off = 0usize;
        let mut is_64 = false;
        if ver == b'2' || ver == b'3' {
            let tzh_ttisutcnt = be32(20)?;
            let tzh_ttisstdcnt = be32(24)?;
            let tzh_leapcnt = be32(28)?;
            let tzh_timecnt = be32(32)?;
            let tzh_typecnt = be32(36)?;
            let tzh_charcnt = be32(40)?;
            let v1_data = tzh_timecnt * 5
                + tzh_typecnt * 6
                + tzh_charcnt
                + tzh_leapcnt * 8
                + tzh_ttisstdcnt
                + tzh_ttisutcnt;
            let off2 = 44 + v1_data;
            if bytes.get(off2..off2 + 4) == Some(b"TZif") {
                hdr_off = off2;
                is_64 = true;
            }
        }

        let tzh_ttisutcnt = be32(hdr_off + 20)?;
        let tzh_ttisstdcnt = be32(hdr_off + 24)?;
        let tzh_leapcnt = be32(hdr_off + 28)?;
        let tzh_timecnt = be32(hdr_off + 32)?;
        let tzh_typecnt = be32(hdr_off + 36)?;
        let tzh_charcnt = be32(hdr_off + 40)?;
        if tzh_typecnt == 0 {
            return None;
        }
        let data_off = hdr_off + 44;
        let time_sz = if is_64 { 8 } else { 4 };
        let trans_times_off = data_off;
        let trans_idx_off = trans_times_off + tzh_timecnt * time_sz;
        let ttinfo_off = trans_idx_off + tzh_timecnt;

        let mut tt_utoffs = Vec::with_capacity(tzh_typecnt);
        for k in 0..tzh_typecnt {
            tt_utoffs.push(be_i32(ttinfo_off + k * 6)? as i64);
        }
        let mut transitions = Vec::with_capacity(tzh_timecnt);
        for k in 0..tzh_timecnt {
            let t = if is_64 {
                be_i64(trans_times_off + k * 8)?
            } else {
                be_i32(trans_times_off + k * 4)? as i64
            };
            let idx = *bytes.get(trans_idx_off + k)? as usize;
            let off = *tt_utoffs.get(idx)?;
            transitions.push((t, off));
        }

        let mut footer_tz: Option<Self> = None;
        if is_64 {
            let leap_sz = 12;
            let footer_start = ttinfo_off
                + tzh_typecnt * 6
                + tzh_charcnt
                + tzh_leapcnt * leap_sz
                + tzh_ttisstdcnt
                + tzh_ttisutcnt;
            if let Some(rest) = bytes.get(footer_start..) {
                if let Some(after_nl) = rest.strip_prefix(b"\n") {
                    let end = after_nl.iter().position(|&b| b == b'\n').unwrap_or(after_nl.len());
                    if end > 0 {
                        footer_tz = Self::parse_posix(&after_nl[..end]);
                    }
                }
            }
        }

        let default_off = tt_utoffs.first().copied().unwrap_or(0);
        if let Some(mut ft) = footer_tz {
            ft.transitions = transitions;
            Some(ft)
        } else {
            Some(Self {
                std_offset_secs: default_off,
                dst_offset_secs: None,
                dst_rules: None,
                transitions,
            })
        }
    }

    fn rule_to_utc(year: i64, rule: TzRule, offset_secs: i64) -> i64 {
        let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
        let mdays: [u8; 12] = [
            31,
            if is_leap { 29 } else { 28 },
            31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
        ];
        let day_in_year = match rule.kind {
            TzRuleKind::Julian1(d) => {
                let mut dd = d as i64;
                if is_leap && dd > 59 {
                    dd -= 1;
                }
                dd.saturating_sub(1)
            }
            TzRuleKind::Julian0(d) => d as i64,
            TzRuleKind::MonthWeekDay { month, week, dow } => {
                let m = month.clamp(1, 12) as usize;
                let mut doy = 0i64;
                for &dm in &mdays[..m - 1] {
                    doy += dm as i64;
                }
                let jan1_days = rustbox_core::posixtm::days_from_civil(year, 1, 1);
                let month1_days = jan1_days + doy;
                let month1_dow = (month1_days + 4).rem_euclid(7) as u8;
                let first_match = (dow as i64 - month1_dow as i64).rem_euclid(7);
                let mut target = doy + first_match + (week.saturating_sub(1) as i64) * 7;
                let max_day = doy + (mdays[m - 1] as i64) - 1;
                while target > max_day {
                    target -= 7;
                }
                target
            }
        };
        let jan1_days = rustbox_core::posixtm::days_from_civil(year, 1, 1);
        (jan1_days + day_in_year) * 86400 + rule.secs_of_day - offset_secs
    }

    fn offset_at(&self, secs: i64) -> i64 {
        if !self.transitions.is_empty() {
            let last = self.transitions.last().unwrap();
            if secs < last.0 {
                let idx = self.transitions.partition_point(|&(t, _)| t <= secs);
                return if idx == 0 {
                    self.std_offset_secs
                } else {
                    self.transitions[idx - 1].1
                };
            }
        }
        if let (Some(dst_off), Some((start_r, end_r))) = (self.dst_offset_secs, self.dst_rules) {
            let (y, _, _, _, _, _) = unix_to_ymd_hms_utc(secs + self.std_offset_secs);
            let t_start = Self::rule_to_utc(y, start_r, self.std_offset_secs);
            let t_end = Self::rule_to_utc(y, end_r, dst_off);
            let in_dst = if t_start <= t_end {
                secs >= t_start && secs < t_end
            } else {
                secs >= t_start || secs < t_end
            };
            return if in_dst { dst_off } else { self.std_offset_secs };
        }
        self.std_offset_secs
    }
}

fn quote_diff_filename(name: &[u8], loc: LocaleKind) -> Vec<u8> {
    if name.contains(&b' ') || name.contains(&b'"') || name.contains(&b'\\') {
        return quote_with_style(name, QuotingStyle::C, loc);
    }
    let mut i = 0usize;
    while i < name.len() {
        let b = name[i];
        if b < 0x20 || b == 0x7f {
            return quote_with_style(name, QuotingStyle::C, loc);
        }
        if b >= 0x80 {
            match loc {
                LocaleKind::Utf8 => {
                    if let Some((ch, len)) = decode_utf8_char(&name[i..]) {
                        let cp = ch as u32;
                        if (0x7f..=0x9f).contains(&cp) || matches!(cp, 0x00ad | 0x2028 | 0x2029) {
                            return quote_with_style(name, QuotingStyle::C, loc);
                        }
                        i += len;
                        continue;
                    }
                    return quote_with_style(name, QuotingStyle::C, loc);
                }
                LocaleKind::Iso88591 if b >= 0xa0 => {}
                _ => return quote_with_style(name, QuotingStyle::C, loc),
            }
        }
        i += 1;
    }
    name.to_vec()
}

fn squote_diff(name: &[u8], loc: LocaleKind) -> Vec<u8> {
    quote_with_style(name, QuotingStyle::ShellEscape, loc)
}

struct DiffConfig {
    fmt: DiffFormat,
    brief: bool,
    opts: CompareOpts,
    report_identical: bool,
    recursive: bool,
    new_file: bool,
    unidirectional_new_file: bool,
    no_dereference: bool,
    no_directory: bool,
    ignore_file_name_case: bool,
    width: usize,
    tabsize: usize,
    expand_tabs: bool,
    initial_tab: bool,
    suppress_blank_empty: bool,
    left_column: bool,
    suppress_common: bool,
    sdiff_merge_assist: bool,
    binary: bool,
    paginate: bool,
    colors_enabled: bool,
    palette: ColorPalette,
    ifdef: ResolvedIfdefFormats,
    ignore_regexes: Vec<CompiledRegex>,
    function_regexes: Vec<CompiledRegex>,
    excludes: Vec<ExcludePattern>,
    starting_file: Option<Vec<u8>>,
    switch_string: Vec<u8>,
    locale: LocaleKind,
    tz: TzSpec,
}

fn strip_cr_before_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn expand_tabs_line(line: &[u8], tabsize: usize, locale: LocaleKind) -> Vec<u8> {
    let ts = tabsize.max(1);
    let mut out = Vec::with_capacity(line.len());
    let mut tab = 0usize;
    let mut col = 0usize;
    let mut i = 0usize;
    while i < line.len() {
        match line[i] {
            b'\t' => {
                let adv = ts - col;
                for _ in 0..adv {
                    out.push(b' ');
                }
                tab += 1;
                col = 0;
                i += 1;
            }
            b'\r' => {
                out.push(b'\r');
                tab = 0;
                col = 0;
                i += 1;
            }
            b'\x08' => {
                out.push(b'\x08');
                if col > 0 {
                    col -= 1;
                } else if tab > 0 {
                    tab -= 1;
                    col = ts - 1;
                }
                i += 1;
            }
            0x00 | 0x07 | 0x0b | 0x0c => {
                out.push(line[i]);
                i += 1;
            }
            b => {
                if locale == LocaleKind::Utf8 && b >= 0x80 {
                    if let Some((ch, len)) = decode_utf8_char(&line[i..]) {
                        let w = unicode_char_width(ch as u32);
                        col += w;
                        tab += col / ts;
                        col %= ts;
                        out.extend_from_slice(&line[i..i + len]);
                        i += len;
                        continue;
                    }
                }
                let w = if (0x20..=0x7e).contains(&b)
                    || (locale == LocaleKind::Iso88591 && b >= 0xa0)
                    || (locale == LocaleKind::Utf8 && b >= 0x80)
                {
                    1
                } else {
                    0
                };
                col += w;
                tab += col / ts;
                col %= ts;
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn emit_output_line_text(
    out: &mut Vec<u8>,
    line: &[u8],
    expand_tabs: bool,
    tabsize: usize,
    flag_on_cr: Option<&[u8]>,
) {
    if !expand_tabs {
        out.extend_from_slice(line);
        return;
    }
    let ts = tabsize.max(1);
    let mut tab = 0usize;
    let mut col = 0usize;
    let mut i = 0usize;
    while i < line.len() {
        match line[i] {
            b'\t' => {
                i += 1;
                loop {
                    out.push(b' ');
                    col += 1;
                    if col >= ts {
                        break;
                    }
                }
                tab += 1;
                col = 0;
            }
            b'\r' => {
                i += 1;
                out.push(b'\r');
                if let Some(pfx) = flag_on_cr {
                    if i < line.len() && line[i] != b'\n' {
                        out.extend_from_slice(pfx);
                    }
                }
                tab = 0;
                col = 0;
            }
            b'\x08' => {
                i += 1;
                if col > 0 {
                    col -= 1;
                } else if tab > 0 {
                    tab -= 1;
                    col = ts - 1;
                } else {
                    continue;
                }
                out.push(b'\x08');
            }
            b => {
                let (w, len) = if b < 0x80 {
                    let w = if (0x20..=0x7e).contains(&b) { 1 } else { 0 };
                    (w, 1)
                } else if let Some((ch, len)) = decode_utf8_char(&line[i..]) {
                    (unicode_char_width(ch as u32), len)
                } else {
                    (1, 1)
                };
                col += w;
                tab += col / ts;
                col %= ts;
                out.extend_from_slice(&line[i..i + len]);
                i += len;
            }
        }
    }
}

fn emit_flagged_line(
    out: &mut Vec<u8>,
    flag: &[u8],
    line: &[u8],
    expand_tabs: bool,
    initial_tab: bool,
    suppress_blank_empty: bool,
    tabsize: usize,
) {
    let mut cr_pfx: Option<Vec<u8>> = None;
    if !flag.is_empty() {
        let mut pfx = flag.to_vec();
        pfx.push(if initial_tab { b'\t' } else { b' ' });
        if suppress_blank_empty && line.is_empty() {
            if flag == b" " {
                // Omitted entirely
            } else {
                out.extend_from_slice(flag);
            }
        } else {
            out.extend_from_slice(&pfx);
        }
        cr_pfx = Some(pfx);
    }
    emit_output_line_text(out, line, expand_tabs, tabsize, cr_pfx.as_deref());
}

fn normalize_diff_line(
    line: &[u8],
    opts: CompareOpts,
    tabsize: usize,
    locale: LocaleKind,
) -> Vec<u8> {
    let base = if opts.ignore_tab_expansion {
        expand_tabs_line(line, tabsize, locale)
    } else {
        line.to_vec()
    };
    let mut out = Vec::with_capacity(base.len());
    let mut i = 0usize;
    while i < base.len() {
        let b = base[i];
        if matches!(b, b' ' | b'\t') {
            if opts.ignore_all_space {
                i += 1;
                continue;
            }
            if opts.ignore_space_change {
                while i < base.len() && matches!(base[i], b' ' | b'\t') {
                    i += 1;
                }
                if !(opts.ignore_trailing_space && i == base.len()) {
                    out.push(b' ');
                }
                continue;
            }
        }
        if opts.ignore_case {
            if locale == LocaleKind::Utf8 && b >= 0x80 {
                if let Some((ch, len)) = decode_utf8_char(&base[i..]) {
                    let mut buf = [0u8; 4];
                    for lc in ch.to_lowercase() {
                        let enc = lc.encode_utf8(&mut buf);
                        out.extend_from_slice(enc.as_bytes());
                    }
                    i += len;
                    continue;
                }
            }
            out.push(ascii_fold_lower(b));
        } else {
            out.push(b);
        }
        i += 1;
    }
    if opts.ignore_trailing_space {
        while out.last().is_some_and(|b| matches!(*b, b' ' | b'\t')) {
            out.pop();
        }
    }
    out
}

fn format_unified_mtime(secs: i64, nsec: i64, tz: &TzSpec) -> Vec<u8> {
    let off = tz.offset_at(secs);
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(secs + off);
    let sign = if off < 0 { '-' } else { '+' };
    let abs_off = off.abs();
    let oh = abs_off / 3600;
    let om = (abs_off % 3600) / 60;
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{nsec:09} {sign}{oh:02}{om:02}")
        .into_bytes()
}

fn format_context_mtime(secs: i64, tz: &TzSpec) -> Vec<u8> {
    let adj = secs + tz.offset_at(secs);
    let wd = (adj.div_euclid(86400) + 4).rem_euclid(7) as usize;
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(adj);
    let mname = core::str::from_utf8(MONTH_ABBR[(m as usize).saturating_sub(1)]).unwrap_or("Jan");
    let wname = core::str::from_utf8(WD_ABBR[wd]).unwrap_or("Thu");
    format!("{wname} {mname} {d:2} {hh:02}:{mm:02}:{ss:02} {y:04}").into_bytes()
}

fn format_range_pair(start1: usize, len: usize) -> Vec<u8> {
    if len == 0 {
        format!("{},0", start1).into_bytes()
    } else if len == 1 {
        format!("{start1}").into_bytes()
    } else {
        format!("{start1},{len}").into_bytes()
    }
}

fn format_ctx_range(start: usize, len: usize) -> Vec<u8> {
    if len == 0 {
        format!("{start}").into_bytes()
    } else if len == 1 {
        format!("{}", start + 1).into_bytes()
    } else {
        format!("{},{}", start + 1, start + len).into_bytes()
    }
}

fn format_normal_range(start: usize, len: usize) -> Vec<u8> {
    if len == 0 {
        format!("{start}").into_bytes()
    } else if len == 1 {
        format!("{}", start + 1).into_bytes()
    } else {
        format!("{},{}", start + 1, start + len).into_bytes()
    }
}

fn find_function_line<'a>(
    alines: &[&'a [u8]],
    linenum: usize,
    last_search: &mut usize,
    last_match: &mut Option<usize>,
    regexes: &[CompiledRegex],
) -> Option<&'a [u8]> {
    if regexes.is_empty() {
        return None;
    }
    let last = *last_search;
    *last_search = linenum;
    let mut i = linenum;
    while i > last {
        i -= 1;
        let line = alines[i];
        if regexes.iter().any(|re| re.has_match(line)) {
            *last_match = Some(i);
            return Some(line);
        }
    }
    last_match.map(|idx| alines[idx])
}

fn push_context_function(out: &mut Vec<u8>, func: &[u8]) {
    out.push(b' ');
    let mut i = 0usize;
    while i < func.len() && matches!(func[i], b' ' | b'\t' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut j = (i + 40).min(func.len());
    while j > i && matches!(func[j - 1], b' ' | b'\t' | 0x0b | 0x0c | b'\r') {
        j -= 1;
    }
    out.extend_from_slice(&func[i..j]);
}

fn sdiff_geometry(width: usize, tabsize: usize, expand_tabs: bool) -> (usize, usize, usize) {
    let t = if expand_tabs { 1 } else { tabsize.max(1) } as isize;
    let w = width as isize;
    let t_plus_g = t + 3;
    let unaligned_off = (w >> 1) + (t_plus_g >> 1) + (w & t_plus_g & 1);
    let off = unaligned_off - unaligned_off % t;
    let half = 0.max((off - 3).min(w - off)) as usize;
    let col2 = if half > 0 { off as usize } else { width };
    let pipe = (half + col2 - 1) >> 1;
    (half, pipe, col2)
}

#[allow(clippy::too_many_arguments)]
fn emit_sdiff_side(
    out: &mut Vec<u8>,
    left: Option<(&[u8], bool)>,
    gutter: u8,
    right: Option<(&[u8], bool)>,
    width: usize,
    tabsize: usize,
    expand_tabs: bool,
    left_column: bool,
    locale: LocaleKind,
    palette: &ColorPalette,
    last_ctx: &mut ColorCtx,
    colors_enabled: bool,
) {
    let (half, pipe, col2) = sdiff_geometry(width, tabsize, expand_tabs);
    let ts = tabsize.max(1);

    let tab_to = |buf: &mut Vec<u8>, mut from: usize, to: usize| {
        if !expand_tabs {
            let mut tab = from + ts - (from % ts);
            while tab <= to {
                buf.push(b'\t');
                from = tab;
                tab += ts;
            }
        }
        while from < to {
            buf.push(b' ');
            from += 1;
        }
        to
    };

    let print_half = |buf: &mut Vec<u8>, s: &[u8], indent: usize, out_bound: usize| -> usize {
        let mut in_pos = 0usize;
        let mut out_pos = 0usize;
        let mut i = 0usize;
        while i < s.len() {
            let b = s[i];
            match b {
                b'\t' => {
                    i += 1;
                    let spaces = ts - (in_pos % ts);
                    let mut tabstop = in_pos.saturating_add(spaces);
                    if in_pos == out_pos {
                        if expand_tabs {
                            if out_bound < tabstop {
                                tabstop = out_bound;
                            }
                            while out_pos < tabstop {
                                buf.push(b' ');
                                out_pos += 1;
                            }
                        } else if tabstop < out_bound {
                            out_pos = tabstop;
                            buf.push(b'\t');
                        }
                    }
                    in_pos = tabstop;
                }
                b'\r' => {
                    i += 1;
                    buf.push(b'\r');
                    tab_to(buf, 0, indent);
                    in_pos = 0;
                    out_pos = 0;
                }
                b'\x08' => {
                    i += 1;
                    if in_pos > 0 {
                        in_pos -= 1;
                        if in_pos < out_bound {
                            if out_pos <= in_pos {
                                while out_pos < in_pos {
                                    buf.push(b' ');
                                    out_pos += 1;
                                }
                            } else {
                                out_pos = in_pos;
                                buf.push(b'\x08');
                            }
                        }
                    }
                }
                0x00 | 0x07 | 0x0b | 0x0c => {
                    i += 1;
                    if in_pos <= out_bound {
                        buf.push(b);
                    }
                }
                _ => {
                    let (w, len) = if b < 0x80 {
                        let w = if (0x20..=0x7e).contains(&b) { 1 } else { 0 };
                        (w, 1)
                    } else if locale == LocaleKind::Utf8 {
                        if let Some((ch, len)) = decode_utf8_char(&s[i..]) {
                            (unicode_char_width(ch as u32), len)
                        } else {
                            (1, 1)
                        }
                    } else {
                        let w = if locale == LocaleKind::Iso88591 && b >= 0xa0 {
                            1
                        } else {
                            1
                        };
                        (w, 1)
                    };
                    in_pos += w;
                    if in_pos <= out_bound {
                        out_pos = in_pos;
                        buf.extend_from_slice(&s[i..i + len]);
                    }
                    i += len;
                }
            }
        }
        out_pos
    };

    let color_to_reset = if gutter == b'<' {
        palette.set(out, last_ctx, ColorCtx::Delete, colors_enabled);
        true
    } else if gutter == b'>' {
        palette.set(out, last_ctx, ColorCtx::Add, colors_enabled);
        true
    } else {
        false
    };

    let mut col = 0usize;
    let mut put_newline = false;
    if let Some((l, l_nl)) = left {
        put_newline |= l_nl;
        col = print_half(out, l, 0, half);
    }

    if gutter == b' ' {
        if left_column {
            col = tab_to(out, col, pipe) + 1;
            let _ = col;
            out.push(b'(');
        } else if let Some((r, r_nl)) = right {
            put_newline |= r_nl;
            if !r.is_empty() || !r_nl {
                col = tab_to(out, col, col2);
                print_half(out, r, col, half);
            }
        }
    } else {
        col = tab_to(out, col, pipe) + 1;
        let sep = if gutter == b'|' {
            match (left, right) {
                (Some((_, ln)), Some((_, rn))) if ln != rn => {
                    if ln { b'/' } else { b'\\' }
                }
                _ => b'|',
            }
        } else {
            gutter
        };
        out.push(sep);
        if let Some((r, r_nl)) = right {
            put_newline |= r_nl;
            if !r.is_empty() || !r_nl {
                col = tab_to(out, col, col2);
                print_half(out, r, col, half);
            }
        }
    }

    if put_newline {
        out.push(b'\n');
    }
    if color_to_reset {
        palette.set(out, last_ctx, ColorCtx::Reset, colors_enabled);
    }
}

fn scan_char_literal(lit: &[u8]) -> Option<(u8, usize)> {
    if lit.is_empty() || lit[0] == b'\'' {
        return None;
    }
    if lit[0] == b'\\' {
        let mut val = 0u8;
        let mut idx = 1usize;
        while idx < lit.len() && lit[idx] != b'\'' {
            let d = lit[idx].wrapping_sub(b'0');
            if d >= 8 {
                return None;
            }
            val = val.wrapping_mul(8).wrapping_add(d);
            idx += 1;
        }
        if idx >= lit.len() || lit[idx] != b'\'' {
            return None;
        }
        let digits = idx - 1;
        if !(1..=3).contains(&digits) {
            return None;
        }
        Some((val, idx + 1))
    } else if lit.len() >= 2 && lit[1] == b'\'' {
        Some((lit[0], 2))
    } else {
        None
    }
}

fn format_printf_int(
    out: &mut Vec<u8>,
    val: usize,
    left_align: bool,
    zero_pad: bool,
    width: usize,
    prec: Option<usize>,
    conv: u8,
) {
    let mut digits = match conv {
        b'd' => format!("{val}").into_bytes(),
        b'o' => format!("{val:o}").into_bytes(),
        b'x' => format!("{val:x}").into_bytes(),
        b'X' => format!("{val:X}").into_bytes(),
        _ => return,
    };
    if let Some(p) = prec {
        if p == 0 && val == 0 {
            digits.clear();
        } else if digits.len() < p {
            let mut padded = alloc::vec![b'0'; p - digits.len()];
            padded.extend_from_slice(&digits);
            digits = padded;
        }
    }
    if digits.len() >= width {
        out.extend_from_slice(&digits);
        return;
    }
    let pad_len = width - digits.len();
    if left_align {
        out.extend_from_slice(&digits);
        out.resize(out.len() + pad_len, b' ');
    } else {
        let pad_ch = if zero_pad && prec.is_none() { b'0' } else { b' ' };
        out.resize(out.len() + pad_len, pad_ch);
        out.extend_from_slice(&digits);
    }
}

struct GroupSpan {
    from0: usize,
    upto0: usize,
    from1: usize,
    upto1: usize,
}

impl GroupSpan {
    fn letter_value(&self, letter: u8) -> Option<usize> {
        let (is_new, base) = match letter {
            b'E' => (true, b'e'),
            b'F' => (true, b'f'),
            b'L' => (true, b'l'),
            b'M' => (true, b'm'),
            b'N' => (true, b'n'),
            b'e' | b'f' | b'l' | b'm' | b'n' => (false, letter),
            _ => return None,
        };
        let (from, upto) = if is_new {
            (self.from1, self.upto1)
        } else {
            (self.from0, self.upto0)
        };
        match base {
            b'e' => Some(from),
            b'f' => Some(from + 1),
            b'l' => Some(upto),
            b'm' => Some(upto + 1),
            b'n' => Some(upto - from),
            _ => None,
        }
    }
}

fn try_printf_spec(
    out: Option<&mut Vec<u8>>,
    spec: &[u8],
    line_num_1: Option<usize>,
    group: Option<&GroupSpan>,
) -> Option<usize> {
    if spec.is_empty() || spec[0] != b'%' {
        return None;
    }
    let mut p = 1usize;
    let mut left_align = false;
    let mut zero_pad = false;
    while p < spec.len() && matches!(spec[p], b'-' | b'\'' | b'0') {
        if spec[p] == b'-' {
            left_align = true;
        } else if spec[p] == b'0' {
            zero_pad = true;
        }
        p += 1;
    }
    let mut width = 0usize;
    while p < spec.len() && spec[p].is_ascii_digit() {
        width = width.saturating_mul(10).saturating_add((spec[p] - b'0') as usize);
        p += 1;
    }
    let mut prec: Option<usize> = None;
    if p < spec.len() && spec[p] == b'.' {
        p += 1;
        let mut pr = 0usize;
        while p < spec.len() && spec[p].is_ascii_digit() {
            pr = pr.saturating_mul(10).saturating_add((spec[p] - b'0') as usize);
            p += 1;
        }
        prec = Some(pr);
    }
    if p + 1 >= spec.len() {
        return None;
    }
    let conv = spec[p];
    let c1 = spec[p + 1];
    p += 2;
    match conv {
        b'c' => {
            if c1 != b'\'' {
                return None;
            }
            let (ch, adv) = scan_char_literal(&spec[p..])?;
            p += adv;
            if let Some(buf) = out {
                buf.push(ch);
            }
            Some(p)
        }
        b'd' | b'o' | b'x' | b'X' => {
            let val = if let Some(ln) = line_num_1 {
                if c1 != b'n' {
                    return None;
                }
                ln
            } else if let Some(g) = group {
                g.letter_value(c1)?
            } else {
                return None;
            };
            if let Some(buf) = out {
                format_printf_int(buf, val, left_align, zero_pad, width, prec, conv);
            }
            Some(p)
        }
        _ => None,
    }
}

fn format_ifdef_lines(
    out: &mut Vec<u8>,
    fmt: &[u8],
    lines: &[&[u8]],
    from: usize,
    upto: usize,
    has_trailing_nl: bool,
    expand_tabs: bool,
    tabsize: usize,
) {
    for idx in from..upto {
        let mut p = 0usize;
        while p < fmt.len() {
            if fmt[p] == b'%' && p + 1 < fmt.len() {
                let next = fmt[p + 1];
                match next {
                    b'%' => {
                        out.push(b'%');
                        p += 2;
                    }
                    b'l' => {
                        emit_output_line_text(out, lines[idx], expand_tabs, tabsize, None);
                        p += 2;
                    }
                    b'L' => {
                        emit_output_line_text(out, lines[idx], expand_tabs, tabsize, None);
                        if idx + 1 < lines.len() || has_trailing_nl {
                            out.push(b'\n');
                        }
                        p += 2;
                    }
                    _ => {
                        if let Some(adv) = try_printf_spec(Some(out), &fmt[p..], Some(idx + 1), None) {
                            p += adv;
                        } else {
                            out.push(b'%');
                            p += 1;
                        }
                    }
                }
            } else {
                out.push(fmt[p]);
                p += 1;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn format_ifdef_group(
    mut out: Option<&mut Vec<u8>>,
    fmt: &[u8],
    endchar: Option<u8>,
    span: &GroupSpan,
    alines: &[&[u8]],
    blines: &[&[u8]],
    a_nl: bool,
    b_nl: bool,
    ifdef: &ResolvedIfdefFormats,
    expand_tabs: bool,
    tabsize: usize,
) -> usize {
    let mut p = 0usize;
    while p < fmt.len() {
        let c = fmt[p];
        if endchar == Some(c) {
            return p;
        }
        if c == b'%' && p + 1 < fmt.len() {
            let next = fmt[p + 1];
            match next {
                b'%' => {
                    if let Some(ref mut buf) = out {
                        buf.push(b'%');
                    }
                    p += 2;
                    continue;
                }
                b'(' => {
                    let mut q = p + 2;
                    let mut vals = [0usize; 2];
                    let mut ok = true;
                    for (vi, &delim) in [b'=', b'?'].iter().enumerate() {
                        if q < fmt.len() && fmt[q].is_ascii_digit() {
                            let start = q;
                            while q < fmt.len() && fmt[q].is_ascii_digit() {
                                q += 1;
                            }
                            if let Some(v) = core::str::from_utf8(&fmt[start..q])
                                .ok()
                                .and_then(|s| s.parse::<usize>().ok())
                            {
                                vals[vi] = v;
                            } else {
                                ok = false;
                                break;
                            }
                        } else if q < fmt.len() {
                            if let Some(v) = span.letter_value(fmt[q]) {
                                vals[vi] = v;
                                q += 1;
                            } else {
                                ok = false;
                                break;
                            }
                        } else {
                            ok = false;
                            break;
                        }
                        if q >= fmt.len() || fmt[q] != delim {
                            ok = false;
                            break;
                        }
                        q += 1;
                    }
                    if ok {
                        let eq = vals[0] == vals[1];
                        let then_adv = format_ifdef_group(
                            if eq { out.as_deref_mut() } else { None },
                            &fmt[q..],
                            Some(b':'),
                            span,
                            alines,
                            blines,
                            a_nl,
                            b_nl,
                            ifdef,
                            expand_tabs,
                            tabsize,
                        );
                        q += then_adv;
                        if q < fmt.len() && fmt[q] == b':' {
                            q += 1;
                            let else_adv = format_ifdef_group(
                                if !eq { out.as_deref_mut() } else { None },
                                &fmt[q..],
                                Some(b')'),
                                span,
                                alines,
                                blines,
                                a_nl,
                                b_nl,
                                ifdef,
                                expand_tabs,
                                tabsize,
                            );
                            q += else_adv;
                            if q < fmt.len() && fmt[q] == b')' {
                                q += 1;
                            }
                        }
                        p = q;
                        continue;
                    }
                }
                b'<' => {
                    if let Some(ref mut buf) = out {
                        format_ifdef_lines(
                            buf,
                            &ifdef.line[1],
                            alines,
                            span.from0,
                            span.upto0,
                            a_nl,
                            expand_tabs,
                            tabsize,
                        );
                    }
                    p += 2;
                    continue;
                }
                b'=' => {
                    if let Some(ref mut buf) = out {
                        format_ifdef_lines(
                            buf,
                            &ifdef.line[0],
                            alines,
                            span.from0,
                            span.upto0,
                            a_nl,
                            expand_tabs,
                            tabsize,
                        );
                    }
                    p += 2;
                    continue;
                }
                b'>' => {
                    if let Some(ref mut buf) = out {
                        format_ifdef_lines(
                            buf,
                            &ifdef.line[2],
                            blines,
                            span.from1,
                            span.upto1,
                            b_nl,
                            expand_tabs,
                            tabsize,
                        );
                    }
                    p += 2;
                    continue;
                }
                _ => {
                    if let Some(adv) =
                        try_printf_spec(out.as_deref_mut(), &fmt[p..], None, Some(span))
                    {
                        p += adv;
                        continue;
                    }
                }
            }
        }
        if let Some(ref mut buf) = out {
            buf.push(c);
        }
        p += 1;
    }
    p
}

fn is_ignorable_line(line: &[u8], cfg: &DiffConfig) -> bool {
    if cfg.opts.ignore_blank_lines {
        if cfg.opts.ignore_all_space || cfg.opts.ignore_space_change {
            if line.iter().all(|b| matches!(*b, b' ' | b'\t')) {
                return true;
            }
        } else if line.is_empty() {
            return true;
        }
    }
    cfg.ignore_regexes.iter().any(|re| re.has_match(line))
}

struct HunkEntry {
    hunk: DiffHunk,
    ignore: bool,
}

#[allow(clippy::too_many_arguments)]
fn diff_file_pair(
    raw_a: &[u8],
    raw_b: &[u8],
    label_a: &[u8],
    label_b: &[u8],
    mtime_a: Option<(i64, i64)>,
    mtime_b: Option<(i64, i64)>,
    cfg: &DiffConfig,
    recursive_header: Option<(&[u8], &[u8])>,
) -> (u8, Vec<u8>) {
    let a_owned;
    let b_owned;
    let (a_bytes, b_bytes): (&[u8], &[u8]) = if cfg.opts.strip_trailing_cr {
        a_owned = strip_cr_before_lf(raw_a);
        b_owned = strip_cr_before_lf(raw_b);
        (&a_owned, &b_owned)
    } else {
        (raw_a, raw_b)
    };

    let msg_la = if mtime_a.is_some() {
        squote_diff(label_a, cfg.locale)
    } else {
        label_a.to_vec()
    };
    let msg_lb = if mtime_b.is_some() {
        squote_diff(label_b, cfg.locale)
    } else {
        label_b.to_vec()
    };

    let is_bin = !cfg.opts.text && (a_bytes.contains(&0) || b_bytes.contains(&0));
    if is_bin {
        if a_bytes == b_bytes {
            return (0, Vec::new());
        }
        let mut out = b"Binary files ".to_vec();
        out.extend_from_slice(&msg_la);
        out.extend_from_slice(b" and ");
        out.extend_from_slice(&msg_lb);
        out.extend_from_slice(b" differ\n");
        return (1, out);
    }

    let (alines, a_nl) = split_lines_no_eol(a_bytes);
    let (blines, b_nl) = split_lines_no_eol(b_bytes);

    let robust = !matches!(cfg.fmt, DiffFormat::Ed | DiffFormat::ForwardEd);
    let check_eof_nl = robust
        && !cfg.opts.ignore_trailing_space
        && !cfg.opts.ignore_space_change
        && !cfg.opts.ignore_all_space;

    let anorm: Vec<(Vec<u8>, bool)> = alines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let nl = if check_eof_nl && i + 1 == alines.len() {
                a_nl
            } else {
                true
            };
            (normalize_diff_line(l, cfg.opts, cfg.tabsize, cfg.locale), nl)
        })
        .collect();
    let bnorm: Vec<(Vec<u8>, bool)> = blines
        .iter()
        .enumerate()
        .map(|(j, l)| {
            let nl = if check_eof_nl && j + 1 == blines.len() {
                b_nl
            } else {
                true
            };
            (normalize_diff_line(l, cfg.opts, cfg.tabsize, cfg.locale), nl)
        })
        .collect();
    let ops = diff_by(&anorm, &bnorm, |x, y| x == y);
    let raw_hunks = diff_change_hunks(&ops);
    let check_ignore = cfg.opts.ignore_blank_lines || !cfg.ignore_regexes.is_empty();
    let hunks: Vec<HunkEntry> = raw_hunks
        .into_iter()
        .map(|h| {
            let ignore = if check_ignore {
                let a_skip = (h.a_start..h.a_start + h.a_len)
                    .all(|i| is_ignorable_line(alines[i], cfg));
                let b_skip = (h.b_start..h.b_start + h.b_len)
                    .all(|j| is_ignorable_line(blines[j], cfg));
                a_skip && b_skip
            } else {
                false
            };
            HunkEntry { hunk: h, ignore }
        })
        .collect();

    let has_diff = hunks.iter().any(|h| !h.ignore);
    let status = if has_diff { 1u8 } else { 0u8 };

    if cfg.brief {
        if has_diff {
            let mut out = b"Files ".to_vec();
            out.extend_from_slice(&msg_la);
            out.extend_from_slice(b" and ");
            out.extend_from_slice(&msg_lb);
            out.extend_from_slice(b" differ\n");
            return (1, out);
        }
        return (0, Vec::new());
    }

    if !has_diff {
        let suppress = match cfg.fmt {
            DiffFormat::Ifdef => cfg.ifdef.no_diff_means_no_output(),
            DiffFormat::SideBySide => cfg.suppress_common,
            _ => true,
        };
        if suppress {
            return (0, Vec::new());
        }
    }

    let mut out = Vec::new();
    let mut last_ctx = ColorCtx::Reset;
    let pal = &cfg.palette;
    let ce = cfg.colors_enabled;

    if !cfg.paginate {
        if let Some((pa, pb)) = recursive_header {
            out.extend_from_slice(b"diff");
            out.extend_from_slice(&cfg.switch_string);
            out.push(b' ');
            out.extend_from_slice(&quote_diff_filename(pa, cfg.locale));
            out.push(b' ');
            out.extend_from_slice(&quote_diff_filename(pb, cfg.locale));
            out.push(b'\n');
        }
    }

    let active_hunks: Vec<DiffHunk> = hunks
        .iter()
        .filter(|h| !h.ignore)
        .map(|h| h.hunk)
        .collect();
    let hdr_la = if mtime_a.is_some() {
        quote_diff_filename(label_a, cfg.locale)
    } else {
        label_a.to_vec()
    };
    let hdr_lb = if mtime_b.is_some() {
        quote_diff_filename(label_b, cfg.locale)
    } else {
        label_b.to_vec()
    };

    match cfg.fmt {
        DiffFormat::Normal => {
            for h in &active_hunks {
                let kind = if h.a_len == 0 {
                    b'a'
                } else if h.b_len == 0 {
                    b'd'
                } else {
                    b'c'
                };
                pal.set(&mut out, &mut last_ctx, ColorCtx::LineNumber, ce);
                out.extend_from_slice(&format_normal_range(h.a_start, h.a_len));
                out.push(kind);
                out.extend_from_slice(&format_normal_range(h.b_start, h.b_len));
                pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                out.push(b'\n');
                for i in h.a_start..h.a_start + h.a_len {
                    pal.set(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                    emit_flagged_line(
                        &mut out,
                        b"<",
                        alines[i],
                        cfg.expand_tabs,
                        cfg.initial_tab,
                        cfg.suppress_blank_empty,
                        cfg.tabsize,
                    );
                    pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                    out.push(b'\n');
                    if i + 1 == alines.len() && !a_nl {
                        out.extend_from_slice(b"\\ No newline at end of file\n");
                    }
                }
                if h.a_len > 0 && h.b_len > 0 {
                    out.extend_from_slice(b"---\n");
                }
                for j in h.b_start..h.b_start + h.b_len {
                    pal.set(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                    emit_flagged_line(
                        &mut out,
                        b">",
                        blines[j],
                        cfg.expand_tabs,
                        cfg.initial_tab,
                        cfg.suppress_blank_empty,
                        cfg.tabsize,
                    );
                    pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                    out.push(b'\n');
                    if j + 1 == blines.len() && !b_nl {
                        out.extend_from_slice(b"\\ No newline at end of file\n");
                    }
                }
            }
        }
        DiffFormat::Unified(ctx) => {
            pal.set(&mut out, &mut last_ctx, ColorCtx::Header, ce);
            out.extend_from_slice(b"--- ");
            out.extend_from_slice(&hdr_la);
            if let Some((sec, nsec)) = mtime_a {
                out.push(b'\t');
                out.extend_from_slice(&format_unified_mtime(sec, nsec, &cfg.tz));
            }
            pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
            out.push(b'\n');
            pal.set(&mut out, &mut last_ctx, ColorCtx::Header, ce);
            out.extend_from_slice(b"+++ ");
            out.extend_from_slice(&hdr_lb);
            if let Some((sec, nsec)) = mtime_b {
                out.push(b'\t');
                out.extend_from_slice(&format_unified_mtime(sec, nsec, &cfg.tz));
            }
            pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
            out.push(b'\n');

            let mut fn_last_search = 0usize;
            let mut fn_last_match: Option<usize> = None;

            let mut gi = 0usize;
            while gi < hunks.len() {
                let mut gj = gi + 1;
                while gj < hunks.len() {
                    let prev_end = hunks[gj - 1].hunk.a_start + hunks[gj - 1].hunk.a_len;
                    let next_beg = hunks[gj].hunk.a_start;
                    let thresh = if hunks[gj].ignore {
                        ctx
                    } else {
                        ctx.saturating_mul(2).saturating_add(1)
                    };
                    if next_beg.saturating_sub(prev_end) < thresh {
                        gj += 1;
                    } else {
                        break;
                    }
                }
                if hunks[gi..gj].iter().all(|h| h.ignore) {
                    gi = gj;
                    continue;
                }
                let a_beg = hunks[gi].hunk.a_start.saturating_sub(ctx);
                let b_beg = hunks[gi].hunk.b_start.saturating_sub(ctx);
                let a_end =
                    (hunks[gj - 1].hunk.a_start + hunks[gj - 1].hunk.a_len + ctx).min(alines.len());
                let b_end =
                    (hunks[gj - 1].hunk.b_start + hunks[gj - 1].hunk.b_len + ctx).min(blines.len());
                let a_cnt = a_end - a_beg;
                let b_cnt = b_end - b_beg;
                let hdr_a1 = if a_cnt == 0 { a_beg } else { a_beg + 1 };
                let hdr_b1 = if b_cnt == 0 { b_beg } else { b_beg + 1 };
                let func = find_function_line(
                    &alines,
                    a_beg,
                    &mut fn_last_search,
                    &mut fn_last_match,
                    &cfg.function_regexes,
                );

                pal.set(&mut out, &mut last_ctx, ColorCtx::LineNumber, ce);
                out.extend_from_slice(b"@@ -");
                out.extend_from_slice(&format_range_pair(hdr_a1, a_cnt));
                out.extend_from_slice(b" +");
                out.extend_from_slice(&format_range_pair(hdr_b1, b_cnt));
                out.extend_from_slice(b" @@");
                pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                if let Some(fline) = func {
                    push_context_function(&mut out, fline);
                }
                out.push(b'\n');

                let mut ca = a_beg;
                for he in &hunks[gi..gj] {
                    let h = he.hunk;
                    while ca < h.a_start {
                        if !(cfg.suppress_blank_empty && alines[ca].is_empty()) {
                            out.push(if cfg.initial_tab { b'\t' } else { b' ' });
                        }
                        let cr_pfx = if cfg.initial_tab { &b"\t"[..] } else { &b" "[..] };
                        emit_output_line_text(
                            &mut out,
                            alines[ca],
                            cfg.expand_tabs,
                            cfg.tabsize,
                            Some(cr_pfx),
                        );
                        out.push(b'\n');
                        if ca + 1 == alines.len() && !a_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                        ca += 1;
                    }
                    for i in h.a_start..h.a_start + h.a_len {
                        pal.set(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                        out.push(b'-');
                        if cfg.initial_tab && !(cfg.suppress_blank_empty && alines[i].is_empty()) {
                            out.push(b'\t');
                        }
                        let cr_pfx = if cfg.initial_tab { &b"-\t"[..] } else { &b"-"[..] };
                        emit_output_line_text(
                            &mut out,
                            alines[i],
                            cfg.expand_tabs,
                            cfg.tabsize,
                            Some(cr_pfx),
                        );
                        pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                        out.push(b'\n');
                        if i + 1 == alines.len() && !a_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                    }
                    for j in h.b_start..h.b_start + h.b_len {
                        pal.set(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                        out.push(b'+');
                        if cfg.initial_tab && !(cfg.suppress_blank_empty && blines[j].is_empty()) {
                            out.push(b'\t');
                        }
                        let cr_pfx = if cfg.initial_tab { &b"+\t"[..] } else { &b"+"[..] };
                        emit_output_line_text(
                            &mut out,
                            blines[j],
                            cfg.expand_tabs,
                            cfg.tabsize,
                            Some(cr_pfx),
                        );
                        pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                        out.push(b'\n');
                        if j + 1 == blines.len() && !b_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                    }
                    ca = h.a_start + h.a_len;
                }
                while ca < a_end {
                    if !(cfg.suppress_blank_empty && alines[ca].is_empty()) {
                        out.push(if cfg.initial_tab { b'\t' } else { b' ' });
                    }
                    let cr_pfx = if cfg.initial_tab { &b"\t"[..] } else { &b" "[..] };
                    emit_output_line_text(
                        &mut out,
                        alines[ca],
                        cfg.expand_tabs,
                        cfg.tabsize,
                        Some(cr_pfx),
                    );
                    out.push(b'\n');
                    if ca + 1 == alines.len() && !a_nl {
                        out.extend_from_slice(b"\\ No newline at end of file\n");
                    }
                    ca += 1;
                }
                gi = gj;
            }
        }
        DiffFormat::Context(ctx) => {
            pal.set(&mut out, &mut last_ctx, ColorCtx::Header, ce);
            out.extend_from_slice(b"*** ");
            out.extend_from_slice(&hdr_la);
            if let Some((sec, _)) = mtime_a {
                out.push(b'\t');
                out.extend_from_slice(&format_context_mtime(sec, &cfg.tz));
            }
            pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
            out.push(b'\n');
            pal.set(&mut out, &mut last_ctx, ColorCtx::Header, ce);
            out.extend_from_slice(b"--- ");
            out.extend_from_slice(&hdr_lb);
            if let Some((sec, _)) = mtime_b {
                out.push(b'\t');
                out.extend_from_slice(&format_context_mtime(sec, &cfg.tz));
            }
            pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
            out.push(b'\n');

            let mut fn_last_search = 0usize;
            let mut fn_last_match: Option<usize> = None;

            let mut gi = 0usize;
            while gi < hunks.len() {
                let mut gj = gi + 1;
                while gj < hunks.len() {
                    let prev_end = hunks[gj - 1].hunk.a_start + hunks[gj - 1].hunk.a_len;
                    let next_beg = hunks[gj].hunk.a_start;
                    let thresh = if hunks[gj].ignore {
                        ctx
                    } else {
                        ctx.saturating_mul(2).saturating_add(1)
                    };
                    if next_beg.saturating_sub(prev_end) < thresh {
                        gj += 1;
                    } else {
                        break;
                    }
                }
                if hunks[gi..gj].iter().all(|h| h.ignore) {
                    gi = gj;
                    continue;
                }
                let a_beg = hunks[gi].hunk.a_start.saturating_sub(ctx);
                let b_beg = hunks[gi].hunk.b_start.saturating_sub(ctx);
                let a_end =
                    (hunks[gj - 1].hunk.a_start + hunks[gj - 1].hunk.a_len + ctx).min(alines.len());
                let b_end =
                    (hunks[gj - 1].hunk.b_start + hunks[gj - 1].hunk.b_len + ctx).min(blines.len());
                let a_cnt = a_end - a_beg;
                let b_cnt = b_end - b_beg;
                let func = find_function_line(
                    &alines,
                    a_beg,
                    &mut fn_last_search,
                    &mut fn_last_match,
                    &cfg.function_regexes,
                );
                out.extend_from_slice(b"***************");
                if let Some(fline) = func {
                    push_context_function(&mut out, fline);
                }
                out.push(b'\n');
                pal.set(&mut out, &mut last_ctx, ColorCtx::LineNumber, ce);
                out.extend_from_slice(b"*** ");
                out.extend_from_slice(&format_ctx_range(a_beg, a_cnt));
                out.extend_from_slice(b" ****");
                pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                out.push(b'\n');
                let has_old_changes = hunks[gi..gj].iter().any(|h| h.hunk.a_len > 0);
                if has_old_changes {
                    let mut ca = a_beg;
                    for he in &hunks[gi..gj] {
                        let h = he.hunk;
                        while ca < h.a_start {
                            pal.set(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                            emit_flagged_line(
                                &mut out,
                                b" ",
                                alines[ca],
                                cfg.expand_tabs,
                                cfg.initial_tab,
                                cfg.suppress_blank_empty,
                                cfg.tabsize,
                            );
                            pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                            out.push(b'\n');
                            if ca + 1 == alines.len() && !a_nl {
                                out.extend_from_slice(b"\\ No newline at end of file\n");
                            }
                            ca += 1;
                        }
                        let ch = if h.b_len > 0 { b"!" } else { b"-" };
                        for i in h.a_start..h.a_start + h.a_len {
                            pal.set(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                            emit_flagged_line(
                                &mut out,
                                ch,
                                alines[i],
                                cfg.expand_tabs,
                                cfg.initial_tab,
                                cfg.suppress_blank_empty,
                                cfg.tabsize,
                            );
                            pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                            out.push(b'\n');
                            if i + 1 == alines.len() && !a_nl {
                                out.extend_from_slice(b"\\ No newline at end of file\n");
                            }
                        }
                        ca = h.a_start + h.a_len;
                    }
                    while ca < a_end {
                        pal.set(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                        emit_flagged_line(
                            &mut out,
                            b" ",
                            alines[ca],
                            cfg.expand_tabs,
                            cfg.initial_tab,
                            cfg.suppress_blank_empty,
                            cfg.tabsize,
                        );
                        pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                        out.push(b'\n');
                        if ca + 1 == alines.len() && !a_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                        ca += 1;
                    }
                }
                pal.set(&mut out, &mut last_ctx, ColorCtx::LineNumber, ce);
                out.extend_from_slice(b"--- ");
                out.extend_from_slice(&format_ctx_range(b_beg, b_cnt));
                out.extend_from_slice(b" ----");
                pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                out.push(b'\n');
                let has_new_changes = hunks[gi..gj].iter().any(|h| h.hunk.b_len > 0);
                if has_new_changes {
                    let mut cb = b_beg;
                    for he in &hunks[gi..gj] {
                        let h = he.hunk;
                        while cb < h.b_start {
                            pal.set(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                            emit_flagged_line(
                                &mut out,
                                b" ",
                                blines[cb],
                                cfg.expand_tabs,
                                cfg.initial_tab,
                                cfg.suppress_blank_empty,
                                cfg.tabsize,
                            );
                            pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                            out.push(b'\n');
                            if cb + 1 == blines.len() && !b_nl {
                                out.extend_from_slice(b"\\ No newline at end of file\n");
                            }
                            cb += 1;
                        }
                        let ch = if h.a_len > 0 { b"!" } else { b"+" };
                        for j in h.b_start..h.b_start + h.b_len {
                            pal.set(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                            emit_flagged_line(
                                &mut out,
                                ch,
                                blines[j],
                                cfg.expand_tabs,
                                cfg.initial_tab,
                                cfg.suppress_blank_empty,
                                cfg.tabsize,
                            );
                            pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                            out.push(b'\n');
                            if j + 1 == blines.len() && !b_nl {
                                out.extend_from_slice(b"\\ No newline at end of file\n");
                            }
                        }
                        cb = h.b_start + h.b_len;
                    }
                    while cb < b_end {
                        pal.set(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                        emit_flagged_line(
                            &mut out,
                            b" ",
                            blines[cb],
                            cfg.expand_tabs,
                            cfg.initial_tab,
                            cfg.suppress_blank_empty,
                            cfg.tabsize,
                        );
                        pal.set(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                        out.push(b'\n');
                        if cb + 1 == blines.len() && !b_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                        cb += 1;
                    }
                }
                gi = gj;
            }
        }
        DiffFormat::SideBySide => {
            let mut ca = 0usize;
            for h in &active_hunks {
                if !cfg.suppress_common && ca < h.a_start {
                    let count = h.a_start - ca;
                    if cfg.sdiff_merge_assist {
                        out.extend_from_slice(format!("i{count},{count}\n").as_bytes());
                    }
                    while ca < h.a_start {
                        let b_idx = h.b_start - (h.a_start - ca);
                        let la_nl = ca + 1 < alines.len() || a_nl;
                        let rb_nl = b_idx + 1 < blines.len() || b_nl;
                        emit_sdiff_side(
                            &mut out,
                            Some((alines[ca], la_nl)),
                            b' ',
                            Some((blines[b_idx], rb_nl)),
                            cfg.width,
                            cfg.tabsize,
                            cfg.expand_tabs,
                            cfg.left_column,
                            cfg.locale,
                            pal,
                            &mut last_ctx,
                            ce,
                        );
                        ca += 1;
                    }
                }
                if cfg.sdiff_merge_assist {
                    out.extend_from_slice(format!("c{},{}\n", h.a_len, h.b_len).as_bytes());
                }
                let pairs = h.a_len.min(h.b_len);
                for k in 0..pairs {
                    let ai = h.a_start + k;
                    let bj = h.b_start + k;
                    let la_nl = ai + 1 < alines.len() || a_nl;
                    let rb_nl = bj + 1 < blines.len() || b_nl;
                    emit_sdiff_side(
                        &mut out,
                        Some((alines[ai], la_nl)),
                        b'|',
                        Some((blines[bj], rb_nl)),
                        cfg.width,
                        cfg.tabsize,
                        cfg.expand_tabs,
                        cfg.left_column,
                        cfg.locale,
                        pal,
                        &mut last_ctx,
                        ce,
                    );
                }
                for bj in (h.b_start + pairs)..(h.b_start + h.b_len) {
                    let rb_nl = bj + 1 < blines.len() || b_nl;
                    emit_sdiff_side(
                        &mut out,
                        None,
                        b'>',
                        Some((blines[bj], rb_nl)),
                        cfg.width,
                        cfg.tabsize,
                        cfg.expand_tabs,
                        cfg.left_column,
                        cfg.locale,
                        pal,
                        &mut last_ctx,
                        ce,
                    );
                }
                for ai in (h.a_start + pairs)..(h.a_start + h.a_len) {
                    let la_nl = ai + 1 < alines.len() || a_nl;
                    emit_sdiff_side(
                        &mut out,
                        Some((alines[ai], la_nl)),
                        b'<',
                        None,
                        cfg.width,
                        cfg.tabsize,
                        cfg.expand_tabs,
                        cfg.left_column,
                        cfg.locale,
                        pal,
                        &mut last_ctx,
                        ce,
                    );
                }
                ca = h.a_start + h.a_len;
            }
            if !cfg.suppress_common && ca < alines.len() {
                let count = alines.len() - ca;
                if cfg.sdiff_merge_assist {
                    out.extend_from_slice(format!("i{count},{count}\n").as_bytes());
                }
                while ca < alines.len() {
                    let b_idx = blines.len() - (alines.len() - ca);
                    let la_nl = ca + 1 < alines.len() || a_nl;
                    let rb_nl = b_idx + 1 < blines.len() || b_nl;
                    emit_sdiff_side(
                        &mut out,
                        Some((alines[ca], la_nl)),
                        b' ',
                        Some((blines[b_idx], rb_nl)),
                        cfg.width,
                        cfg.tabsize,
                        cfg.expand_tabs,
                        cfg.left_column,
                        cfg.locale,
                        pal,
                        &mut last_ctx,
                        ce,
                    );
                    ca += 1;
                }
            }
        }
        DiffFormat::Ed => {
            let mut line_buf = Vec::new();
            for h in active_hunks.iter().rev() {
                let kind = if h.a_len == 0 {
                    b'a'
                } else if h.b_len == 0 {
                    b'd'
                } else {
                    b'c'
                };
                out.extend_from_slice(&format_normal_range(h.a_start, h.a_len));
                out.push(kind);
                out.push(b'\n');
                if h.b_len > 0 {
                    let end = h.b_start + h.b_len;
                    let mut in_insert = true;
                    for j in h.b_start..end {
                        line_buf.clear();
                        emit_output_line_text(&mut line_buf, blines[j], cfg.expand_tabs, cfg.tabsize, None);
                        if line_buf == b"." {
                            out.extend_from_slice(b"..\n.\ns/.//\n");
                            if j + 1 < end {
                                out.extend_from_slice(b"a\n");
                            } else {
                                in_insert = false;
                            }
                        } else {
                            out.extend_from_slice(&line_buf);
                            out.push(b'\n');
                        }
                    }
                    if in_insert {
                        out.extend_from_slice(b".\n");
                    }
                }
            }
        }
        DiffFormat::ForwardEd => {
            for h in &active_hunks {
                if h.a_len == 0 {
                    out.extend_from_slice(format!("a{}\n", h.a_start).as_bytes());
                } else {
                    let kind = if h.b_len == 0 { b'd' } else { b'c' };
                    if h.a_len == 1 {
                        out.extend_from_slice(format!("{}{}\n", kind as char, h.a_start + 1).as_bytes());
                    } else {
                        out.extend_from_slice(
                            format!("{}{},{}\n", kind as char, h.a_start + 1, h.a_start + h.a_len)
                                .replace(',', " ")
                                .as_bytes(),
                        );
                    }
                }
                if h.b_len > 0 {
                    for j in h.b_start..h.b_start + h.b_len {
                        emit_output_line_text(&mut out, blines[j], cfg.expand_tabs, cfg.tabsize, None);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b".\n");
                }
            }
        }
        DiffFormat::Rcs => {
            for h in &active_hunks {
                if h.a_len > 0 {
                    out.extend_from_slice(
                        format!("d{} {}\n", h.a_start + 1, h.a_len).as_bytes(),
                    );
                }
                if h.b_len > 0 {
                    let pos = if h.a_len > 0 {
                        h.a_start + h.a_len
                    } else {
                        h.a_start
                    };
                    out.extend_from_slice(format!("a{pos} {}\n", h.b_len).as_bytes());
                    for j in h.b_start..h.b_start + h.b_len {
                        emit_output_line_text(&mut out, blines[j], cfg.expand_tabs, cfg.tabsize, None);
                        out.push(b'\n');
                    }
                }
            }
        }
        DiffFormat::Ifdef => {
            let mut ca = 0usize;
            let mut cb = 0usize;
            for h in &active_hunks {
                if ca < h.a_start || cb < h.b_start {
                    let span = GroupSpan {
                        from0: ca,
                        upto0: h.a_start,
                        from1: cb,
                        upto1: h.b_start,
                    };
                    format_ifdef_group(
                        Some(&mut out),
                        &cfg.ifdef.group[0],
                        None,
                        &span,
                        &alines,
                        &blines,
                        a_nl,
                        b_nl,
                        &cfg.ifdef,
                        cfg.expand_tabs,
                        cfg.tabsize,
                    );
                }
                let grp_idx = match (h.a_len > 0, h.b_len > 0) {
                    (true, false) => 1,
                    (false, true) => 2,
                    (true, true) => 3,
                    (false, false) => 0,
                };
                let span = GroupSpan {
                    from0: h.a_start,
                    upto0: h.a_start + h.a_len,
                    from1: h.b_start,
                    upto1: h.b_start + h.b_len,
                };
                format_ifdef_group(
                    Some(&mut out),
                    &cfg.ifdef.group[grp_idx],
                    None,
                    &span,
                    &alines,
                    &blines,
                    a_nl,
                    b_nl,
                    &cfg.ifdef,
                    cfg.expand_tabs,
                    cfg.tabsize,
                );
                ca = h.a_start + h.a_len;
                cb = h.b_start + h.b_len;
            }
            if ca < alines.len() || cb < blines.len() {
                let span = GroupSpan {
                    from0: ca,
                    upto0: alines.len(),
                    from1: cb,
                    upto1: blines.len(),
                };
                format_ifdef_group(
                    Some(&mut out),
                    &cfg.ifdef.group[0],
                    None,
                    &span,
                    &alines,
                    &blines,
                    a_nl,
                    b_nl,
                    &cfg.ifdef,
                    cfg.expand_tabs,
                    cfg.tabsize,
                );
            }
        }
    }

    (status, out)
}

fn emit_diff_fatal(sys: &mut dyn Sys, prog: &[u8], body: &[u8]) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(body);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
    2
}

fn emit_diff_try_help(sys: &mut dyn Sys, prog: &[u8], body: &[u8]) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(body);
    msg.push(b'\n');
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": Try '");
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b" --help' for more information.\n");
    emit_stderr(sys, &msg);
    2
}

fn lower_ascii_vec(s: &[u8]) -> Vec<u8> {
    s.iter().map(|&b| ascii_fold_lower(b)).collect()
}

fn compare_entry_names(a: &[u8], b: &[u8], ignore_case: bool) -> Ordering {
    if ignore_case {
        for (&x, &y) in a.iter().zip(b.iter()) {
            let ord = ascii_fold_lower(x).cmp(&ascii_fold_lower(y));
            if ord != Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    } else {
        a.cmp(b)
    }
}

fn is_excluded_name(name: &[u8], excludes: &[ExcludePattern]) -> bool {
    for ex in excludes {
        if ex.casefold {
            let pl = lower_ascii_vec(&ex.pattern);
            let nl = lower_ascii_vec(name);
            if fnmatch_noflags(&pl, &nl) {
                return true;
            }
        } else if fnmatch_noflags(&ex.pattern, name) {
            return true;
        }
    }
    false
}

fn file_type_label(mode: u32) -> &'static [u8] {
    match mode & 0o170000 {
        0o100000 => b"regular file",
        0o040000 => b"directory",
        0o120000 => b"symbolic link",
        0o010000 => b"fifo",
        0o020000 => b"character special file",
        0o060000 => b"block special file",
        0o140000 => b"socket",
        _ => b"weird file",
    }
}

fn last_path_component(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed = &path[..end];
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    }
}

fn join_dir_entry(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = dir.to_vec();
    if !p.ends_with(b"/") {
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

fn find_dir_file_pathname(
    sys: &dyn Sys,
    dir: &[u8],
    base: &[u8],
    ignore_case: bool,
) -> Vec<u8> {
    if !ignore_case {
        return join_dir_entry(dir, base);
    }
    let mut matched: Option<Vec<u8>> = None;
    if let Ok(entries) = sys.read_dir(dir) {
        for (name, _) in entries {
            if name.as_slice() == b"." || name.as_slice() == b".." {
                continue;
            }
            if compare_entry_names(&name, base, true) == Ordering::Equal {
                if name.as_slice() == base {
                    return join_dir_entry(dir, &name);
                }
                if matched.is_none() {
                    matched = Some(name);
                }
            }
        }
    }
    join_dir_entry(dir, matched.as_deref().unwrap_or(base))
}

fn paginate_with_pr(sys: &mut dyn Sys, header: &[u8], data: &[u8]) -> Vec<u8> {
    let mut pr_sys = rustbox_sys::mock::MockSys::default();
    pr_sys.stdin = data.to_vec();
    pr_sys.now_sec = sys.clock_realtime_sec().unwrap_or(0);
    pr_sys.env = sys.env_vars();
    let _ = crate::pr::run(b"pr", &[b"-h", header, b"-"], &mut pr_sys);
    pr_sys.stdout
}

pub fn run_diff(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_NORMAL: i32 = 256;
    const OPT_LEFT_COLUMN: i32 = 257;
    const OPT_SUPPRESS_COMMON: i32 = 258;
    const OPT_BINARY: i32 = 260;
    const OPT_CHANGED_GROUP_FMT: i32 = 261;
    const OPT_OLD_GROUP_FMT: i32 = 262;
    const OPT_NEW_GROUP_FMT: i32 = 263;
    const OPT_UNCHANGED_GROUP_FMT: i32 = 264;
    const OPT_LINE_FMT: i32 = 265;
    const OPT_OLD_LINE_FMT: i32 = 266;
    const OPT_NEW_LINE_FMT: i32 = 267;
    const OPT_UNCHANGED_LINE_FMT: i32 = 268;
    const OPT_COLOR: i32 = 269;
    const OPT_PALETTE: i32 = 270;
    const OPT_FROM_FILE: i32 = 271;
    const OPT_TO_FILE: i32 = 272;
    const OPT_HORIZON_LINES: i32 = 273;
    const OPT_IGNORE_FN_CASE: i32 = 274;
    const OPT_NO_IGNORE_FN_CASE: i32 = 275;
    const OPT_INHIBIT_HUNK_MERGE: i32 = 276;
    const OPT_NO_DEREF: i32 = 277;
    const OPT_SDIFF_MERGE_ASSIST: i32 = 278;
    const OPT_STRIP_TRAILING_CR: i32 = 279;
    const OPT_SUPPRESS_BLANK_EMPTY: i32 = 280;
    const OPT_TABSIZE: i32 = 281;
    const OPT_NO_DIRECTORY: i32 = 282;
    const OPT_PRESUME_TTY: i32 = 283;

    const SPECS: [OptSpec<'static>; 69] = [
        OptSpec { long: "normal", short: None, arg_kind: OptArgKind::None, val: OPT_NORMAL },
        OptSpec { long: "brief", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "report-identical-files", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "context", short: None, arg_kind: OptArgKind::Optional, val: b'C' as i32 },
        OptSpec { long: "", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
        OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "unified", short: None, arg_kind: OptArgKind::Optional, val: b'U' as i32 },
        OptSpec { long: "", short: Some(b'U'), arg_kind: OptArgKind::Required, val: b'U' as i32 },
        OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
        OptSpec { long: "ed", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "forward-ed", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "rcs", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "side-by-side", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
        OptSpec { long: "width", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
        OptSpec { long: "left-column", short: None, arg_kind: OptArgKind::None, val: OPT_LEFT_COLUMN },
        OptSpec { long: "suppress-common-lines", short: None, arg_kind: OptArgKind::None, val: OPT_SUPPRESS_COMMON },
        OptSpec { long: "label", short: Some(b'L'), arg_kind: OptArgKind::Required, val: b'L' as i32 },
        OptSpec { long: "recursive", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "new-file", short: Some(b'N'), arg_kind: OptArgKind::None, val: b'N' as i32 },
        OptSpec { long: "unidirectional-new-file", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
        OptSpec { long: "ignore-case", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "ignore-tab-expansion", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
        OptSpec { long: "ignore-trailing-space", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
        OptSpec { long: "ignore-space-change", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "ignore-all-space", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
        OptSpec { long: "ignore-blank-lines", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
        OptSpec { long: "text", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "ifdef", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
        OptSpec { long: "ignore-matching-lines", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
        OptSpec { long: "exclude", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
        OptSpec { long: "exclude-from", short: Some(b'X'), arg_kind: OptArgKind::Required, val: b'X' as i32 },
        OptSpec { long: "minimal", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "speed-large-files", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
        OptSpec { long: "expand-tabs", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
        OptSpec { long: "initial-tab", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
        OptSpec { long: "paginate", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "show-c-function", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
        OptSpec { long: "show-function-line", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
        OptSpec { long: "starting-file", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "binary", short: None, arg_kind: OptArgKind::None, val: OPT_BINARY },
        OptSpec { long: "changed-group-format", short: None, arg_kind: OptArgKind::Required, val: OPT_CHANGED_GROUP_FMT },
        OptSpec { long: "old-group-format", short: None, arg_kind: OptArgKind::Required, val: OPT_OLD_GROUP_FMT },
        OptSpec { long: "new-group-format", short: None, arg_kind: OptArgKind::Required, val: OPT_NEW_GROUP_FMT },
        OptSpec { long: "unchanged-group-format", short: None, arg_kind: OptArgKind::Required, val: OPT_UNCHANGED_GROUP_FMT },
        OptSpec { long: "line-format", short: None, arg_kind: OptArgKind::Required, val: OPT_LINE_FMT },
        OptSpec { long: "old-line-format", short: None, arg_kind: OptArgKind::Required, val: OPT_OLD_LINE_FMT },
        OptSpec { long: "new-line-format", short: None, arg_kind: OptArgKind::Required, val: OPT_NEW_LINE_FMT },
        OptSpec { long: "unchanged-line-format", short: None, arg_kind: OptArgKind::Required, val: OPT_UNCHANGED_LINE_FMT },
        OptSpec { long: "color", short: None, arg_kind: OptArgKind::Optional, val: OPT_COLOR },
        OptSpec { long: "palette", short: None, arg_kind: OptArgKind::Required, val: OPT_PALETTE },
        OptSpec { long: "from-file", short: None, arg_kind: OptArgKind::Required, val: OPT_FROM_FILE },
        OptSpec { long: "to-file", short: None, arg_kind: OptArgKind::Required, val: OPT_TO_FILE },
        OptSpec { long: "horizon-lines", short: None, arg_kind: OptArgKind::Required, val: OPT_HORIZON_LINES },
        OptSpec { long: "ignore-file-name-case", short: None, arg_kind: OptArgKind::None, val: OPT_IGNORE_FN_CASE },
        OptSpec { long: "no-ignore-file-name-case", short: None, arg_kind: OptArgKind::None, val: OPT_NO_IGNORE_FN_CASE },
        OptSpec { long: "inhibit-hunk-merge", short: None, arg_kind: OptArgKind::None, val: OPT_INHIBIT_HUNK_MERGE },
        OptSpec { long: "no-dereference", short: None, arg_kind: OptArgKind::None, val: OPT_NO_DEREF },
        OptSpec { long: "sdiff-merge-assist", short: None, arg_kind: OptArgKind::None, val: OPT_SDIFF_MERGE_ASSIST },
        OptSpec { long: "strip-trailing-cr", short: None, arg_kind: OptArgKind::None, val: OPT_STRIP_TRAILING_CR },
        OptSpec { long: "suppress-blank-empty", short: None, arg_kind: OptArgKind::None, val: OPT_SUPPRESS_BLANK_EMPTY },
        OptSpec { long: "tabsize", short: None, arg_kind: OptArgKind::Required, val: OPT_TABSIZE },
        OptSpec { long: "-no-directory", short: None, arg_kind: OptArgKind::None, val: OPT_NO_DIRECTORY },
        OptSpec { long: "-presume-output-tty", short: None, arg_kind: OptArgKind::None, val: OPT_PRESUME_TTY },
        OptSpec { long: "", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
        OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 },
        OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::None, val: b'2' as i32 },
        OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    ];
    const EXTRA_DIGITS: [OptSpec<'static>; 6] = [
        OptSpec { long: "", short: Some(b'4'), arg_kind: OptArgKind::None, val: b'4' as i32 },
        OptSpec { long: "", short: Some(b'5'), arg_kind: OptArgKind::None, val: b'5' as i32 },
        OptSpec { long: "", short: Some(b'6'), arg_kind: OptArgKind::None, val: b'6' as i32 },
        OptSpec { long: "", short: Some(b'7'), arg_kind: OptArgKind::None, val: b'7' as i32 },
        OptSpec { long: "", short: Some(b'8'), arg_kind: OptArgKind::None, val: b'8' as i32 },
        OptSpec { long: "", short: Some(b'9'), arg_kind: OptArgKind::None, val: b'9' as i32 },
    ];
    let mut all = Vec::with_capacity(SPECS.len() + EXTRA_DIGITS.len());
    all.extend_from_slice(&SPECS);
    all.extend_from_slice(&EXTRA_DIGITS);

    let loc = current_locale(sys);
    let mut fmt_opt: Option<DiffFormat> = None;
    let mut explicit_context = false;
    let mut ocontext: Option<usize> = None;
    let mut brief = false;
    let mut opts = CompareOpts::default();
    let mut report_identical = false;
    let mut recursive = false;
    let mut new_file = false;
    let mut unidirectional_new_file = false;
    let mut no_dereference = false;
    let mut no_directory = false;
    let mut ignore_file_name_case = false;
    let mut width: Option<usize> = None;
    let mut tabsize: Option<usize> = None;
    let mut expand_tabs = false;
    let mut initial_tab = false;
    let mut suppress_blank_empty = false;
    let mut left_column = false;
    let mut suppress_common = false;
    let mut sdiff_merge_assist = false;
    let mut binary = false;
    let mut paginate = false;
    let mut presume_output_tty = false;
    let mut color_mode = ColorMode::Never;
    let mut palette_arg: Option<Vec<u8>> = None;
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut ifdef_fmts = IfdefFormats::default();
    let mut ignore_regexes: Vec<CompiledRegex> = Vec::new();
    let mut function_regexes: Vec<CompiledRegex> = Vec::new();
    let mut show_c_function = false;
    let mut excludes: Vec<ExcludePattern> = Vec::new();
    let mut starting_file: Option<Vec<u8>> = None;
    let mut from_file: Option<Vec<u8>> = None;
    let mut to_file: Option<Vec<u8>> = None;
    let mut horizon_lines: usize = 0;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &all,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        loc,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_diffutils_getopt_err(sys, program_name, &err.stderr);
            return 2;
        }
    };

    let mut prev_digit = false;
    for ev in parsed.events {
        let is_digit = matches!(ev, OptEvent::Option { val, .. } if (b'0' as i32..=b'9' as i32).contains(&val));
        if !is_digit {
            prev_digit = false;
        }
        let mut specify_style = |new_fmt: DiffFormat| -> Result<(), i32> {
            let same_kind = matches!(
                (fmt_opt, new_fmt),
                (Some(DiffFormat::Normal), DiffFormat::Normal)
                    | (Some(DiffFormat::Context(_)), DiffFormat::Context(_))
                    | (Some(DiffFormat::Unified(_)), DiffFormat::Unified(_))
                    | (Some(DiffFormat::Ed), DiffFormat::Ed)
                    | (Some(DiffFormat::ForwardEd), DiffFormat::ForwardEd)
                    | (Some(DiffFormat::Rcs), DiffFormat::Rcs)
                    | (Some(DiffFormat::SideBySide), DiffFormat::SideBySide)
                    | (Some(DiffFormat::Ifdef), DiffFormat::Ifdef)
            );
            if fmt_opt.is_some() && !same_kind {
                return Err(emit_diff_try_help(
                    sys,
                    program_name,
                    b"conflicting output style options",
                ));
            }
            match (fmt_opt, new_fmt) {
                (Some(DiffFormat::Context(old)), DiffFormat::Context(n)) => {
                    fmt_opt = Some(DiffFormat::Context(old.max(n)));
                }
                (Some(DiffFormat::Unified(old)), DiffFormat::Unified(n)) => {
                    fmt_opt = Some(DiffFormat::Unified(old.max(n)));
                }
                _ => fmt_opt = Some(new_fmt),
            }
            Ok(())
        };

        match ev {
            OptEvent::Option { val, .. } if (b'0' as i32..=b'9' as i32).contains(&val) => {
                let d = (val - b'0' as i32) as usize;
                let cur = if prev_digit { ocontext.unwrap_or(0) } else { 0 };
                ocontext = Some(cur.saturating_mul(10).saturating_add(d));
                prev_digit = true;
            }
            OptEvent::Option { val: OPT_NORMAL, .. } => {
                if let Err(c) = specify_style(DiffFormat::Normal) {
                    return c;
                }
            }
            OptEvent::Option { val, .. } if val == b'q' as i32 => brief = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => report_identical = true,
            OptEvent::Option { val, .. } if val == b'c' as i32 => {
                if let Err(c) = specify_style(DiffFormat::Context(3)) {
                    return c;
                }
            }
            OptEvent::Option { val, arg } if val == b'C' as i32 => {
                let n = if let Some(a) = arg {
                    match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                        Some(v) => v,
                        None => {
                            let mut body = b"invalid context length ".to_vec();
                            body.extend_from_slice(&quote_locale(a, loc));
                            return emit_diff_try_help(sys, program_name, &body);
                        }
                    }
                } else {
                    3
                };
                if let Err(c) = specify_style(DiffFormat::Context(n)) {
                    return c;
                }
                explicit_context = true;
            }
            OptEvent::Option { val, .. } if val == b'u' as i32 => {
                if let Err(c) = specify_style(DiffFormat::Unified(3)) {
                    return c;
                }
            }
            OptEvent::Option { val, arg } if val == b'U' as i32 => {
                let n = if let Some(a) = arg {
                    match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                        Some(v) => v,
                        None => {
                            let mut body = b"invalid context length ".to_vec();
                            body.extend_from_slice(&quote_locale(a, loc));
                            return emit_diff_try_help(sys, program_name, &body);
                        }
                    }
                } else {
                    3
                };
                if let Err(c) = specify_style(DiffFormat::Unified(n)) {
                    return c;
                }
                explicit_context = true;
            }
            OptEvent::Option { val, .. } if val == b'e' as i32 => {
                if let Err(c) = specify_style(DiffFormat::Ed) {
                    return c;
                }
            }
            OptEvent::Option { val, .. } if val == b'f' as i32 => {
                if let Err(c) = specify_style(DiffFormat::ForwardEd) {
                    return c;
                }
            }
            OptEvent::Option { val, .. } if val == b'n' as i32 => {
                if let Err(c) = specify_style(DiffFormat::Rcs) {
                    return c;
                }
            }
            OptEvent::Option { val, .. } if val == b'y' as i32 => {
                if let Err(c) = specify_style(DiffFormat::SideBySide) {
                    return c;
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'W' as i32 => {
                let w = match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                    Some(v) if v > 0 => v,
                    _ => {
                        let mut body = b"invalid width ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
                if width.is_some_and(|prev| prev != w) {
                    return emit_diff_fatal(sys, program_name, b"conflicting width options");
                }
                width = Some(w);
            }
            OptEvent::Option { val: OPT_LEFT_COLUMN, .. } => left_column = true,
            OptEvent::Option { val: OPT_SUPPRESS_COMMON, .. } => suppress_common = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'L' as i32 => {
                if labels.len() >= 2 {
                    return emit_diff_fatal(sys, program_name, b"too many file label options");
                }
                labels.push(a.to_vec());
            }
            OptEvent::Option { val, .. } if val == b'r' as i32 => recursive = true,
            OptEvent::Option { val, .. } if val == b'N' as i32 => new_file = true,
            OptEvent::Option { val, .. } if val == b'P' as i32 => unidirectional_new_file = true,
            OptEvent::Option { val, .. } if val == b'i' as i32 => opts.ignore_case = true,
            OptEvent::Option { val, .. } if val == b'E' as i32 => opts.ignore_tab_expansion = true,
            OptEvent::Option { val, .. } if val == b'Z' as i32 => opts.ignore_trailing_space = true,
            OptEvent::Option { val, .. } if val == b'b' as i32 => opts.ignore_space_change = true,
            OptEvent::Option { val, .. } if val == b'w' as i32 => opts.ignore_all_space = true,
            OptEvent::Option { val, .. } if val == b'B' as i32 => opts.ignore_blank_lines = true,
            OptEvent::Option { val, .. } if val == b'a' as i32 => opts.text = true,
            OptEvent::Option { val, .. } if val == b't' as i32 => expand_tabs = true,
            OptEvent::Option { val, .. } if val == b'T' as i32 => initial_tab = true,
            OptEvent::Option { val, .. } if val == b'l' as i32 => paginate = true,
            OptEvent::Option { val, .. } if val == b'd' as i32 => {}
            OptEvent::Option { val, .. } if val == b'H' as i32 => {}
            OptEvent::Option { val, .. } if val == b'h' as i32 => {}
            OptEvent::Option { val, .. } if val == b'p' as i32 => {
                show_c_function = true;
                if let Ok(re) = compile_regex(b"^[[:alpha:]$_]", RegexSyntax::PosixBasicNewline) {
                    function_regexes.push(re);
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'F' as i32 => {
                match compile_regex(a, RegexSyntax::PosixBasicNewline) {
                    Ok(re) => function_regexes.push(re),
                    Err(err_msg) => {
                        let mut body = squote_diff(a, loc);
                        body.extend_from_slice(b": ");
                        body.extend_from_slice(err_msg);
                        return emit_diff_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'I' as i32 => {
                match compile_regex(a, RegexSyntax::PosixBasicNewline) {
                    Ok(re) => ignore_regexes.push(re),
                    Err(err_msg) => {
                        let mut body = squote_diff(a, loc);
                        body.extend_from_slice(b": ");
                        body.extend_from_slice(err_msg);
                        return emit_diff_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'x' as i32 => {
                excludes.push(ExcludePattern {
                    pattern: a.to_vec(),
                    casefold: ignore_file_name_case,
                });
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'X' as i32 => {
                let data = if a == b"-" {
                    read_stdin_all(sys)
                } else {
                    match sys.read_file(a) {
                        Ok(d) => d,
                        Err(e) => {
                            emit_path_errno(sys, program_name, a, e);
                            return 2;
                        }
                    }
                };
                let (lines, _) = split_lines_no_eol(&data);
                for pat in lines {
                    excludes.push(ExcludePattern {
                        pattern: pat.to_vec(),
                        casefold: ignore_file_name_case,
                    });
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'S' as i32 => {
                if let Some(ref prev) = starting_file {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting -S option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                starting_file = Some(a.to_vec());
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'D' as i32 => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                ifdef_fmts.set_ifdef_symbol(a);
            }
            OptEvent::Option { val: OPT_BINARY, .. } => binary = true,
            OptEvent::Option { val: OPT_CHANGED_GROUP_FMT, arg: Some(a) } => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                if let Some(ref prev) = ifdef_fmts.group_format[3] {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --changed-group-format option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                ifdef_fmts.group_format[3] = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_OLD_GROUP_FMT, arg: Some(a) } => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                if let Some(ref prev) = ifdef_fmts.group_format[1] {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --old-group-format option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                ifdef_fmts.group_format[1] = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_NEW_GROUP_FMT, arg: Some(a) } => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                if let Some(ref prev) = ifdef_fmts.group_format[2] {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --new-group-format option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                ifdef_fmts.group_format[2] = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_UNCHANGED_GROUP_FMT, arg: Some(a) } => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                if let Some(ref prev) = ifdef_fmts.group_format[0] {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --unchanged-group-format option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                ifdef_fmts.group_format[0] = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_LINE_FMT, arg: Some(a) } => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                for slot in &mut ifdef_fmts.line_format {
                    if let Some(prev) = slot {
                        if prev.as_slice() != a {
                            let mut body = b"conflicting --line-format option value ".to_vec();
                            body.extend_from_slice(&quote_locale(a, loc));
                            return emit_diff_try_help(sys, program_name, &body);
                        }
                    }
                    *slot = Some(a.to_vec());
                }
            }
            OptEvent::Option { val: OPT_UNCHANGED_LINE_FMT, arg: Some(a) } => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                if let Some(ref prev) = ifdef_fmts.line_format[0] {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --unchanged-line-format option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                ifdef_fmts.line_format[0] = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_OLD_LINE_FMT, arg: Some(a) } => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                if let Some(ref prev) = ifdef_fmts.line_format[1] {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --old-line-format option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                ifdef_fmts.line_format[1] = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_NEW_LINE_FMT, arg: Some(a) } => {
                if let Err(c) = specify_style(DiffFormat::Ifdef) {
                    return c;
                }
                if let Some(ref prev) = ifdef_fmts.line_format[2] {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --new-line-format option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                ifdef_fmts.line_format[2] = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_COLOR, arg } => {
                color_mode = match arg {
                    None | Some(b"auto") => ColorMode::Auto,
                    Some(b"always") => ColorMode::Always,
                    Some(b"never") => ColorMode::Never,
                    Some(other) => {
                        let mut body = b"invalid color ".to_vec();
                        body.extend_from_slice(&quote_locale(other, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
            }
            OptEvent::Option { val: OPT_PALETTE, arg: Some(a) } => {
                palette_arg = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_FROM_FILE, arg: Some(a) } => {
                if let Some(ref prev) = from_file {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --from-file option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                from_file = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_TO_FILE, arg: Some(a) } => {
                if let Some(ref prev) = to_file {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --to-file option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                to_file = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_HORIZON_LINES, arg: Some(a) } => {
                let h = match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                    Some(v) => v,
                    None => {
                        let mut body = b"invalid horizon length ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
                horizon_lines = horizon_lines.max(h);
            }
            OptEvent::Option { val: OPT_IGNORE_FN_CASE, .. } => ignore_file_name_case = true,
            OptEvent::Option { val: OPT_NO_IGNORE_FN_CASE, .. } => ignore_file_name_case = false,
            OptEvent::Option { val: OPT_INHIBIT_HUNK_MERGE, .. } => {}
            OptEvent::Option { val: OPT_NO_DEREF, .. } => no_dereference = true,
            OptEvent::Option { val: OPT_SDIFF_MERGE_ASSIST, .. } => {
                if let Err(c) = specify_style(DiffFormat::SideBySide) {
                    return c;
                }
                sdiff_merge_assist = true;
            }
            OptEvent::Option { val: OPT_STRIP_TRAILING_CR, .. } => opts.strip_trailing_cr = true,
            OptEvent::Option { val: OPT_SUPPRESS_BLANK_EMPTY, .. } => suppress_blank_empty = true,
            OptEvent::Option { val: OPT_TABSIZE, arg: Some(a) } => {
                let ts = match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                    Some(v) if v > 0 && v <= usize::MAX - 3 => v,
                    _ => {
                        let mut body = b"invalid tabsize ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
                if tabsize.is_some_and(|prev| prev != ts) {
                    return emit_diff_fatal(sys, program_name, b"conflicting tabsize options");
                }
                tabsize = Some(ts);
            }
            OptEvent::Option { val: OPT_NO_DIRECTORY, .. } => no_directory = true,
            OptEvent::Option { val: OPT_PRESUME_TTY, .. } => presume_output_tty = true,
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                return match write_stdout_checked(sys, program_name, DIFF_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, DIFF_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                let mut msg = Vec::new();
                msg.extend_from_slice(b"Usage: ");
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(DIFF_HELP_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    if color_mode == ColorMode::Auto && sys.env_var(b"TERM").as_deref() == Some(b"dumb") {
        color_mode = ColorMode::Never;
    }
    let output_is_tty = presume_output_tty || (!paginate && sys.is_tty(1));
    let mut colors_enabled = match color_mode {
        ColorMode::Never => false,
        ColorMode::Always => true,
        ColorMode::Auto => output_is_tty,
    };
    let mut palette = ColorPalette::default();
    if colors_enabled {
        if let Some(ref p) = palette_arg {
            match palette.parse(p) {
                Ok(()) => {}
                Err(PaletteErr::Prefix(lbl)) => {
                    let mut body = b"unrecognized prefix: ".to_vec();
                    body.extend_from_slice(&lbl);
                    let _ = emit_diff_fatal(sys, program_name, &body);
                    let _ = emit_diff_fatal(sys, program_name, b"unparsable value for --palette");
                    colors_enabled = false;
                }
                Err(PaletteErr::Unparsable) => {
                    let _ = emit_diff_fatal(sys, program_name, b"unparsable value for --palette");
                    colors_enabled = false;
                }
            }
        }
    }

    let mut fmt = match fmt_opt {
        Some(f) => f,
        None => {
            if show_c_function {
                DiffFormat::Context(3)
            } else {
                DiffFormat::Normal
            }
        }
    };
    if let Some(oc) = ocontext {
        match fmt {
            DiffFormat::Context(c) if c < oc || (oc < c && !explicit_context) => {
                fmt = DiffFormat::Context(oc);
            }
            DiffFormat::Unified(c) if c < oc || (oc < c && !explicit_context) => {
                fmt = DiffFormat::Unified(oc);
            }
            _ => {}
        }
    }
    let _ = horizon_lines;

    let posixly_correct = is_posixly_correct(sys);
    let switch_string = build_switch_string(args, &all, posixly_correct, loc);
    let tz = TzSpec::from_sys(sys);

    let cfg = DiffConfig {
        fmt,
        brief,
        opts,
        report_identical,
        recursive,
        new_file,
        unidirectional_new_file,
        no_dereference,
        no_directory,
        ignore_file_name_case,
        width: width.unwrap_or(130),
        tabsize: tabsize.unwrap_or(8),
        expand_tabs,
        initial_tab,
        suppress_blank_empty,
        left_column,
        suppress_common,
        sdiff_merge_assist,
        binary,
        paginate,
        colors_enabled,
        palette,
        ifdef: ifdef_fmts.finalized(),
        ignore_regexes,
        function_regexes,
        excludes,
        starting_file,
        switch_string,
        locale: loc,
        tz,
    };

    let mut status = 0u8;
    let mut out = Vec::new();

    if let Some(ref ff) = from_file {
        if to_file.is_some() {
            return emit_diff_fatal(sys, program_name, b"--from-file and --to-file both specified");
        }
        for &op in &operands {
            let st = compare_top_pair(sys, program_name, ff, op, &labels, &cfg, &mut out);
            status = diff_merge_status(status, st);
        }
    } else if let Some(ref tf) = to_file {
        for &op in &operands {
            let st = compare_top_pair(sys, program_name, op, tf, &labels, &cfg, &mut out);
            status = diff_merge_status(status, st);
        }
    } else {
        if operands.len() < 2 {
            return emit_missing_operand(sys, program_name);
        }
        if operands.len() > 2 {
            let mut body = b"extra operand ".to_vec();
            body.extend_from_slice(&quote_locale(operands[2], loc));
            return emit_diff_try_help(sys, program_name, &body);
        }
        status = compare_top_pair(
            sys,
            program_name,
            operands[0],
            operands[1],
            &labels,
            &cfg,
            &mut out,
        );
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    finish_stdout(sys, program_name, status as i32, 2)
}

fn build_switch_string(
    args: &[&[u8]],
    specs: &[OptSpec<'_>],
    posixly_correct: bool,
    locale: LocaleKind,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            break;
        }
        if a == b"-" || !a.starts_with(b"-") {
            if posixly_correct {
                break;
            }
            i += 1;
            continue;
        }
        let mut take_next = false;
        if let Some(long_part) = a.strip_prefix(b"--") {
            if !long_part.contains(&b'=') {
                if let Some(sp) = specs.iter().find(|s| {
                    !s.long.is_empty() && s.long.as_bytes().starts_with(long_part)
                }) {
                    if sp.arg_kind == OptArgKind::Required {
                        take_next = true;
                    }
                }
            }
        } else {
            let short_bytes = &a[1..];
            let mut k = 0usize;
            while k < short_bytes.len() {
                let ch = short_bytes[k];
                if let Some(sp) = specs.iter().find(|s| s.short == Some(ch)) {
                    if sp.arg_kind == OptArgKind::Required {
                        if k + 1 >= short_bytes.len() {
                            take_next = true;
                        }
                        break;
                    } else if sp.arg_kind == OptArgKind::Optional {
                        break;
                    }
                }
                k += 1;
            }
        }
        out.push(b' ');
        out.extend_from_slice(&quote_with_style(a, QuotingStyle::Shell, locale));
        if take_next && i + 1 < args.len() {
            i += 1;
            out.push(b' ');
            out.extend_from_slice(&quote_with_style(args[i], QuotingStyle::Shell, locale));
        }
        i += 1;
    }
    out
}

fn read_stdin_dir_entry(
    sys: &mut dyn Sys,
    base: &[u8],
    ignore_case: bool,
    no_dereference: bool,
) -> Result<(Vec<u8>, FileStat, Option<Vec<u8>>), i32> {
    let saved_fd = sys.open_dir_readonly(b".");
    let saved_cwd = if saved_fd.is_err() {
        sys.getcwd().ok()
    } else {
        None
    };
    if let Err(e) = sys.fchdir_fd(0) {
        if let Ok(fd) = saved_fd {
            let _ = sys.close_fd(fd);
        }
        return Err(e);
    }
    let rel_path = find_dir_file_pathname(sys, b".", base, ignore_case);
    let entry_name = rel_path.strip_prefix(b"./").unwrap_or(&rel_path).to_vec();
    let st_res = sys.stat(&entry_name, !no_dereference);
    let data_res = match &st_res {
        Ok(s) if (s.mode & 0o170000) == 0o100000 => Some(sys.read_file(&entry_name)),
        _ => None,
    };
    if let Ok(fd) = saved_fd {
        let _ = sys.fchdir_fd(fd);
        let _ = sys.close_fd(fd);
    } else if let Some(ref cwd) = saved_cwd {
        let _ = sys.chdir(cwd);
    }
    let st = st_res?;
    let data = match data_res {
        Some(Ok(d)) => Some(d),
        Some(Err(e)) => return Err(e),
        None => None,
    };
    Ok((entry_name, st, data))
}

fn compare_top_pair(
    sys: &mut dyn Sys,
    prog: &[u8],
    raw_p1: &[u8],
    raw_p2: &[u8],
    labels: &[Vec<u8>],
    cfg: &DiffConfig,
    out: &mut Vec<u8>,
) -> u8 {
    if raw_p1 == b"-" && raw_p2 == b"-" {
        return 0;
    }

    let mut p1_buf = raw_p1.to_vec();
    let mut p2_buf = raw_p2.to_vec();
    let mut preloaded_d1: Option<Vec<u8>> = None;
    let mut preloaded_d2: Option<Vec<u8>> = None;

    let mut st1 = if raw_p1 == b"-" {
        sys.fstat_fd(0).ok().map(Ok)
    } else {
        Some(sys.stat(raw_p1, !cfg.no_dereference))
    };
    let mut st2 = if raw_p2 == b"-" {
        sys.fstat_fd(0).ok().map(Ok)
    } else {
        Some(sys.stat(raw_p2, !cfg.no_dereference))
    };

    let is_dir1 = matches!(st1, Some(Ok(s)) if (s.mode & 0o170000) == 0o040000);
    let is_dir2 = matches!(st2, Some(Ok(s)) if (s.mode & 0o170000) == 0o040000);

    if !cfg.no_directory && is_dir1 != is_dir2 {
        if is_dir1 {
            if raw_p2 == b"-" {
                let _ = emit_diff_fatal(sys, prog, b"cannot compare '-' to a directory");
                return 2;
            }
            if raw_p1 == b"-" {
                match read_stdin_dir_entry(
                    sys,
                    last_path_component(raw_p2),
                    cfg.ignore_file_name_case,
                    cfg.no_dereference,
                ) {
                    Ok((entry_name, st, data_opt)) => {
                        p1_buf = join_dir_entry(b"-", &entry_name);
                        st1 = Some(Ok(st));
                        preloaded_d1 = data_opt;
                    }
                    Err(e) => {
                        p1_buf = join_dir_entry(b"-", last_path_component(raw_p2));
                        st1 = Some(Err(e));
                    }
                }
            } else {
                p1_buf = find_dir_file_pathname(
                    sys,
                    raw_p1,
                    last_path_component(raw_p2),
                    cfg.ignore_file_name_case,
                );
                st1 = Some(sys.stat(&p1_buf, !cfg.no_dereference));
            }
        } else {
            if raw_p1 == b"-" {
                let _ = emit_diff_fatal(sys, prog, b"cannot compare '-' to a directory");
                return 2;
            }
            if raw_p2 == b"-" {
                match read_stdin_dir_entry(
                    sys,
                    last_path_component(raw_p1),
                    cfg.ignore_file_name_case,
                    cfg.no_dereference,
                ) {
                    Ok((entry_name, st, data_opt)) => {
                        p2_buf = join_dir_entry(b"-", &entry_name);
                        st2 = Some(Ok(st));
                        preloaded_d2 = data_opt;
                    }
                    Err(e) => {
                        p2_buf = join_dir_entry(b"-", last_path_component(raw_p1));
                        st2 = Some(Err(e));
                    }
                }
            } else {
                p2_buf = find_dir_file_pathname(
                    sys,
                    raw_p2,
                    last_path_component(raw_p1),
                    cfg.ignore_file_name_case,
                );
                st2 = Some(sys.stat(&p2_buf, !cfg.no_dereference));
            }
        }
    }

    let p1 = p1_buf.as_slice();
    let p2 = p2_buf.as_slice();

    let miss1 = matches!(st1, Some(Err(e)) if e == 2 || e == 20)
        && !matches!(st2, Some(Err(e)) if e == 2 || e == 20);
    let miss2 = matches!(st2, Some(Err(e)) if e == 2 || e == 20)
        && !matches!(st1, Some(Err(e)) if e == 2 || e == 20);
    let treat_miss1 = miss1 && (cfg.new_file || cfg.unidirectional_new_file);
    let treat_miss2 = miss2 && cfg.new_file;

    if !treat_miss1 {
        if let Some(Err(e)) = st1 {
            emit_path_errno(sys, prog, p1, e);
            return 2;
        }
    }
    if !treat_miss2 {
        if let Some(Err(e)) = st2 {
            emit_path_errno(sys, prog, p2, e);
            return 2;
        }
    }

    let s1_ok = st1.and_then(|r| r.ok());
    let s2_ok = st2.and_then(|r| r.ok());
    let d1_is_dir = s1_ok.is_some_and(|s| (s.mode & 0o170000) == 0o040000);
    let d2_is_dir = s2_ok.is_some_and(|s| (s.mode & 0o170000) == 0o040000);

    if (d1_is_dir && d2_is_dir)
        || (cfg.recursive && ((d1_is_dir && treat_miss2) || (d2_is_dir && treat_miss1)))
    {
        if cfg.fmt == DiffFormat::Ifdef {
            let _ = emit_diff_fatal(sys, prog, b"-D option not supported with directories");
            return 2;
        }
        let mut status = 0u8;
        compare_dirs(
            sys,
            prog,
            p1,
            p2,
            d1_is_dir,
            d2_is_dir,
            true,
            cfg,
            &mut status,
            out,
        );
        return status;
    }

    if let (Some(s1), Some(s2)) = (s1_ok, s2_ok) {
        let lnk1 = (s1.mode & 0o170000) == 0o120000;
        let lnk2 = (s2.mode & 0o170000) == 0o120000;
        if lnk1 != lnk2 {
            let la = labels.first().map_or(p1, |v| v.as_slice());
            let lb = labels.get(1).map_or(p2, |v| v.as_slice());
            out.extend_from_slice(b"File ");
            out.extend_from_slice(la);
            out.extend_from_slice(b" is a ");
            out.extend_from_slice(file_type_label(s1.mode));
            out.extend_from_slice(b" while file ");
            out.extend_from_slice(lb);
            out.extend_from_slice(b" is a ");
            out.extend_from_slice(file_type_label(s2.mode));
            out.push(b'\n');
            return 1;
        }
        if lnk1 && lnk2 {
            let t1 = match sys.readlink(p1) {
                Ok(t) => t,
                Err(e) => {
                    emit_path_errno(sys, prog, p1, e);
                    return 2;
                }
            };
            let t2 = match sys.readlink(p2) {
                Ok(t) => t,
                Err(e) => {
                    emit_path_errno(sys, prog, p2, e);
                    return 2;
                }
            };
            if t1 == t2 {
                if cfg.report_identical {
                    let la = labels.first().map_or(p1, |v| v.as_slice());
                    let lb = labels.get(1).map_or(p2, |v| v.as_slice());
                    out.extend_from_slice(b"Files ");
                    out.extend_from_slice(la);
                    out.extend_from_slice(b" and ");
                    out.extend_from_slice(lb);
                    out.extend_from_slice(b" are identical\n");
                }
                return 0;
            }
            let loc = current_locale(sys);
            out.extend_from_slice(b"Symbolic links ");
            out.extend_from_slice(&quote_locale(p1, loc));
            out.extend_from_slice(b" -> ");
            out.extend_from_slice(&quote_locale(&t1, loc));
            out.extend_from_slice(b" and ");
            out.extend_from_slice(&quote_locale(p2, loc));
            out.extend_from_slice(b" -> ");
            out.extend_from_slice(&quote_locale(&t2, loc));
            out.extend_from_slice(b" differ\n");
            return 1;
        }
    }

    let d1 = if treat_miss1 {
        Vec::new()
    } else if let Some(d) = preloaded_d1 {
        d
    } else if p1 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p1) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, prog, p1, e);
                return 2;
            }
        }
    };
    let d2 = if treat_miss2 {
        Vec::new()
    } else if let Some(d) = preloaded_d2 {
        d
    } else if p2 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p2) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, prog, p2, e);
                return 2;
            }
        }
    };

    if cfg.brief
        && cfg.binary
        && !cfg.opts.ignore_case
        && !cfg.opts.ignore_blank_lines
        && !cfg.opts.strip_trailing_cr
        && !cfg.opts.ignore_all_space
        && !cfg.opts.ignore_space_change
        && !cfg.opts.ignore_tab_expansion
        && !cfg.opts.ignore_trailing_space
        && cfg.ignore_regexes.is_empty()
        && d1.len() != d2.len()
    {
        let la = labels.first().map_or_else(|| squote_diff(p1, cfg.locale), |v| v.clone());
        let lb = labels.get(1).map_or_else(|| squote_diff(p2, cfg.locale), |v| v.clone());
        out.extend_from_slice(b"Files ");
        out.extend_from_slice(&la);
        out.extend_from_slice(b" and ");
        out.extend_from_slice(&lb);
        out.extend_from_slice(b" differ\n");
        return 1;
    }

    let mt1 = if raw_p1 == b"-" && !is_dir1 {
        sys.clock_realtime_timespec().unwrap_or((0, 0))
    } else {
        s1_ok.map_or((0, 0), |s| (s.mtime_sec, s.mtime_nsec))
    };
    let mt2 = if raw_p2 == b"-" && !is_dir2 {
        sys.clock_realtime_timespec().unwrap_or((0, 0))
    } else {
        s2_ok.map_or((0, 0), |s| (s.mtime_sec, s.mtime_nsec))
    };
    let la = labels.first().map_or(p1, |v| v.as_slice());
    let lb = labels.get(1).map_or(p2, |v| v.as_slice());
    let mta_opt = if !labels.is_empty() { None } else { Some(mt1) };
    let mtb_opt = if labels.len() >= 2 { None } else { Some(mt2) };
    let (st, mut file_out) = diff_file_pair(&d1, &d2, la, lb, mta_opt, mtb_opt, cfg, None);
    if cfg.paginate && !file_out.is_empty() {
        let mut hdr = b"diff ".to_vec();
        hdr.extend_from_slice(p1);
        hdr.push(b' ');
        hdr.extend_from_slice(p2);
        file_out = paginate_with_pr(sys, &hdr, &file_out);
    }
    out.extend_from_slice(&file_out);
    if st == 0 && cfg.report_identical {
        out.extend_from_slice(b"Files ");
        out.extend_from_slice(la);
        out.extend_from_slice(b" and ");
        out.extend_from_slice(lb);
        out.extend_from_slice(b" are identical\n");
    }
    st
}

#[allow(clippy::too_many_arguments)]
fn compare_dirs(
    sys: &mut dyn Sys,
    prog: &[u8],
    d1: &[u8],
    d2: &[u8],
    d1_exists: bool,
    d2_exists: bool,
    toplevel: bool,
    cfg: &DiffConfig,
    status: &mut u8,
    out: &mut Vec<u8>,
) {
    let read_filtered = |dir: &[u8], exists: bool| -> Vec<Vec<u8>> {
        if !exists {
            return Vec::new();
        }
        let mut names: Vec<Vec<u8>> = sys
            .read_dir(dir)
            .unwrap_or_default()
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| {
                if n.as_slice() == b"." || n.as_slice() == b".." {
                    return false;
                }
                if toplevel {
                    if let Some(ref sf) = cfg.starting_file {
                        if compare_entry_names(n, sf, cfg.ignore_file_name_case) == Ordering::Less {
                            return false;
                        }
                    }
                }
                !is_excluded_name(n, &cfg.excludes)
            })
            .collect();
        names.sort_by(|a, b| {
            let o = compare_entry_names(a, b, cfg.ignore_file_name_case);
            if o == Ordering::Equal { a.cmp(b) } else { o }
        });
        names
    };

    let mut n1 = read_filtered(d1, d1_exists);
    let mut n2 = read_filtered(d2, d2_exists);

    let mut i = 0usize;
    let mut j = 0usize;
    while i < n1.len() || j < n2.len() {
        let mut ord = match (n1.get(i), n2.get(j)) {
            (Some(a), Some(b)) => compare_entry_names(a, b, cfg.ignore_file_name_case),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        if ord == Ordering::Equal && cfg.ignore_file_name_case {
            let raw_ord = n1[i].cmp(&n2[j]);
            if raw_ord != Ordering::Equal {
                let (lesser, lesser_idx, greater_name) = if raw_ord == Ordering::Less {
                    (&mut n1, i, n2[j].clone())
                } else {
                    (&mut n2, j, n1[i].clone())
                };
                for k in (lesser_idx + 1)..lesser.len() {
                    if compare_entry_names(&lesser[k], &greater_name, true) != Ordering::Equal {
                        break;
                    }
                    let c = lesser[k].cmp(&greater_name);
                    if c == Ordering::Equal {
                        let matched = lesser.remove(k);
                        lesser.insert(lesser_idx, matched);
                        break;
                    }
                    if c == Ordering::Greater {
                        break;
                    }
                }
            }
            ord = Ordering::Equal;
        }

        match ord {
            Ordering::Less => {
                let name = n1[i].clone();
                let p1 = join_dir_entry(d1, &name);
                let p2 = join_dir_entry(d2, &name);
                if cfg.new_file {
                    if let Ok(s1) = sys.stat(&p1, !cfg.no_dereference) {
                        if (s1.mode & 0o170000) == 0o040000 {
                            if cfg.recursive {
                                compare_dirs(sys, prog, &p1, &p2, true, false, false, cfg, status, out);
                            } else {
                                out.extend_from_slice(b"Only in ");
                                out.extend_from_slice(&squote_diff(d1, cfg.locale));
                                out.extend_from_slice(b": ");
                                out.extend_from_slice(&squote_diff(&name, cfg.locale));
                                out.push(b'\n');
                                *status = diff_merge_status(*status, 1);
                            }
                        } else if let Ok(data) = sys.read_file(&p1) {
                            let mt = (s1.mtime_sec, s1.mtime_nsec);
                            let (st, diff_out) = diff_file_pair(
                                &data,
                                b"",
                                &p1,
                                &p2,
                                Some(mt),
                                Some((0, 0)),
                                cfg,
                                Some((p1.as_slice(), p2.as_slice())),
                            );
                            *status = diff_merge_status(*status, st);
                            out.extend_from_slice(&diff_out);
                        }
                    }
                } else {
                    out.extend_from_slice(b"Only in ");
                    out.extend_from_slice(&squote_diff(d1, cfg.locale));
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(&squote_diff(&name, cfg.locale));
                    out.push(b'\n');
                    *status = diff_merge_status(*status, 1);
                }
                i += 1;
            }
            Ordering::Greater => {
                let name = n2[j].clone();
                let p1 = join_dir_entry(d1, &name);
                let p2 = join_dir_entry(d2, &name);
                if cfg.new_file || cfg.unidirectional_new_file {
                    if let Ok(s2) = sys.stat(&p2, !cfg.no_dereference) {
                        if (s2.mode & 0o170000) == 0o040000 {
                            if cfg.recursive {
                                compare_dirs(sys, prog, &p1, &p2, false, true, false, cfg, status, out);
                            } else {
                                out.extend_from_slice(b"Only in ");
                                out.extend_from_slice(&squote_diff(d2, cfg.locale));
                                out.extend_from_slice(b": ");
                                out.extend_from_slice(&squote_diff(&name, cfg.locale));
                                out.push(b'\n');
                                *status = diff_merge_status(*status, 1);
                            }
                        } else if let Ok(data) = sys.read_file(&p2) {
                            let mt = (s2.mtime_sec, s2.mtime_nsec);
                            let (st, diff_out) = diff_file_pair(
                                b"",
                                &data,
                                &p1,
                                &p2,
                                Some((0, 0)),
                                Some(mt),
                                cfg,
                                Some((p1.as_slice(), p2.as_slice())),
                            );
                            *status = diff_merge_status(*status, st);
                            out.extend_from_slice(&diff_out);
                        }
                    }
                } else {
                    out.extend_from_slice(b"Only in ");
                    out.extend_from_slice(&squote_diff(d2, cfg.locale));
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(&squote_diff(&name, cfg.locale));
                    out.push(b'\n');
                    *status = diff_merge_status(*status, 1);
                }
                j += 1;
            }
            Ordering::Equal => {
                let p1 = join_dir_entry(d1, &n1[i]);
                let p2 = join_dir_entry(d2, &n2[j]);
                if let (Ok(s1), Ok(s2)) = (
                    sys.stat(&p1, !cfg.no_dereference),
                    sys.stat(&p2, !cfg.no_dereference),
                ) {
                    let is_d1 = (s1.mode & 0o170000) == 0o040000;
                    let is_d2 = (s2.mode & 0o170000) == 0o040000;
                    let is_r1 = (s1.mode & 0o170000) == 0o100000;
                    let is_r2 = (s2.mode & 0o170000) == 0o100000;
                    let is_l1 = (s1.mode & 0o170000) == 0o120000;
                    let is_l2 = (s2.mode & 0o170000) == 0o120000;
                    if is_d1 && is_d2 {
                        if cfg.recursive {
                            compare_dirs(sys, prog, &p1, &p2, true, true, false, cfg, status, out);
                        } else {
                            out.extend_from_slice(b"Common subdirectories: ");
                            out.extend_from_slice(&squote_diff(&p1, cfg.locale));
                            out.extend_from_slice(b" and ");
                            out.extend_from_slice(&squote_diff(&p2, cfg.locale));
                            out.push(b'\n');
                        }
                    } else if is_l1 && is_l2 {
                        if let (Ok(t1), Ok(t2)) = (sys.readlink(&p1), sys.readlink(&p2)) {
                            if t1 != t2 {
                                let loc = cfg.locale;
                                out.extend_from_slice(b"Symbolic links ");
                                out.extend_from_slice(&quote_locale(&p1, loc));
                                out.extend_from_slice(b" -> ");
                                out.extend_from_slice(&quote_locale(&t1, loc));
                                out.extend_from_slice(b" and ");
                                out.extend_from_slice(&quote_locale(&p2, loc));
                                out.extend_from_slice(b" -> ");
                                out.extend_from_slice(&quote_locale(&t2, loc));
                                out.extend_from_slice(b" differ\n");
                                *status = diff_merge_status(*status, 1);
                            } else if cfg.report_identical {
                                out.extend_from_slice(b"Files ");
                                out.extend_from_slice(&squote_diff(&p1, cfg.locale));
                                out.extend_from_slice(b" and ");
                                out.extend_from_slice(&squote_diff(&p2, cfg.locale));
                                out.extend_from_slice(b" are identical\n");
                            }
                        }
                    } else if is_r1 && is_r2 {
                        if let (Ok(data1), Ok(data2)) = (sys.read_file(&p1), sys.read_file(&p2)) {
                            let (st, diff_out) = diff_file_pair(
                                &data1,
                                &data2,
                                &p1,
                                &p2,
                                Some((s1.mtime_sec, s1.mtime_nsec)),
                                Some((s2.mtime_sec, s2.mtime_nsec)),
                                cfg,
                                Some((p1.as_slice(), p2.as_slice())),
                            );
                            *status = diff_merge_status(*status, st);
                            out.extend_from_slice(&diff_out);
                            if st == 0 && cfg.report_identical {
                                out.extend_from_slice(b"Files ");
                                out.extend_from_slice(&squote_diff(&p1, cfg.locale));
                                out.extend_from_slice(b" and ");
                                out.extend_from_slice(&squote_diff(&p2, cfg.locale));
                                out.extend_from_slice(b" are identical\n");
                            }
                        }
                    } else {
                        out.extend_from_slice(b"File ");
                        out.extend_from_slice(&squote_diff(&p1, cfg.locale));
                        out.extend_from_slice(b" is a ");
                        out.extend_from_slice(file_type_label(s1.mode));
                        out.extend_from_slice(b" while file ");
                        out.extend_from_slice(&squote_diff(&p2, cfg.locale));
                        out.extend_from_slice(b" is a ");
                        out.extend_from_slice(file_type_label(s2.mode));
                        out.push(b'\n');
                        *status = diff_merge_status(*status, 1);
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }
}

fn emit_ed_dot_lines(out: &mut Vec<u8>, lines: &[&[u8]]) -> bool {
    let mut leading_dot = false;
    for l in lines {
        if l.starts_with(b".") {
            leading_dot = true;
            out.push(b'.');
        }
        out.extend_from_slice(l);
        out.push(b'\n');
    }
    leading_dot
}

fn emit_ed_undot(out: &mut Vec<u8>, leading_dot: bool, start: usize, num: usize) {
    out.extend_from_slice(b".\n");
    if leading_dot {
        if num == 1 {
            out.extend_from_slice(format!("{start}s/^\\.//\n").as_bytes());
        } else {
            out.extend_from_slice(format!("{start},{}s/^\\.//\n", start + num - 1).as_bytes());
        }
    }
}

pub fn run_diff3(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_DIFF_PROG: i32 = 256;
    const OPT_STRIP_CR: i32 = 257;
    const SPECS: [OptSpec<'static>; 14] = [
        OptSpec { long: "show-all", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
        OptSpec { long: "ed", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "show-overlap", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
        OptSpec { long: "easy-only", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
        OptSpec { long: "overlap-only", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
        OptSpec { long: "", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
        OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "merge", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
        OptSpec { long: "text", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "initial-tab", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
        OptSpec { long: "label", short: Some(b'L'), arg_kind: OptArgKind::Required, val: b'L' as i32 },
        OptSpec { long: "diff-program", short: None, arg_kind: OptArgKind::Required, val: OPT_DIFF_PROG },
        OptSpec { long: "strip-trailing-cr", short: None, arg_kind: OptArgKind::None, val: OPT_STRIP_CR },
        OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    ];
    let loc = current_locale(sys);
    let mut merge = false;
    let mut incompat: u32 = 0;
    let mut show_2nd = false;
    let mut flagging = false;
    let mut simple_only = false;
    let mut overlap_only = false;
    let mut append_wq = false;
    let mut initial_tab = false;
    let mut strip_trailing_cr = false;
    let mut diff_program: Option<Vec<u8>> = None;
    let mut labels: Vec<Vec<u8>> = Vec::new();

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        loc,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_diffutils_getopt_err(sys, program_name, &err.stderr);
            return 2;
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, .. } if val == b'm' as i32 => merge = true,
            OptEvent::Option { val, .. } if val == b'e' as i32 => incompat |= 1 << 0,
            OptEvent::Option { val, .. } if val == b'A' as i32 => {
                show_2nd = true;
                flagging = true;
                incompat |= 1 << 1;
            }
            OptEvent::Option { val, .. } if val == b'E' as i32 => {
                flagging = true;
                incompat |= 1 << 2;
            }
            OptEvent::Option { val, .. } if val == b'3' as i32 => {
                simple_only = true;
                incompat |= 1 << 3;
            }
            OptEvent::Option { val, .. } if val == b'x' as i32 => {
                overlap_only = true;
                incompat |= 1 << 4;
            }
            OptEvent::Option { val, .. } if val == b'X' as i32 => {
                overlap_only = true;
                flagging = true;
                incompat |= 1 << 5;
            }
            OptEvent::Option { val, .. } if val == b'i' as i32 => append_wq = true,
            OptEvent::Option { val, .. } if val == b'T' as i32 => initial_tab = true,
            OptEvent::Option { val: OPT_STRIP_CR, .. } => strip_trailing_cr = true,
            OptEvent::Option { val: OPT_DIFF_PROG, arg: Some(a) } => {
                diff_program = Some(a.to_vec());
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'L' as i32 => {
                if labels.len() >= 3 {
                    return emit_diff_try_help(sys, program_name, b"too many file label options");
                }
                labels.push(a.to_vec());
            }
            OptEvent::Option { val, .. } if val == b'a' as i32 => {}
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                return match write_stdout_checked(sys, program_name, DIFF3_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, DIFF3_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                let mut msg = Vec::new();
                msg.extend_from_slice(b"Usage: ");
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(DIFF3_HELP_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }

    let ed_script = incompat != 0 && !merge;
    if incompat == 0 && merge {
        show_2nd = true;
        flagging = true;
    }
    if (incompat & incompat.wrapping_sub(1)) != 0
        || (append_wq && merge)
        || (!labels.is_empty() && !flagging)
    {
        return emit_diff_try_help(sys, program_name, b"incompatible options");
    }

    let operands = parsed.operands;
    if operands.len() < 3 {
        return emit_missing_operand(sys, program_name);
    }
    if operands.len() > 3 {
        let mut body = b"extra operand ".to_vec();
        body.extend_from_slice(&quote_locale(operands[3], loc));
        return emit_diff_try_help(sys, program_name, &body);
    }

    let diff_prog_name = diff_program.as_deref().unwrap_or(b"diff");
    let mut files = [Vec::new(), Vec::new(), Vec::new()];
    let mut read_stdin_once = false;
    for (idx, &p) in operands.iter().enumerate() {
        files[idx] = if p == b"-" {
            if read_stdin_once {
                return emit_diff_fatal(sys, program_name, b"'-' specified for more than one input file");
            }
            read_stdin_once = true;
            read_stdin_all(sys)
        } else {
            match sys.read_file(p) {
                Ok(d) => d,
                Err(e) => {
                    emit_path_errno(sys, diff_prog_name, p, e);
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": subsidiary program ");
                    msg.extend_from_slice(&quote_locale(diff_prog_name, loc));
                    msg.extend_from_slice(b" failed (exit status 2)\n");
                    emit_stderr(sys, &msg);
                    return 2;
                }
            }
        };
        if strip_trailing_cr {
            files[idx] = strip_cr_before_lf(&files[idx]);
        }
    }

    let (m_lines, m_nl) = split_lines_no_eol(&files[0]);
    let (o_lines, o_nl) = split_lines_no_eol(&files[1]);
    let (y_lines, y_nl) = split_lines_no_eol(&files[2]);

    // Compare O -> M and O -> Y
    let om_ops = diff_by(&o_lines, &m_lines, |a, b| a == b);
    let oy_ops = diff_by(&o_lines, &y_lines, |a, b| a == b);
    let om_hunks = diff_change_hunks(&om_ops);
    let oy_hunks = diff_change_hunks(&oy_ops);

    let o_len = o_lines.len();
    struct Span3 {
        o0: usize,
        o1: usize,
        m0: usize,
        m1: usize,
        y0: usize,
        y1: usize,
        om_changed: bool,
        oy_changed: bool,
    }

    let mut om_after: Vec<usize> = alloc::vec![0; o_len + 1];
    let mut oy_after: Vec<usize> = alloc::vec![0; o_len + 1];
    {
        let mut cur_o = 0usize;
        let mut cur_m = 0usize;
        for op in &om_ops {
            match *op {
                DiffOp::Equal(i, j) => {
                    while cur_o <= i {
                        om_after[cur_o] = cur_m;
                        cur_o += 1;
                    }
                    cur_m = j + 1;
                    om_after[cur_o] = cur_m;
                }
                DiffOp::Delete(i) => {
                    while cur_o <= i {
                        om_after[cur_o] = cur_m;
                        cur_o += 1;
                    }
                }
                DiffOp::Insert(j) => cur_m = j + 1,
            }
        }
        while cur_o <= o_len {
            om_after[cur_o] = m_lines.len();
            cur_o += 1;
        }
    }
    {
        let mut cur_o = 0usize;
        let mut cur_y = 0usize;
        for op in &oy_ops {
            match *op {
                DiffOp::Equal(i, j) => {
                    while cur_o <= i {
                        oy_after[cur_o] = cur_y;
                        cur_o += 1;
                    }
                    cur_y = j + 1;
                    oy_after[cur_o] = cur_y;
                }
                DiffOp::Delete(i) => {
                    while cur_o <= i {
                        oy_after[cur_o] = cur_y;
                        cur_o += 1;
                    }
                }
                DiffOp::Insert(j) => cur_y = j + 1,
            }
        }
        while cur_o <= o_len {
            oy_after[cur_o] = y_lines.len();
            cur_o += 1;
        }
    }

    let mut spans = Vec::new();
    let mut pos = 0usize;
    let mut m_pos = 0usize;
    let mut y_pos = 0usize;

    let mut regions: Vec<(usize, usize, bool, bool)> = Vec::new();
    let mut all_ev: Vec<(usize, usize, bool)> = Vec::new();
    for h in &om_hunks {
        all_ev.push((h.a_start, h.a_start + h.a_len, true));
    }
    for h in &oy_hunks {
        all_ev.push((h.a_start, h.a_start + h.a_len, false));
    }
    all_ev.sort();
    for (s, e, is_m) in all_ev {
        if let Some(last) = regions.last_mut() {
            if s < last.1 || (s == last.1 && s == e && last.0 == last.1) {
                last.1 = last.1.max(e);
                if is_m {
                    last.2 = true;
                } else {
                    last.3 = true;
                }
                continue;
            }
        }
        regions.push((s, e, is_m, !is_m));
    }

    for (o0, o1, ch_m, ch_y) in regions {
        if o0 > pos {
            let delta = o0 - pos;
            spans.push(Span3 {
                o0: pos,
                o1: o0,
                m0: m_pos,
                m1: m_pos + delta,
                y0: y_pos,
                y1: y_pos + delta,
                om_changed: false,
                oy_changed: false,
            });
            m_pos += delta;
            y_pos += delta;
        }
        let m1 = if o1 == o0 {
            om_hunks
                .iter()
                .find(|h| h.a_start == o0 && h.a_len == 0)
                .map_or(m_pos, |h| h.b_start + h.b_len)
        } else {
            om_after[o1]
        };
        let y1 = if o1 == o0 {
            oy_hunks
                .iter()
                .find(|h| h.a_start == o0 && h.a_len == 0)
                .map_or(y_pos, |h| h.b_start + h.b_len)
        } else {
            oy_after[o1]
        };
        spans.push(Span3 {
            o0,
            o1,
            m0: m_pos,
            m1,
            y0: y_pos,
            y1,
            om_changed: ch_m,
            oy_changed: ch_y,
        });
        pos = o1;
        m_pos = m1;
        y_pos = y1;
    }
    if pos < o_len {
        let delta = o_len - pos;
        spans.push(Span3 {
            o0: pos,
            o1: o_len,
            m0: m_pos,
            m1: m_pos + delta,
            y0: y_pos,
            y1: y_pos + delta,
            om_changed: false,
            oy_changed: false,
        });
    }

    let lbl_m = labels.first().map_or(operands[0], |v| v.as_slice());
    let lbl_o = labels.get(1).map_or(operands[1], |v| v.as_slice());
    let lbl_y = labels.get(2).map_or(operands[2], |v| v.as_slice());

    let mut out = Vec::new();
    let mut conflicts = false;

    if merge {
        for sp in &spans {
            if !sp.om_changed && !sp.oy_changed {
                for (k, l) in m_lines[sp.m0..sp.m1].iter().enumerate() {
                    out.extend_from_slice(l);
                    if sp.m0 + k + 1 < m_lines.len() || m_nl {
                        out.push(b'\n');
                    }
                }
            } else if sp.om_changed && !sp.oy_changed {
                for (k, l) in m_lines[sp.m0..sp.m1].iter().enumerate() {
                    out.extend_from_slice(l);
                    if sp.m0 + k + 1 < m_lines.len() || m_nl {
                        out.push(b'\n');
                    }
                }
            } else if !sp.om_changed && sp.oy_changed {
                if overlap_only {
                    for (k, l) in m_lines[sp.m0..sp.m1].iter().enumerate() {
                        out.extend_from_slice(l);
                        if sp.m0 + k + 1 < m_lines.len() || m_nl {
                            out.push(b'\n');
                        }
                    }
                } else {
                    for (k, l) in y_lines[sp.y0..sp.y1].iter().enumerate() {
                        out.extend_from_slice(l);
                        if sp.y0 + k + 1 < y_lines.len() || y_nl {
                            out.push(b'\n');
                        }
                    }
                }
            } else if m_lines[sp.m0..sp.m1] == y_lines[sp.y0..sp.y1] {
                if !show_2nd {
                    for (k, l) in m_lines[sp.m0..sp.m1].iter().enumerate() {
                        out.extend_from_slice(l);
                        if sp.m0 + k + 1 < m_lines.len() || m_nl {
                            out.push(b'\n');
                        }
                    }
                } else {
                    conflicts = true;
                    out.extend_from_slice(b"<<<<<<< ");
                    out.extend_from_slice(lbl_o);
                    out.push(b'\n');
                    for l in &o_lines[sp.o0..sp.o1] {
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b"=======\n");
                    for l in &y_lines[sp.y0..sp.y1] {
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b">>>>>>> ");
                    out.extend_from_slice(lbl_y);
                    out.push(b'\n');
                }
            } else if simple_only {
                for (k, l) in m_lines[sp.m0..sp.m1].iter().enumerate() {
                    out.extend_from_slice(l);
                    if sp.m0 + k + 1 < m_lines.len() || m_nl {
                        out.push(b'\n');
                    }
                }
            } else if flagging {
                conflicts = true;
                out.extend_from_slice(b"<<<<<<< ");
                out.extend_from_slice(lbl_m);
                out.push(b'\n');
                for l in &m_lines[sp.m0..sp.m1] {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                }
                if show_2nd {
                    out.extend_from_slice(b"||||||| ");
                    out.extend_from_slice(lbl_o);
                    out.push(b'\n');
                    for l in &o_lines[sp.o0..sp.o1] {
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                }
                out.extend_from_slice(b"=======\n");
                for l in &y_lines[sp.y0..sp.y1] {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                }
                out.extend_from_slice(b">>>>>>> ");
                out.extend_from_slice(lbl_y);
                out.push(b'\n');
            } else {
                for (k, l) in y_lines[sp.y0..sp.y1].iter().enumerate() {
                    out.extend_from_slice(l);
                    if sp.y0 + k + 1 < y_lines.len() || y_nl {
                        out.push(b'\n');
                    }
                }
            }
        }
    } else if ed_script {
        for sp in spans.iter().rev() {
            if !sp.om_changed && !sp.oy_changed {
                continue;
            }
            if sp.om_changed && !sp.oy_changed {
                continue;
            }
            if !sp.om_changed && sp.oy_changed {
                if overlap_only {
                    continue;
                }
                let mlen = sp.m1 - sp.m0;
                let ylen = sp.y1 - sp.y0;
                if ylen == 0 && mlen > 0 {
                    out.extend_from_slice(&format_normal_range(sp.m0, mlen));
                    out.extend_from_slice(b"d\n");
                } else {
                    if mlen == 0 {
                        out.extend_from_slice(format!("{}a\n", sp.m0).as_bytes());
                    } else {
                        out.extend_from_slice(&format_normal_range(sp.m0, mlen));
                        out.extend_from_slice(b"c\n");
                    }
                    let ld = emit_ed_dot_lines(&mut out, &y_lines[sp.y0..sp.y1]);
                    emit_ed_undot(&mut out, ld, sp.m0 + 1, ylen);
                }
            } else if m_lines[sp.m0..sp.m1] == y_lines[sp.y0..sp.y1] {
                if !show_2nd {
                    continue;
                }
                conflicts = true;
                let high0 = sp.m1;
                let low0 = sp.m0 + 1;
                out.extend_from_slice(format!("{high0}a\n=======\n").as_bytes());
                let ld1 = emit_ed_dot_lines(&mut out, &y_lines[sp.y0..sp.y1]);
                out.extend_from_slice(b">>>>>>> ");
                out.extend_from_slice(lbl_y);
                out.push(b'\n');
                emit_ed_undot(&mut out, ld1, high0 + 2, (sp.o1 - sp.o0) + (sp.y1 - sp.y0) + 1);

                out.extend_from_slice(format!("{}a\n<<<<<<< ", low0 - 1).as_bytes());
                out.extend_from_slice(lbl_o);
                out.push(b'\n');
                let ld2 = emit_ed_dot_lines(&mut out, &o_lines[sp.o0..sp.o1]);
                emit_ed_undot(&mut out, ld2, low0 + 1, sp.o1 - sp.o0);
            } else {
                if simple_only {
                    continue;
                }
                if flagging {
                    conflicts = true;
                    let high0 = sp.m1;
                    let low0 = sp.m0 + 1;
                    out.extend_from_slice(format!("{high0}a\n").as_bytes());
                    let mut ld1 = false;
                    if show_2nd {
                        out.extend_from_slice(b"||||||| ");
                        out.extend_from_slice(lbl_o);
                        out.push(b'\n');
                        ld1 = emit_ed_dot_lines(&mut out, &o_lines[sp.o0..sp.o1]);
                    }
                    out.extend_from_slice(b"=======\n");
                    ld1 |= emit_ed_dot_lines(&mut out, &y_lines[sp.y0..sp.y1]);
                    out.extend_from_slice(b">>>>>>> ");
                    out.extend_from_slice(lbl_y);
                    out.push(b'\n');
                    emit_ed_undot(&mut out, ld1, high0 + 2, (sp.o1 - sp.o0) + (sp.y1 - sp.y0) + 1);

                    out.extend_from_slice(format!("{}a\n<<<<<<< ", low0 - 1).as_bytes());
                    out.extend_from_slice(lbl_m);
                    out.push(b'\n');
                    emit_ed_undot(&mut out, false, low0 + 1, sp.o1 - sp.o0);
                } else {
                    let mlen = sp.m1 - sp.m0;
                    let ylen = sp.y1 - sp.y0;
                    if ylen == 0 && mlen > 0 {
                        out.extend_from_slice(&format_normal_range(sp.m0, mlen));
                        out.extend_from_slice(b"d\n");
                    } else {
                        if mlen == 0 {
                            out.extend_from_slice(format!("{}a\n", sp.m0).as_bytes());
                        } else {
                            out.extend_from_slice(&format_normal_range(sp.m0, mlen));
                            out.extend_from_slice(b"c\n");
                        }
                        let ld = emit_ed_dot_lines(&mut out, &y_lines[sp.y0..sp.y1]);
                        emit_ed_undot(&mut out, ld, sp.m0 + 1, ylen);
                    }
                }
            }
        }
        if append_wq {
            out.extend_from_slice(b"w\nq\n");
        }
    } else {
        let line_prefix: &[u8] = if initial_tab { b"\t" } else { b"  " };
        let fmt_seg = |s: usize, e: usize, cmd_ch: u8| -> Vec<u8> {
            let len = e - s;
            if len == 0 {
                format!("{s}a").into_bytes()
            } else if len == 1 {
                format!("{}{}", s + 1, cmd_ch as char).into_bytes()
            } else {
                format!("{},{}{}", s + 1, e, cmd_ch as char).into_bytes()
            }
        };
        for sp in &spans {
            if !sp.om_changed && !sp.oy_changed {
                continue;
            }
            let same_my = m_lines[sp.m0..sp.m1] == y_lines[sp.y0..sp.y1];
            let hdr = if sp.om_changed && !sp.oy_changed {
                b"====1\n".as_slice()
            } else if !sp.om_changed && sp.oy_changed {
                b"====3\n".as_slice()
            } else if same_my {
                b"====2\n".as_slice()
            } else {
                b"====\n".as_slice()
            };
            out.extend_from_slice(hdr);
            let emit_block = |out: &mut Vec<u8>, tag: &[u8], lines: &[&[u8]], has_nl: bool, s: usize, e: usize, with_lines: bool| {
                let c = if e == s { b'a' } else { b'c' };
                out.extend_from_slice(tag);
                out.extend_from_slice(&fmt_seg(s, e, c));
                out.push(b'\n');
                if with_lines {
                    for (k, l) in lines[s..e].iter().enumerate() {
                        out.extend_from_slice(line_prefix);
                        out.extend_from_slice(l);
                        if s + k + 1 < lines.len() || has_nl {
                            out.push(b'\n');
                        } else {
                            out.extend_from_slice(b"\n\\ No newline at end of file\n");
                        }
                    }
                }
            };
            if sp.om_changed && !sp.oy_changed {
                emit_block(&mut out, b"1:", &m_lines, m_nl, sp.m0, sp.m1, true);
                emit_block(&mut out, b"2:", &o_lines, o_nl, sp.o0, sp.o1, false);
                emit_block(&mut out, b"3:", &y_lines, y_nl, sp.y0, sp.y1, true);
            } else if !sp.om_changed && sp.oy_changed {
                emit_block(&mut out, b"1:", &m_lines, m_nl, sp.m0, sp.m1, false);
                emit_block(&mut out, b"2:", &o_lines, o_nl, sp.o0, sp.o1, true);
                emit_block(&mut out, b"3:", &y_lines, y_nl, sp.y0, sp.y1, true);
            } else if same_my {
                emit_block(&mut out, b"1:", &m_lines, m_nl, sp.m0, sp.m1, false);
                emit_block(&mut out, b"3:", &y_lines, y_nl, sp.y0, sp.y1, true);
                emit_block(&mut out, b"2:", &o_lines, o_nl, sp.o0, sp.o1, true);
            } else {
                emit_block(&mut out, b"1:", &m_lines, m_nl, sp.m0, sp.m1, true);
                emit_block(&mut out, b"2:", &o_lines, o_nl, sp.o0, sp.o1, true);
                emit_block(&mut out, b"3:", &y_lines, y_nl, sp.y0, sp.y1, true);
            }
        }
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    let code = if conflicts { 1 } else { 0 };
    finish_stdout(sys, program_name, code, 2)
}

pub fn run_sdiff(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_DIFF_PROG: i32 = 256;
    const OPT_STRIP_CR: i32 = 257;
    const OPT_TABSIZE: i32 = 258;
    const SPECS: [OptSpec<'static>; 19] = [
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "ignore-case", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "ignore-tab-expansion", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
        OptSpec { long: "ignore-trailing-space", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
        OptSpec { long: "ignore-space-change", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "ignore-all-space", short: Some(b'W'), arg_kind: OptArgKind::None, val: b'W' as i32 },
        OptSpec { long: "ignore-blank-lines", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
        OptSpec { long: "ignore-matching-lines", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
        OptSpec { long: "text", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
        OptSpec { long: "left-column", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "suppress-common-lines", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "expand-tabs", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
        OptSpec { long: "minimal", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "speed-large-files", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
        OptSpec { long: "diff-program", short: None, arg_kind: OptArgKind::Required, val: OPT_DIFF_PROG },
        OptSpec { long: "strip-trailing-cr", short: None, arg_kind: OptArgKind::None, val: OPT_STRIP_CR },
        OptSpec { long: "tabsize", short: None, arg_kind: OptArgKind::Required, val: OPT_TABSIZE },
        OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    ];
    let loc = current_locale(sys);
    let mut opts = CompareOpts::default();
    let mut width = 130usize;
    let mut tabsize = 8usize;
    let mut expand_tabs = false;
    let mut left_col = false;
    let mut suppress_common = false;
    let mut output_file: Option<Vec<u8>> = None;
    let mut diff_program: Option<Vec<u8>> = None;
    let mut ignore_regexes: Vec<CompiledRegex> = Vec::new();

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        loc,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_diffutils_getopt_err(sys, program_name, &err.stderr);
            return 2;
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, .. } if val == b'i' as i32 => opts.ignore_case = true,
            OptEvent::Option { val, .. } if val == b'E' as i32 => opts.ignore_tab_expansion = true,
            OptEvent::Option { val, .. } if val == b'Z' as i32 => opts.ignore_trailing_space = true,
            OptEvent::Option { val, .. } if val == b'b' as i32 => opts.ignore_space_change = true,
            OptEvent::Option { val, .. } if val == b'W' as i32 => opts.ignore_all_space = true,
            OptEvent::Option { val, .. } if val == b'B' as i32 => opts.ignore_blank_lines = true,
            OptEvent::Option { val, .. } if val == b'a' as i32 => opts.text = true,
            OptEvent::Option { val, .. } if val == b't' as i32 => expand_tabs = true,
            OptEvent::Option { val, .. } if val == b'd' as i32 => {}
            OptEvent::Option { val, .. } if val == b'H' as i32 => {}
            OptEvent::Option { val: OPT_STRIP_CR, .. } => opts.strip_trailing_cr = true,
            OptEvent::Option { val: OPT_DIFF_PROG, arg: Some(a) } => {
                diff_program = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_TABSIZE, arg: Some(a) } => {
                tabsize = match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                    Some(v) if v > 0 && v <= usize::MAX - 3 => v,
                    _ => {
                        let mut body = b"invalid tabsize ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'I' as i32 => {
                match compile_regex(a, RegexSyntax::PosixBasicNewline) {
                    Ok(re) => ignore_regexes.push(re),
                    Err(err_msg) => {
                        let mut body = squote_diff(a, loc);
                        body.extend_from_slice(b": ");
                        body.extend_from_slice(err_msg);
                        return emit_diff_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'o' as i32 => {
                output_file = Some(a.to_vec());
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'w' as i32 => {
                width = match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                    Some(v) if v > 0 => v,
                    _ => {
                        let mut body = b"invalid width ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
            }
            OptEvent::Option { val, .. } if val == b'l' as i32 => left_col = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => suppress_common = true,
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                return match write_stdout_checked(sys, program_name, SDIFF_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, SDIFF_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                let mut msg = Vec::new();
                msg.extend_from_slice(b"Usage: ");
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(SDIFF_HELP_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    if operands.len() < 2 {
        return emit_missing_operand(sys, program_name);
    }
    if operands.len() > 2 {
        let mut body = b"extra operand ".to_vec();
        body.extend_from_slice(&quote_locale(operands[2], loc));
        return emit_diff_try_help(sys, program_name, &body);
    }

    let diff_prog_name = diff_program.as_deref().unwrap_or(b"diff");
    let mut p1_buf = operands[0].to_vec();
    let mut p2_buf = operands[1].to_vec();

    if let Some(ref out_path) = output_file {
        if p1_buf == b"-" || p2_buf == b"-" {
            return emit_diff_fatal(sys, program_name, b"cannot interactively merge standard input");
        }
        let d1_dir = sys.stat(&p1_buf, true).is_ok_and(|s| (s.mode & 0o170000) == 0o040000);
        let d2_dir = sys.stat(&p2_buf, true).is_ok_and(|s| (s.mode & 0o170000) == 0o040000);
        if d1_dir && d2_dir {
            return emit_diff_fatal(sys, program_name, b"both files to be compared are directories");
        }
        if d1_dir {
            p1_buf = join_dir_entry(&p1_buf, last_path_component(&p2_buf));
        } else if d2_dir {
            p2_buf = join_dir_entry(&p2_buf, last_path_component(&p1_buf));
        }
        let d1_raw = match sys.read_file(&p1_buf) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, program_name, &p1_buf, e);
                return 2;
            }
        };
        let d2_raw = match sys.read_file(&p2_buf) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, program_name, &p2_buf, e);
                return 2;
            }
        };
        let d1_owned;
        let d2_owned;
        let (d1, d2): (&[u8], &[u8]) = if opts.strip_trailing_cr {
            d1_owned = strip_cr_before_lf(&d1_raw);
            d2_owned = strip_cr_before_lf(&d2_raw);
            (&d1_owned, &d2_owned)
        } else {
            (&d1_raw, &d2_raw)
        };
        let (alines, a_nl) = split_lines_no_eol(d1);
        let (blines, b_nl) = split_lines_no_eol(d2);
        let anorm: Vec<Vec<u8>> = alines
            .iter()
            .map(|l| normalize_diff_line(l, opts, tabsize, loc))
            .collect();
        let bnorm: Vec<Vec<u8>> = blines
            .iter()
            .map(|l| normalize_diff_line(l, opts, tabsize, loc))
            .collect();
        let ops = diff_by(&anorm, &bnorm, |x, y| x == y);
        let mut hunks = diff_change_hunks(&ops);
        if opts.ignore_blank_lines || !ignore_regexes.is_empty() {
            hunks.retain(|h| {
                let a_skip = (h.a_start..h.a_start + h.a_len).all(|i| {
                    (opts.ignore_blank_lines && alines[i].is_empty())
                        || ignore_regexes.iter().any(|re| re.has_match(alines[i]))
                });
                let b_skip = (h.b_start..h.b_start + h.b_len).all(|j| {
                    (opts.ignore_blank_lines && blines[j].is_empty())
                        || ignore_regexes.iter().any(|re| re.has_match(blines[j]))
                });
                !(a_skip && b_skip)
            });
        }

        let mut merged = Vec::new();
        let mut suppress = suppress_common;
        let stdin_data = read_stdin_all(sys);
        let (cmd_lines, _) = split_lines_no_eol(&stdin_data);
        let mut cmd_idx = 0usize;
        let mut ca = 0usize;
        let mut pal = ColorPalette::default();
        let _ = &mut pal;
        let mut last_ctx = ColorCtx::Reset;
        let mut aborted = false;

        for h in &hunks {
            while ca < h.a_start {
                if !suppress {
                    let b_idx = h.b_start - (h.a_start - ca);
                    let mut line_out = Vec::new();
                    emit_sdiff_side(
                        &mut line_out,
                        Some((alines[ca], ca + 1 < alines.len() || a_nl)),
                        b' ',
                        Some((blines[b_idx], b_idx + 1 < blines.len() || b_nl)),
                        width,
                        tabsize,
                        expand_tabs,
                        left_col,
                        loc,
                        &pal,
                        &mut last_ctx,
                        false,
                    );
                    if let Err(c) = write_stdout_checked(sys, program_name, &line_out, 2) {
                        return c;
                    }
                }
                merged.extend_from_slice(alines[ca]);
                if ca + 1 < alines.len() || a_nl {
                    merged.push(b'\n');
                }
                ca += 1;
            }

            let mut hunk_out = Vec::new();
            let pairs = h.a_len.min(h.b_len);
            for k in 0..pairs {
                let ai = h.a_start + k;
                let bj = h.b_start + k;
                emit_sdiff_side(
                    &mut hunk_out,
                    Some((alines[ai], ai + 1 < alines.len() || a_nl)),
                    b'|',
                    Some((blines[bj], bj + 1 < blines.len() || b_nl)),
                    width,
                    tabsize,
                    expand_tabs,
                    left_col,
                    loc,
                    &pal,
                    &mut last_ctx,
                    false,
                );
            }
            for bj in (h.b_start + pairs)..(h.b_start + h.b_len) {
                emit_sdiff_side(
                    &mut hunk_out,
                    None,
                    b'>',
                    Some((blines[bj], bj + 1 < blines.len() || b_nl)),
                    width,
                    tabsize,
                    expand_tabs,
                    left_col,
                    loc,
                    &pal,
                    &mut last_ctx,
                    false,
                );
            }
            for ai in (h.a_start + pairs)..(h.a_start + h.a_len) {
                emit_sdiff_side(
                    &mut hunk_out,
                    Some((alines[ai], ai + 1 < alines.len() || a_nl)),
                    b'<',
                    None,
                    width,
                    tabsize,
                    expand_tabs,
                    left_col,
                    loc,
                    &pal,
                    &mut last_ctx,
                    false,
                );
            }
            if let Err(c) = write_stdout_checked(sys, program_name, &hunk_out, 2) {
                return c;
            }

            loop {
                let _ = write_stdout_checked(sys, program_name, b"%", 2);
                let Some(raw_cmd) = cmd_lines.get(cmd_idx) else {
                    aborted = true;
                    break;
                };
                cmd_idx += 1;
                let cmd = raw_cmd.trim_ascii();
                match cmd {
                    b"l" | b"1" => {
                        for ai in h.a_start..h.a_start + h.a_len {
                            merged.extend_from_slice(alines[ai]);
                            if ai + 1 < alines.len() || a_nl {
                                merged.push(b'\n');
                            }
                        }
                        break;
                    }
                    b"r" | b"2" => {
                        for bj in h.b_start..h.b_start + h.b_len {
                            merged.extend_from_slice(blines[bj]);
                            if bj + 1 < blines.len() || b_nl {
                                merged.push(b'\n');
                            }
                        }
                        break;
                    }
                    b"s" => {
                        suppress = true;
                    }
                    b"v" => {
                        suppress = false;
                    }
                    b"q" => {
                        aborted = true;
                        break;
                    }
                    b"el" => {
                        for ai in h.a_start..h.a_start + h.a_len {
                            merged.extend_from_slice(alines[ai]);
                            if ai + 1 < alines.len() || a_nl {
                                merged.push(b'\n');
                            }
                        }
                        break;
                    }
                    b"er" => {
                        for bj in h.b_start..h.b_start + h.b_len {
                            merged.extend_from_slice(blines[bj]);
                            if bj + 1 < blines.len() || b_nl {
                                merged.push(b'\n');
                            }
                        }
                        break;
                    }
                    b"eb" | b"e" => {
                        for ai in h.a_start..h.a_start + h.a_len {
                            merged.extend_from_slice(alines[ai]);
                            if ai + 1 < alines.len() || a_nl {
                                merged.push(b'\n');
                            }
                        }
                        for bj in h.b_start..h.b_start + h.b_len {
                            merged.extend_from_slice(blines[bj]);
                            if bj + 1 < blines.len() || b_nl {
                                merged.push(b'\n');
                            }
                        }
                        break;
                    }
                    _ => {}
                }
            }
            if aborted {
                break;
            }
            ca = h.a_start + h.a_len;
        }
        if !aborted {
            while ca < alines.len() {
                if !suppress {
                    let b_idx = blines.len() - (alines.len() - ca);
                    let mut line_out = Vec::new();
                    emit_sdiff_side(
                        &mut line_out,
                        Some((alines[ca], ca + 1 < alines.len() || a_nl)),
                        b' ',
                        Some((blines[b_idx], b_idx + 1 < blines.len() || b_nl)),
                        width,
                        tabsize,
                        expand_tabs,
                        left_col,
                        loc,
                        &pal,
                        &mut last_ctx,
                        false,
                    );
                    if let Err(c) = write_stdout_checked(sys, program_name, &line_out, 2) {
                        return c;
                    }
                }
                merged.extend_from_slice(alines[ca]);
                if ca + 1 < alines.len() || a_nl {
                    merged.push(b'\n');
                }
                ca += 1;
            }
        }
        match sys.open_truncate_target(out_path, false) {
            Ok(fd) => {
                let _ = sys.ftruncate_fd(fd, 0);
                let _ = sys.write_fd(fd, &merged);
                let _ = sys.close_fd(fd);
            }
            Err(e) => {
                emit_path_errno(sys, program_name, out_path, e);
                return 2;
            }
        }
        let st = if hunks.is_empty() && a_nl == b_nl { 0 } else { 1 };
        return finish_stdout(sys, program_name, st, 2);
    }

    let p1 = p1_buf.as_slice();
    let p2 = p2_buf.as_slice();
    let d1 = if p1 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p1) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, diff_prog_name, p1, e);
                return 2;
            }
        }
    };
    let d2 = if p2 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p2) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, diff_prog_name, p2, e);
                return 2;
            }
        }
    };

    let cfg = DiffConfig {
        fmt: DiffFormat::SideBySide,
        brief: false,
        opts,
        report_identical: false,
        recursive: false,
        new_file: false,
        unidirectional_new_file: false,
        no_dereference: false,
        no_directory: false,
        ignore_file_name_case: false,
        width,
        tabsize,
        expand_tabs,
        initial_tab: false,
        suppress_blank_empty: false,
        left_column: left_col,
        suppress_common,
        sdiff_merge_assist: false,
        binary: false,
        paginate: false,
        colors_enabled: false,
        palette: ColorPalette::default(),
        ifdef: IfdefFormats::default().finalized(),
        ignore_regexes,
        function_regexes: Vec::new(),
        excludes: Vec::new(),
        starting_file: None,
        switch_string: Vec::new(),
        locale: loc,
        tz: TzSpec::default(),
    };

    let (st, out) = diff_file_pair(&d1, &d2, p1, p2, None, None, &cfg, None);
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    finish_stdout(sys, program_name, st as i32, 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_diff_mock(sys: &mut MockSys, args: &[&[u8]]) -> i32 {
        run_diff(b"diff", args, sys)
    }

    fn set_file(sys: &mut MockSys, path: &[u8], data: &[u8]) {
        sys.files.insert(path.to_vec(), data.to_vec());
    }

    #[test]
    fn test_invalid_re_message() {
        let mut sys = MockSys::default();
        set_file(&mut sys, b"a", b"\n");
        set_file(&mut sys, b"b", b"b\n");
        let rc = run_diff_mock(&mut sys, &[b"-Ix", b"-I\\", b"a", b"b"]);
        assert_eq!(rc, 2);
        assert!(sys.stdout.is_empty());
        assert_eq!(sys.stderr, b"diff: '\\': Trailing backslash\n");
    }

    #[test]
    fn test_ignore_case_utf8() {
        let mut sys = MockSys::default();
        sys.env.push((b"LC_ALL".to_vec(), b"C.UTF-8".to_vec()));
        set_file(&mut sys, b"a", "AĀȀΆΑАӐḀἈＡ𐐀-Δ\n".as_bytes());
        set_file(&mut sys, b"b", "aāȁάαаӑḁἀａ𐐨-δ\n".as_bytes());
        let rc = run_diff_mock(&mut sys, &[b"-i", b"a", b"b"]);
        assert_eq!(rc, 0);
        assert!(sys.stdout.is_empty());
    }

    #[test]
    fn test_ignore_tab_expansion_controls_and_utf8() {
        let mut sys = MockSys::default();
        sys.env.push((b"LC_ALL".to_vec(), b"C.UTF-8".to_vec()));
        set_file(&mut sys, b"a", b"\r\x08\tx\n");
        set_file(&mut sys, b"b", b"\r\x08        x\n");
        assert_eq!(run_diff_mock(&mut sys, &[b"-E", b"a", b"b"]), 0);
        assert!(sys.stdout.is_empty());

        set_file(&mut sys, b"a2", "\t字字字xx\tx \t字 \txxx x\t\tx\n".as_bytes());
        set_file(&mut sys, b"b2", " \t字字字xx        x \t字 \txxx x\t\tx\n".as_bytes());
        assert_eq!(run_diff_mock(&mut sys, &[b"-E", b"a2", b"b2"]), 0);
        assert!(sys.stdout.is_empty());
    }

    #[test]
    fn test_ignore_matching_lines_keeps_intervening_context_hunk() {
        let mut sys = MockSys::default();
        set_file(&mut sys, b"a", b"1a\n2\n3a\n4\n5\n6\n");
        set_file(&mut sys, b"b", b"1b\n2\n3b\n4\n5\n6\n7\n");
        let rc = run_diff_mock(&mut sys, &[b"-u", b"--ignore-matching-lines", b"3", b"a", b"b"]);
        assert_eq!(rc, 1);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("-3a\n+3b\n"));
        assert!(out.contains("@@ -1,6 +1,7 @@\n"));
    }

    #[test]
    fn test_no_newline_at_eof_context_and_mismatch() {
        let mut sys = MockSys::default();
        set_file(&mut sys, b"a", b"\n1");
        set_file(&mut sys, b"b", b"\n0\n\n1");
        let rc = run_diff_mock(&mut sys, &[b"--suppress-blank-empty", b"-U1", b"a", b"b"]);
        assert_eq!(rc, 1);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.ends_with(" 1\n\\ No newline at end of file\n"));

        let mut sys2 = MockSys::default();
        set_file(&mut sys2, b"a", b"\n1\n");
        set_file(&mut sys2, b"b", b"\n0\n\n1");
        let rc2 = run_diff_mock(&mut sys2, &[b"--suppress-blank-empty", b"-U1", b"a", b"b"]);
        assert_eq!(rc2, 1);
        let out2 = core::str::from_utf8(&sys2.stdout).unwrap();
        assert!(out2.contains("-1\n+0\n+\n+1\n\\ No newline at end of file\n"));
    }

    #[test]
    fn test_side_by_side_utf8_widths() {
        let mut sys = MockSys::default();
        sys.env.push((b"LC_ALL".to_vec(), b"C.UTF-8".to_vec()));
        set_file(
            &mut sys,
            b"in1",
            "a\nab\nabc\n[一天早上，當格雷戈爾·薩姆沙從不安的夢中醒來時，\n 他發現自己在床上變成了一隻可怕的害蟲。\n]\n".as_bytes(),
        );
        set_file(
            &mut sys,
            b"in2",
            "ab\nabcd\n<一天早上，當格雷戈爾·薩姆沙從不安的夢中醒來時，\n 他發現自己在床上變成了一隻可怕的害蟲。\n>\n".as_bytes(),
        );
        let rc = run_diff_mock(&mut sys, &[b"-y", b"-W", b"44", b"in1", b"in2"]);
        assert_eq!(rc, 1);
        let expected = "a\t\t     <\nab\t\t\tab\nabc\t\t     |\tabcd\n[一天早上，當格雷戈  |\t<一天早上，當格雷戈\n 他發現自己在床上變\t 他發現自己在床上變\n]\t\t     |\t>\n";
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), expected);
    }

    #[test]
    fn test_filename_quoting_and_timezone() {
        let mut sys = MockSys::default();
        sys.env.push((b"TZ".to_vec(), b"EST5".to_vec()));
        set_file(&mut sys, b"a/\t", b"tab\n");
        set_file(&mut sys, b"b/\x01", b"one\n");
        let rc = run_diff_mock(&mut sys, &[b"-u", b"a/\t", b"b/\x01"]);
        assert_eq!(rc, 1);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("--- \"a/\\t\"\t"));
        assert!(out.contains("+++ \"b/\\001\"\t"));
        assert!(out.contains(" -0500\n"));
    }
}
