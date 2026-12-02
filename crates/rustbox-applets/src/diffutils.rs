// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::append_strerror;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{QuotingStyle, quote_with_style};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_core::size::parse_unsigned_with_suffix;
use rustbox_core::text_diff::{
    DiffOp, ascii_fold_lower, cmp_octal_hi, cmp_octal_lo, cmp_octal_mid, diff_by,
    diff_change_hunks, diff_merge_status, split_lines_no_eol,
};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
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
    const SPECS: [OptSpec<'static>; 5] = [
        OptSpec { long: "print-bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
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
            OptEvent::Option { val, .. } if val == b'b' as i32 => print_bytes = true,
            OptEvent::Option { val, .. } if val == b'l' as i32 => verbose = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => quiet = true,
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
    Brief,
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
}

fn expand_tabs_line(line: &[u8], tabsize: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len());
    let mut col = 0usize;
    for &b in line {
        if b == b'\t' {
            let adv = tabsize - (col % tabsize);
            for _ in 0..adv {
                out.push(b' ');
            }
            col += adv;
        } else {
            out.push(b);
            col += 1;
        }
    }
    out
}

fn normalize_diff_line(line: &[u8], opts: CompareOpts) -> Vec<u8> {
    let base = if opts.ignore_tab_expansion {
        expand_tabs_line(line, 8)
    } else {
        line.to_vec()
    };
    let mut out = Vec::with_capacity(base.len());
    let mut i = 0usize;
    while i < base.len() {
        let mut b = base[i];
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
            b = ascii_fold_lower(b);
        }
        out.push(b);
        i += 1;
    }
    if opts.ignore_trailing_space {
        while out.last().is_some_and(|b| matches!(*b, b' ' | b'\t')) {
            out.pop();
        }
    }
    out
}

fn format_unified_mtime(secs: i64, nsec: i64) -> Vec<u8> {
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(secs);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{nsec:09} +0000").into_bytes()
}

fn format_context_mtime(secs: i64) -> Vec<u8> {
    let wd = (secs.div_euclid(86400) + 4).rem_euclid(7) as usize;
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(secs);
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

fn emit_sdiff_side(
    out: &mut Vec<u8>,
    left: Option<&[u8]>,
    gutter: u8,
    right: Option<&[u8]>,
    width: usize,
    left_column: bool,
) {
    let col2 = ((width / 2 + 4) / 8) * 8;
    let pipe = (width / 2).saturating_sub(1).min(col2.saturating_sub(2));
    let half = pipe.saturating_sub(1).min(width.saturating_sub(col2));

    let push_truncated = |buf: &mut Vec<u8>, s: &[u8], max_c: usize| -> usize {
        let mut col = 0usize;
        for &b in s {
            if col >= max_c {
                break;
            }
            buf.push(b);
            if b == b'\t' {
                col = ((col / 8) + 1) * 8;
            } else {
                col += 1;
            }
        }
        col
    };

    let tab_to = |buf: &mut Vec<u8>, mut col: usize, target: usize| {
        if col >= target {
            return;
        }
        while col + 8 <= target || ((col / 8) + 1) * 8 <= target {
            buf.push(b'\t');
            col = ((col / 8) + 1) * 8;
        }
        while col < target {
            buf.push(b' ');
            col += 1;
        }
    };

    if gutter == b' ' {
        let l = left.unwrap_or(b"");
        let r = right.unwrap_or(b"");
        let c1 = push_truncated(out, l, half);
        if left_column {
            tab_to(out, c1, pipe);
            out.push(b'(');
            out.push(b'\n');
        } else {
            tab_to(out, c1, col2);
            push_truncated(out, r, half);
            out.push(b'\n');
        }
    } else if gutter == b'>' {
        let r = right.unwrap_or(b"");
        tab_to(out, 0, pipe);
        out.push(b'>');
        tab_to(out, pipe + 1, col2);
        push_truncated(out, r, half);
        out.push(b'\n');
    } else if gutter == b'<' {
        let l = left.unwrap_or(b"");
        let c1 = push_truncated(out, l, half);
        tab_to(out, c1, pipe);
        out.push(b'<');
        out.push(b'\n');
    } else {
        let l = left.unwrap_or(b"");
        let r = right.unwrap_or(b"");
        let c1 = push_truncated(out, l, half);
        tab_to(out, c1, pipe);
        out.push(gutter);
        tab_to(out, pipe + 1, col2);
        push_truncated(out, r, half);
        out.push(b'\n');
    }
}

fn diff_file_pair(
    a_bytes: &[u8],
    b_bytes: &[u8],
    label_a: &[u8],
    label_b: &[u8],
    mtime_a: Option<(i64, i64)>,
    mtime_b: Option<(i64, i64)>,
    fmt: DiffFormat,
    opts: CompareOpts,
    sdiff_width: usize,
    sdiff_left_col: bool,
    sdiff_suppress_common: bool,
    ifdef_sym: &[u8],
    ignore_re: Option<&CompiledRegex>,
    recursive_header: Option<(&[u8], &[u8])>,
) -> (u8, Vec<u8>) {
    let is_bin = !opts.text && (a_bytes.contains(&0) || b_bytes.contains(&0));
    if is_bin {
        if a_bytes == b_bytes {
            return (0, Vec::new());
        }
        let mut out = b"Binary files ".to_vec();
        out.extend_from_slice(label_a);
        out.extend_from_slice(b" and ");
        out.extend_from_slice(label_b);
        out.extend_from_slice(b" differ\n");
        return (1, out);
    }

    let (alines, a_nl) = split_lines_no_eol(a_bytes);
    let (blines, b_nl) = split_lines_no_eol(b_bytes);

    let anorm: Vec<Vec<u8>> = alines.iter().map(|l| normalize_diff_line(l, opts)).collect();
    let bnorm: Vec<Vec<u8>> = blines.iter().map(|l| normalize_diff_line(l, opts)).collect();
    let ops = diff_by(&anorm, &bnorm, |x, y| x == y);
    let mut hunks = diff_change_hunks(&ops);

    if opts.ignore_blank_lines || ignore_re.is_some() {
        hunks.retain(|h| {
            let a_skip = (h.a_start..h.a_start + h.a_len).all(|i| {
                (opts.ignore_blank_lines && alines[i].is_empty())
                    || ignore_re.is_some_and(|re| re.has_match(alines[i]))
            });
            let b_skip = (h.b_start..h.b_start + h.b_len).all(|j| {
                (opts.ignore_blank_lines && blines[j].is_empty())
                    || ignore_re.is_some_and(|re| re.has_match(blines[j]))
            });
            !(a_skip && b_skip)
        });
    }

    if (!matches!(fmt, DiffFormat::SideBySide) || sdiff_suppress_common)
        && hunks.is_empty()
        && !(a_nl != b_nl && a_bytes != b_bytes)
    {
        return (0, Vec::new());
    }
    let _ = &ops;
    let exact_same = hunks.is_empty() && a_bytes == b_bytes;
    if exact_same && (!matches!(fmt, DiffFormat::SideBySide) || sdiff_suppress_common) {
        return (0, Vec::new());
    }

    let mut out = Vec::new();
    match fmt {
        DiffFormat::Brief => {
            out.extend_from_slice(b"Files ");
            out.extend_from_slice(label_a);
            out.extend_from_slice(b" and ");
            out.extend_from_slice(label_b);
            out.extend_from_slice(b" differ\n");
            return (1, out);
        }
        DiffFormat::Normal => {
            for h in &hunks {
                let kind = if h.a_len == 0 {
                    b'a'
                } else if h.b_len == 0 {
                    b'd'
                } else {
                    b'c'
                };
                out.extend_from_slice(&format_normal_range(h.a_start, h.a_len));
                out.push(kind);
                out.extend_from_slice(&format_normal_range(h.b_start, h.b_len));
                out.push(b'\n');
                for i in h.a_start..h.a_start + h.a_len {
                    out.extend_from_slice(b"< ");
                    out.extend_from_slice(alines[i]);
                    out.push(b'\n');
                    if i + 1 == alines.len() && !a_nl {
                        out.extend_from_slice(b"\\ No newline at end of file\n");
                    }
                }
                if h.a_len > 0 && h.b_len > 0 {
                    out.extend_from_slice(b"---\n");
                }
                for j in h.b_start..h.b_start + h.b_len {
                    out.extend_from_slice(b"> ");
                    out.extend_from_slice(blines[j]);
                    out.push(b'\n');
                    if j + 1 == blines.len() && !b_nl {
                        out.extend_from_slice(b"\\ No newline at end of file\n");
                    }
                }
            }
        }
        DiffFormat::Unified(ctx) => {
            if let Some((pa, pb)) = recursive_header {
                out.extend_from_slice(b"diff -ru");
                out.push(b' ');
                out.extend_from_slice(pa);
                out.push(b' ');
                out.extend_from_slice(pb);
                out.push(b'\n');
            }
            out.extend_from_slice(b"--- ");
            out.extend_from_slice(label_a);
            if let Some((sec, nsec)) = mtime_a {
                out.push(b'\t');
                out.extend_from_slice(&format_unified_mtime(sec, nsec));
            }
            out.push(b'\n');
            out.extend_from_slice(b"+++ ");
            out.extend_from_slice(label_b);
            if let Some((sec, nsec)) = mtime_b {
                out.push(b'\t');
                out.extend_from_slice(&format_unified_mtime(sec, nsec));
            }
            out.push(b'\n');

            // Group hunks within 2 * ctx lines
            let mut gi = 0usize;
            while gi < hunks.len() {
                let mut gj = gi + 1;
                while gj < hunks.len() {
                    let prev_end = hunks[gj - 1].a_start + hunks[gj - 1].a_len + ctx;
                    let next_beg = hunks[gj].a_start.saturating_sub(ctx);
                    if prev_end >= next_beg {
                        gj += 1;
                    } else {
                        break;
                    }
                }
                let a_beg = hunks[gi].a_start.saturating_sub(ctx);
                let b_beg = hunks[gi].b_start.saturating_sub(ctx);
                let a_end = (hunks[gj - 1].a_start + hunks[gj - 1].a_len + ctx).min(alines.len());
                let b_end = (hunks[gj - 1].b_start + hunks[gj - 1].b_len + ctx).min(blines.len());
                let a_cnt = a_end - a_beg;
                let b_cnt = b_end - b_beg;
                let hdr_a1 = if a_cnt == 0 { a_beg } else { a_beg + 1 };
                let hdr_b1 = if b_cnt == 0 { b_beg } else { b_beg + 1 };
                out.extend_from_slice(b"@@ -");
                out.extend_from_slice(&format_range_pair(hdr_a1, a_cnt));
                out.extend_from_slice(b" +");
                out.extend_from_slice(&format_range_pair(hdr_b1, b_cnt));
                out.extend_from_slice(b" @@\n");

                let mut ca = a_beg;
                for h in &hunks[gi..gj] {
                    while ca < h.a_start {
                        out.push(b' ');
                        out.extend_from_slice(alines[ca]);
                        out.push(b'\n');
                        ca += 1;
                    }
                    for i in h.a_start..h.a_start + h.a_len {
                        out.push(b'-');
                        out.extend_from_slice(alines[i]);
                        out.push(b'\n');
                        if i + 1 == alines.len() && !a_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                    }
                    for j in h.b_start..h.b_start + h.b_len {
                        out.push(b'+');
                        out.extend_from_slice(blines[j]);
                        out.push(b'\n');
                        if j + 1 == blines.len() && !b_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                    }
                    ca = h.a_start + h.a_len;
                }
                while ca < a_end {
                    out.push(b' ');
                    out.extend_from_slice(alines[ca]);
                    out.push(b'\n');
                    ca += 1;
                }
                gi = gj;
            }
        }
        DiffFormat::Context(ctx) => {
            out.extend_from_slice(b"*** ");
            out.extend_from_slice(label_a);
            if let Some((sec, _)) = mtime_a {
                out.push(b'\t');
                out.extend_from_slice(&format_context_mtime(sec));
            }
            out.push(b'\n');
            out.extend_from_slice(b"--- ");
            out.extend_from_slice(label_b);
            if let Some((sec, _)) = mtime_b {
                out.push(b'\t');
                out.extend_from_slice(&format_context_mtime(sec));
            }
            out.push(b'\n');

            let mut gi = 0usize;
            while gi < hunks.len() {
                let mut gj = gi + 1;
                while gj < hunks.len() {
                    let prev_end = hunks[gj - 1].a_start + hunks[gj - 1].a_len + ctx;
                    let next_beg = hunks[gj].a_start.saturating_sub(ctx);
                    if prev_end >= next_beg {
                        gj += 1;
                    } else {
                        break;
                    }
                }
                let a_beg = hunks[gi].a_start.saturating_sub(ctx);
                let b_beg = hunks[gi].b_start.saturating_sub(ctx);
                let a_end = (hunks[gj - 1].a_start + hunks[gj - 1].a_len + ctx).min(alines.len());
                let b_end = (hunks[gj - 1].b_start + hunks[gj - 1].b_len + ctx).min(blines.len());
                let a_cnt = a_end - a_beg;
                let b_cnt = b_end - b_beg;
                out.extend_from_slice(b"***************\n*** ");
                out.extend_from_slice(&format_ctx_range(a_beg, a_cnt));
                out.extend_from_slice(b" ****\n");
                let has_old_changes = hunks[gi..gj].iter().any(|h| h.a_len > 0);
                if has_old_changes {
                    let mut ca = a_beg;
                    for h in &hunks[gi..gj] {
                        while ca < h.a_start {
                            out.extend_from_slice(b"  ");
                            out.extend_from_slice(alines[ca]);
                            out.push(b'\n');
                            ca += 1;
                        }
                        let ch = if h.b_len > 0 { b'!' } else { b'-' };
                        for i in h.a_start..h.a_start + h.a_len {
                            out.push(ch);
                            out.push(b' ');
                            out.extend_from_slice(alines[i]);
                            out.push(b'\n');
                        }
                        ca = h.a_start + h.a_len;
                    }
                    while ca < a_end {
                        out.extend_from_slice(b"  ");
                        out.extend_from_slice(alines[ca]);
                        out.push(b'\n');
                        ca += 1;
                    }
                }
                out.extend_from_slice(b"--- ");
                out.extend_from_slice(&format_ctx_range(b_beg, b_cnt));
                out.extend_from_slice(b" ----\n");
                let has_new_changes = hunks[gi..gj].iter().any(|h| h.b_len > 0);
                if has_new_changes {
                    let mut cb = b_beg;
                    for h in &hunks[gi..gj] {
                        while cb < h.b_start {
                            out.extend_from_slice(b"  ");
                            out.extend_from_slice(blines[cb]);
                            out.push(b'\n');
                            cb += 1;
                        }
                        let ch = if h.a_len > 0 { b'!' } else { b'+' };
                        for j in h.b_start..h.b_start + h.b_len {
                            out.push(ch);
                            out.push(b' ');
                            out.extend_from_slice(blines[j]);
                            out.push(b'\n');
                        }
                        cb = h.b_start + h.b_len;
                    }
                    while cb < b_end {
                        out.extend_from_slice(b"  ");
                        out.extend_from_slice(blines[cb]);
                        out.push(b'\n');
                        cb += 1;
                    }
                }
                gi = gj;
            }
        }
        DiffFormat::SideBySide => {
            let mut ca = 0usize;
            for h in &hunks {
                while ca < h.a_start {
                    if !sdiff_suppress_common {
                        let b_idx = h.b_start - (h.a_start - ca);
                        emit_sdiff_side(
                            &mut out,
                            Some(alines[ca]),
                            b' ',
                            Some(blines[b_idx]),
                            sdiff_width,
                            sdiff_left_col,
                        );
                    }
                    ca += 1;
                }
                let pairs = h.a_len.max(h.b_len);
                for k in 0..pairs {
                    let la = (k < h.a_len).then(|| alines[h.a_start + k]);
                    let rb = (k < h.b_len).then(|| blines[h.b_start + k]);
                    let g = match (la, rb) {
                        (Some(_), Some(_)) => b'|',
                        (Some(_), None) => b'<',
                        (None, Some(_)) => b'>',
                        (None, None) => b' ',
                    };
                    emit_sdiff_side(&mut out, la, g, rb, sdiff_width, sdiff_left_col);
                }
                ca = h.a_start + h.a_len;
            }
            while ca < alines.len() {
                if !sdiff_suppress_common {
                    let b_idx = blines.len() - (alines.len() - ca);
                    emit_sdiff_side(
                        &mut out,
                        Some(alines[ca]),
                        b' ',
                        Some(blines[b_idx]),
                        sdiff_width,
                        sdiff_left_col,
                    );
                }
                ca += 1;
            }
        }
        DiffFormat::Ed => {
            for h in hunks.iter().rev() {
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
                    for j in h.b_start..h.b_start + h.b_len {
                        out.extend_from_slice(blines[j]);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b".\n");
                }
            }
        }
        DiffFormat::ForwardEd => {
            for h in &hunks {
                if h.a_len == 0 {
                    out.extend_from_slice(format!("a{}\n", h.a_start).as_bytes());
                } else {
                    let kind = if h.b_len == 0 { b'd' } else { b'c' };
                    if h.a_len == 1 {
                        out.extend_from_slice(format!("{}{}\n", kind as char, h.a_start + 1).as_bytes());
                    } else {
                        out.extend_from_slice(
                            format!("{} {} {}\n", kind as char, h.a_start + 1, h.a_start + h.a_len)
                                .replace("d ", "d")
                                .replace("c ", "c")
                                .as_bytes(),
                        );
                    }
                }
                if h.b_len > 0 {
                    for j in h.b_start..h.b_start + h.b_len {
                        out.extend_from_slice(blines[j]);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b".\n");
                }
            }
        }
        DiffFormat::Rcs => {
            for h in &hunks {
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
                        out.extend_from_slice(blines[j]);
                        out.push(b'\n');
                    }
                }
            }
        }
        DiffFormat::Ifdef => {
            let mut ca = 0usize;
            for h in &hunks {
                while ca < h.a_start {
                    out.extend_from_slice(alines[ca]);
                    out.push(b'\n');
                    ca += 1;
                }
                if h.a_len == 0 {
                    out.extend_from_slice(b"#ifdef ");
                    out.extend_from_slice(ifdef_sym);
                    out.push(b'\n');
                    for j in h.b_start..h.b_start + h.b_len {
                        out.extend_from_slice(blines[j]);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b"#endif /* ");
                    out.extend_from_slice(ifdef_sym);
                    out.extend_from_slice(b" */\n");
                } else if h.b_len == 0 {
                    out.extend_from_slice(b"#ifndef ");
                    out.extend_from_slice(ifdef_sym);
                    out.push(b'\n');
                    for i in h.a_start..h.a_start + h.a_len {
                        out.extend_from_slice(alines[i]);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b"#endif /* not ");
                    out.extend_from_slice(ifdef_sym);
                    out.extend_from_slice(b" */\n");
                } else {
                    out.extend_from_slice(b"#ifndef ");
                    out.extend_from_slice(ifdef_sym);
                    out.push(b'\n');
                    for i in h.a_start..h.a_start + h.a_len {
                        out.extend_from_slice(alines[i]);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b"#else /* ");
                    out.extend_from_slice(ifdef_sym);
                    out.extend_from_slice(b" */\n");
                    for j in h.b_start..h.b_start + h.b_len {
                        out.extend_from_slice(blines[j]);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b"#endif /* ");
                    out.extend_from_slice(ifdef_sym);
                    out.extend_from_slice(b" */\n");
                }
                ca = h.a_start + h.a_len;
            }
            while ca < alines.len() {
                out.extend_from_slice(alines[ca]);
                out.push(b'\n');
                ca += 1;
            }
        }
    }

    let st = if hunks.is_empty() && a_nl == b_nl { 0 } else { 1 };
    (st, out)
}

fn diff_recursive_prefix(prefix_opts: DiffFormat) -> &'static [u8] {
    match prefix_opts {
        DiffFormat::Unified(_) => b"diff -ru",
        DiffFormat::Context(_) => b"diff -rc",
        _ => b"diff -r",
    }
}

pub fn run_diff(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 26] = [
        OptSpec { long: "normal", short: None, arg_kind: OptArgKind::None, val: 256 },
        OptSpec { long: "brief", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "report-identical-files", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "context", short: None, arg_kind: OptArgKind::Optional, val: b'C' as i32 },
        OptSpec { long: "", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
        OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "unified", short: None, arg_kind: OptArgKind::Optional, val: b'U' as i32 },
        OptSpec { long: "", short: Some(b'U'), arg_kind: OptArgKind::Required, val: b'U' as i32 },
        OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
        OptSpec { long: "ed", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "rcs", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "side-by-side", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
        OptSpec { long: "width", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
        OptSpec { long: "left-column", short: None, arg_kind: OptArgKind::None, val: 257 },
        OptSpec { long: "suppress-common-lines", short: None, arg_kind: OptArgKind::None, val: 258 },
        OptSpec { long: "label", short: None, arg_kind: OptArgKind::Required, val: 259 },
        OptSpec { long: "recursive", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "new-file", short: Some(b'N'), arg_kind: OptArgKind::None, val: b'N' as i32 },
        OptSpec { long: "ignore-case", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "ignore-tab-expansion", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
        OptSpec { long: "ignore-trailing-space", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
        OptSpec { long: "ignore-space-change", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "ignore-all-space", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
        OptSpec { long: "ignore-blank-lines", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
        OptSpec { long: "text", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "ifdef", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
    ];
    const EXTRA: [OptSpec<'static>; 5] = [
        OptSpec { long: "ignore-matching-lines", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
        OptSpec { long: "exclude", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
        OptSpec { long: "minimal", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "forward-ed", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    ];
    let mut all = Vec::with_capacity(SPECS.len() + EXTRA.len());
    all.extend_from_slice(&SPECS);
    all.extend_from_slice(&EXTRA);

    let mut fmt = DiffFormat::Normal;
    let mut opts = CompareOpts::default();
    let mut report_identical = false;
    let mut recursive = false;
    let mut new_file = false;
    let mut width = 130usize;
    let mut left_column = false;
    let mut suppress_common = false;
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut ifdef_sym = Vec::new();
    let mut ignore_re: Option<CompiledRegex> = None;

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
            OptEvent::Option { val: 256, .. } => fmt = DiffFormat::Normal,
            OptEvent::Option { val, .. } if val == b'q' as i32 => fmt = DiffFormat::Brief,
            OptEvent::Option { val, .. } if val == b's' as i32 => report_identical = true,
            OptEvent::Option { val, .. } if val == b'c' as i32 => fmt = DiffFormat::Context(3),
            OptEvent::Option { val, arg } if val == b'C' as i32 => {
                let n = arg.and_then(|a| core::str::from_utf8(a).ok()?.parse().ok()).unwrap_or(3);
                fmt = DiffFormat::Context(n);
            }
            OptEvent::Option { val, .. } if val == b'u' as i32 => fmt = DiffFormat::Unified(3),
            OptEvent::Option { val, arg } if val == b'U' as i32 => {
                let n = arg.and_then(|a| core::str::from_utf8(a).ok()?.parse().ok()).unwrap_or(3);
                fmt = DiffFormat::Unified(n);
            }
            OptEvent::Option { val, .. } if val == b'e' as i32 => fmt = DiffFormat::Ed,
            OptEvent::Option { val, .. } if val == b'f' as i32 => fmt = DiffFormat::ForwardEd,
            OptEvent::Option { val, .. } if val == b'n' as i32 => fmt = DiffFormat::Rcs,
            OptEvent::Option { val, .. } if val == b'y' as i32 => fmt = DiffFormat::SideBySide,
            OptEvent::Option { val, arg: Some(a) } if val == b'W' as i32 => {
                width = core::str::from_utf8(a).ok().and_then(|s| s.parse().ok()).unwrap_or(130);
            }
            OptEvent::Option { val: 257, .. } => left_column = true,
            OptEvent::Option { val: 258, .. } => suppress_common = true,
            OptEvent::Option { val: 259, arg: Some(a) } => labels.push(a.to_vec()),
            OptEvent::Option { val, .. } if val == b'r' as i32 => recursive = true,
            OptEvent::Option { val, .. } if val == b'N' as i32 => new_file = true,
            OptEvent::Option { val, .. } if val == b'i' as i32 => opts.ignore_case = true,
            OptEvent::Option { val, .. } if val == b'E' as i32 => opts.ignore_tab_expansion = true,
            OptEvent::Option { val, .. } if val == b'Z' as i32 => opts.ignore_trailing_space = true,
            OptEvent::Option { val, .. } if val == b'b' as i32 => opts.ignore_space_change = true,
            OptEvent::Option { val, .. } if val == b'w' as i32 => opts.ignore_all_space = true,
            OptEvent::Option { val, .. } if val == b'B' as i32 => opts.ignore_blank_lines = true,
            OptEvent::Option { val, .. } if val == b'a' as i32 => opts.text = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'D' as i32 => {
                fmt = DiffFormat::Ifdef;
                ifdef_sym = a.to_vec();
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'I' as i32 => {
                ignore_re = compile_regex(a, RegexSyntax::PosixBasicNewline).ok();
            }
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

    if operands.len() < 2 {
        return emit_missing_operand(sys, program_name);
    }

    let p1 = operands[0];
    let p2 = operands[1];
    let st1 = if p1 == b"-" { None } else { Some(sys.stat(p1, true)) };
    let st2 = if p2 == b"-" { None } else { Some(sys.stat(p2, true)) };

    let is_dir1 = matches!(st1, Some(Ok(s)) if (s.mode & 0o170000) == 0o040000);
    let is_dir2 = matches!(st2, Some(Ok(s)) if (s.mode & 0o170000) == 0o040000);

    if is_dir1 && is_dir2 {
        let mut status = 0u8;
        let mut out = Vec::new();
        compare_dirs(
            sys,
            program_name,
            p1,
            p2,
            fmt,
            opts,
            width,
            left_column,
            suppress_common,
            &ifdef_sym,
            ignore_re.as_ref(),
            recursive,
            new_file,
            report_identical,
            &mut status,
            &mut out,
        );
        if !out.is_empty() {
            if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
                return c;
            }
        }
        return finish_stdout(sys, program_name, status as i32, 2);
    }

    let mut trouble = false;
    let d1 = if p1 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p1) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, program_name, p1, e);
                trouble = true;
                Vec::new()
            }
        }
    };
    let d2 = if p2 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p2) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, program_name, p2, e);
                trouble = true;
                Vec::new()
            }
        }
    };
    if trouble {
        return 2;
    }

    let mt1 = match st1 {
        Some(Ok(s)) => (s.mtime_sec, s.mtime_nsec),
        _ => (0, 0),
    };
    let mt2 = match st2 {
        Some(Ok(s)) => (s.mtime_sec, s.mtime_nsec),
        _ => (0, 0),
    };
    let la = labels.first().map_or(p1, |v| v.as_slice());
    let lb = labels.get(1).map_or(p2, |v| v.as_slice());
    let mta_opt = if !labels.is_empty() { None } else { Some(mt1) };
    let mtb_opt = if labels.len() >= 2 { None } else { Some(mt2) };
    let (st, mut out) = diff_file_pair(
        &d1,
        &d2,
        la,
        lb,
        mta_opt,
        mtb_opt,
        fmt,
        opts,
        width,
        left_column,
        suppress_common,
        &ifdef_sym,
        ignore_re.as_ref(),
        None,
    );
    if st == 0 && report_identical {
        out.extend_from_slice(b"Files ");
        out.extend_from_slice(la);
        out.extend_from_slice(b" and ");
        out.extend_from_slice(lb);
        out.extend_from_slice(b" are identical\n");
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    finish_stdout(sys, program_name, st as i32, 2)
}

#[allow(clippy::too_many_arguments)]
fn compare_dirs(
    sys: &dyn Sys,
    prog: &[u8],
    d1: &[u8],
    d2: &[u8],
    fmt: DiffFormat,
    opts: CompareOpts,
    width: usize,
    left_column: bool,
    suppress_common: bool,
    ifdef_sym: &[u8],
    ignore_re: Option<&CompiledRegex>,
    recursive: bool,
    new_file: bool,
    report_identical: bool,
    status: &mut u8,
    out: &mut Vec<u8>,
) {
    let mut n1: Vec<Vec<u8>> = sys
        .read_dir(d1)
        .unwrap_or_default()
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n.as_slice() != b"." && n.as_slice() != b"..")
        .collect();
    let mut n2: Vec<Vec<u8>> = sys
        .read_dir(d2)
        .unwrap_or_default()
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n.as_slice() != b"." && n.as_slice() != b"..")
        .collect();
    n1.sort();
    n2.sort();
    let _ = (prog, diff_recursive_prefix(fmt));

    let mut i = 0usize;
    let mut j = 0usize;
    while i < n1.len() || j < n2.len() {
        let ord = match (n1.get(i), n2.get(j)) {
            (Some(a), Some(b)) => a.cmp(b),
            (Some(_), None) => core::cmp::Ordering::Less,
            (None, Some(_)) => core::cmp::Ordering::Greater,
            (None, None) => break,
        };
        match ord {
            core::cmp::Ordering::Less => {
                let name = &n1[i];
                let mut p1 = d1.to_vec();
                p1.push(b'/');
                p1.extend_from_slice(name);
                let mut p2 = d2.to_vec();
                p2.push(b'/');
                p2.extend_from_slice(name);
                if new_file {
                    if let Ok(data) = sys.read_file(&p1) {
                        let mt = sys.stat(&p1, true).map_or((0, 0), |s| (s.mtime_sec, s.mtime_nsec));
                        let (st, diff_out) = diff_file_pair(
                            &data,
                            b"",
                            &p1,
                            &p2,
                            Some(mt),
                            Some((0, 0)),
                            fmt,
                            opts,
                            width,
                            left_column,
                            suppress_common,
                            ifdef_sym,
                            ignore_re,
                            Some((p1.as_slice(), p2.as_slice())).filter(|_| matches!(fmt, DiffFormat::Unified(_))),
                        );
                        // Replace "diff -ru" with "diff -ruN" when -N is active:
                        let fixed = if matches!(fmt, DiffFormat::Unified(_)) {
                            let s = diff_out;
                            if s.starts_with(b"diff -ru ") {
                                let mut r = b"diff -ruN ".to_vec();
                                r.extend_from_slice(&s[9..]);
                                r
                            } else {
                                s
                            }
                        } else {
                            diff_out
                        };
                        *status = diff_merge_status(*status, st);
                        out.extend_from_slice(&fixed);
                    }
                } else {
                    out.extend_from_slice(b"Only in ");
                    out.extend_from_slice(d1);
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(name);
                    out.push(b'\n');
                    *status = diff_merge_status(*status, 1);
                }
                i += 1;
            }
            core::cmp::Ordering::Greater => {
                let name = &n2[j];
                let mut p1 = d1.to_vec();
                p1.push(b'/');
                p1.extend_from_slice(name);
                let mut p2 = d2.to_vec();
                p2.push(b'/');
                p2.extend_from_slice(name);
                if new_file {
                    if let Ok(data) = sys.read_file(&p2) {
                        let mt = sys.stat(&p2, true).map_or((0, 0), |s| (s.mtime_sec, s.mtime_nsec));
                        let (st, diff_out) = diff_file_pair(
                            b"",
                            &data,
                            &p1,
                            &p2,
                            Some((0, 0)),
                            Some(mt),
                            fmt,
                            opts,
                            width,
                            left_column,
                            suppress_common,
                            ifdef_sym,
                            ignore_re,
                            Some((p1.as_slice(), p2.as_slice())).filter(|_| matches!(fmt, DiffFormat::Unified(_))),
                        );
                        let fixed = if matches!(fmt, DiffFormat::Unified(_)) && diff_out.starts_with(b"diff -ru ") {
                            let mut r = b"diff -ruN ".to_vec();
                            r.extend_from_slice(&diff_out[9..]);
                            r
                        } else {
                            diff_out
                        };
                        *status = diff_merge_status(*status, st);
                        out.extend_from_slice(&fixed);
                    }
                } else {
                    out.extend_from_slice(b"Only in ");
                    out.extend_from_slice(d2);
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(name);
                    out.push(b'\n');
                    *status = diff_merge_status(*status, 1);
                }
                j += 1;
            }
            core::cmp::Ordering::Equal => {
                let name = &n1[i];
                let mut p1 = d1.to_vec();
                p1.push(b'/');
                p1.extend_from_slice(name);
                let mut p2 = d2.to_vec();
                p2.push(b'/');
                p2.extend_from_slice(name);
                if let (Ok(s1), Ok(s2)) = (sys.stat(&p1, true), sys.stat(&p2, true)) {
                    let is_d1 = (s1.mode & 0o170000) == 0o040000;
                    let is_d2 = (s2.mode & 0o170000) == 0o040000;
                    if is_d1 && is_d2 {
                        if recursive {
                            compare_dirs(
                                sys,
                                prog,
                                &p1,
                                &p2,
                                fmt,
                                opts,
                                width,
                                left_column,
                                suppress_common,
                                ifdef_sym,
                                ignore_re,
                                recursive,
                                new_file,
                                report_identical,
                                status,
                                out,
                            );
                        }
                    } else if let (Ok(data1), Ok(data2)) = (sys.read_file(&p1), sys.read_file(&p2)) {
                        let (st, diff_out) = diff_file_pair(
                            &data1,
                            &data2,
                            &p1,
                            &p2,
                            Some((s1.mtime_sec, s1.mtime_nsec)),
                            Some((s2.mtime_sec, s2.mtime_nsec)),
                            fmt,
                            opts,
                            width,
                            left_column,
                            suppress_common,
                            ifdef_sym,
                            ignore_re,
                            Some((p1.as_slice(), p2.as_slice())).filter(|_| matches!(fmt, DiffFormat::Unified(_))),
                        );
                        *status = diff_merge_status(*status, st);
                        out.extend_from_slice(&diff_out);
                        if st == 0 && report_identical {
                            out.extend_from_slice(b"Files ");
                            out.extend_from_slice(&p1);
                            out.extend_from_slice(b" and ");
                            out.extend_from_slice(&p2);
                            out.extend_from_slice(b" are identical\n");
                        }
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }
}

pub fn run_diff3(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 11] = [
        OptSpec { long: "show-all", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
        OptSpec { long: "ed", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "show-overlap", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
        OptSpec { long: "easy-only", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
        OptSpec { long: "overlap-only", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
        OptSpec { long: "", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
        OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "merge", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
        OptSpec { long: "text", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "label", short: Some(b'L'), arg_kind: OptArgKind::Required, val: b'L' as i32 },
        OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    ];
    let mut merge = false;
    let mut ed_script = false;
    let mut show_all = false;
    let mut show_overlap = false;
    let mut easy_only = false;
    let mut overlap_only = false;
    let mut append_wq = false;
    let mut labels: Vec<Vec<u8>> = Vec::new();

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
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
            OptEvent::Option { val, .. } if val == b'm' as i32 => merge = true,
            OptEvent::Option { val, .. } if val == b'e' as i32 => ed_script = true,
            OptEvent::Option { val, .. } if val == b'A' as i32 => show_all = true,
            OptEvent::Option { val, .. } if val == b'E' as i32 => {
                ed_script = true;
                show_overlap = true;
            }
            OptEvent::Option { val, .. } if val == b'3' as i32 => {
                ed_script = true;
                easy_only = true;
            }
            OptEvent::Option { val, .. } if val == b'x' as i32 => {
                ed_script = true;
                overlap_only = true;
            }
            OptEvent::Option { val, .. } if val == b'X' as i32 => {
                ed_script = true;
                overlap_only = true;
                show_overlap = true;
            }
            OptEvent::Option { val, .. } if val == b'i' as i32 => append_wq = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'L' as i32 => {
                labels.push(a.to_vec())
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
    let operands = parsed.operands;

    if operands.len() != 3 {
        return emit_missing_operand(sys, program_name);
    }

    let mut files = [Vec::new(), Vec::new(), Vec::new()];
    for (idx, &p) in operands.iter().enumerate() {
        files[idx] = if p == b"-" {
            read_stdin_all(sys)
        } else {
            match sys.read_file(p) {
                Ok(d) => d,
                Err(e) => {
                    emit_path_errno(sys, b"diff", p, e);
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": subsidiary program 'diff' failed (exit status 2)\n");
                    emit_stderr(sys, &msg);
                    return 2;
                }
            }
        };
    }

    let (m_lines, _) = split_lines_no_eol(&files[0]);
    let (o_lines, _) = split_lines_no_eol(&files[1]);
    let (y_lines, _) = split_lines_no_eol(&files[2]);

    // Compare O -> M and O -> Y
    let om_ops = diff_by(&o_lines, &m_lines, |a, b| a == b);
    let oy_ops = diff_by(&o_lines, &y_lines, |a, b| a == b);
    let om_hunks = diff_change_hunks(&om_ops);
    let oy_hunks = diff_change_hunks(&oy_ops);

    let o_len = o_lines.len();
    // Map each O range into a sequence of synced segments via sweeping active regions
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

    // Build mapping of O index -> M index / inserted before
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

    // Walk O intervals marked dirty by om_hunks or oy_hunks
    let mut dirty = alloc::vec![false; o_len + 1];
    let mut dirty_m = alloc::vec![false; o_len + 1];
    let mut dirty_y = alloc::vec![false; o_len + 1];
    for h in &om_hunks {
        if h.a_len == 0 {
            dirty[h.a_start] = true;
            dirty_m[h.a_start] = true;
        } else {
            for k in h.a_start..h.a_start + h.a_len {
                dirty[k] = true;
                dirty_m[k] = true;
            }
        }
    }
    for h in &oy_hunks {
        if h.a_len == 0 {
            dirty[h.a_start] = true;
            dirty_y[h.a_start] = true;
        } else {
            for k in h.a_start..h.a_start + h.a_len {
                dirty[k] = true;
                dirty_y[k] = true;
            }
        }
    }

    let mut spans = Vec::new();
    let mut pos = 0usize;
    let mut m_pos = 0usize;
    let mut y_pos = 0usize;

    // Collect merged change regions over `o_lines`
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
        let _ = dirty;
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
    let _ = (show_all, show_overlap, easy_only, overlap_only);

    let mut out = Vec::new();
    let mut conflicts = false;

    if merge {
        for sp in &spans {
            if !sp.om_changed && !sp.oy_changed {
                for l in &m_lines[sp.m0..sp.m1] {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                }
            } else if sp.om_changed && !sp.oy_changed {
                for l in &m_lines[sp.m0..sp.m1] {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                }
            } else if !sp.om_changed && sp.oy_changed {
                for l in &y_lines[sp.y0..sp.y1] {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                }
            } else if m_lines[sp.m0..sp.m1] == y_lines[sp.y0..sp.y1] {
                for l in &m_lines[sp.m0..sp.m1] {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                }
            } else {
                conflicts = true;
                out.extend_from_slice(b"<<<<<<< ");
                out.extend_from_slice(lbl_m);
                out.push(b'\n');
                for l in &m_lines[sp.m0..sp.m1] {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                }
                out.extend_from_slice(b"||||||| ");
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
        }
    } else if ed_script {
        for sp in spans.iter().rev() {
            if !sp.om_changed && !sp.oy_changed {
                continue;
            }
            if sp.oy_changed && (!sp.om_changed || overlap_only || !easy_only) {
                let mlen = sp.m1 - sp.m0;
                let ylen = sp.y1 - sp.y0;
                if sp.om_changed && sp.oy_changed && m_lines[sp.m0..sp.m1] != y_lines[sp.y0..sp.y1] {
                    conflicts = true;
                }
                if mlen == 0 && ylen > 0 {
                    out.extend_from_slice(format!("{}a\n", sp.m0).as_bytes());
                } else if ylen == 0 && mlen > 0 {
                    out.extend_from_slice(&format_normal_range(sp.m0, mlen));
                    out.extend_from_slice(b"d\n");
                } else if ylen > 0 {
                    out.extend_from_slice(&format_normal_range(sp.m0, mlen));
                    out.extend_from_slice(b"c\n");
                }
                if ylen > 0 {
                    for l in &y_lines[sp.y0..sp.y1] {
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b".\n");
                }
            }
        }
        if append_wq {
            out.extend_from_slice(b"w\nq\n");
        }
    } else {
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
                conflicts = true;
                b"====\n".as_slice()
            };
            out.extend_from_slice(hdr);
            let emit_block = |out: &mut Vec<u8>, tag: &[u8], lines: &[&[u8]], s: usize, e: usize, with_lines: bool| {
                let c = if e == s { b'a' } else { b'c' };
                out.extend_from_slice(tag);
                out.extend_from_slice(&fmt_seg(s, e, c));
                out.push(b'\n');
                if with_lines {
                    for l in &lines[s..e] {
                        out.extend_from_slice(b"  ");
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                }
            };
            if sp.om_changed && !sp.oy_changed {
                emit_block(&mut out, b"1:", &m_lines, sp.m0, sp.m1, true);
                emit_block(&mut out, b"2:", &o_lines, sp.o0, sp.o1, false);
                emit_block(&mut out, b"3:", &y_lines, sp.y0, sp.y1, true);
            } else if !sp.om_changed && sp.oy_changed {
                emit_block(&mut out, b"1:", &m_lines, sp.m0, sp.m1, false);
                emit_block(&mut out, b"2:", &o_lines, sp.o0, sp.o1, true);
                emit_block(&mut out, b"3:", &y_lines, sp.y0, sp.y1, true);
            } else if same_my {
                emit_block(&mut out, b"1:", &m_lines, sp.m0, sp.m1, false);
                emit_block(&mut out, b"3:", &y_lines, sp.y0, sp.y1, true);
                emit_block(&mut out, b"2:", &o_lines, sp.o0, sp.o1, true);
            } else {
                emit_block(&mut out, b"1:", &m_lines, sp.m0, sp.m1, true);
                emit_block(&mut out, b"2:", &o_lines, sp.o0, sp.o1, true);
                emit_block(&mut out, b"3:", &y_lines, sp.y0, sp.y1, true);
            }
        }
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    let code = if merge && conflicts { 1 } else { 0 };
    finish_stdout(sys, program_name, code, 2)
}

pub fn run_sdiff(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 14] = [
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
        OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    ];
    let mut opts = CompareOpts::default();
    let mut width = 130usize;
    let mut left_col = false;
    let mut suppress_common = false;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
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
            OptEvent::Option { val, .. } if val == b'i' as i32 => opts.ignore_case = true,
            OptEvent::Option { val, .. } if val == b'E' as i32 => opts.ignore_tab_expansion = true,
            OptEvent::Option { val, .. } if val == b'Z' as i32 => opts.ignore_trailing_space = true,
            OptEvent::Option { val, .. } if val == b'b' as i32 => opts.ignore_space_change = true,
            OptEvent::Option { val, .. } if val == b'W' as i32 => opts.ignore_all_space = true,
            OptEvent::Option { val, .. } if val == b'B' as i32 => opts.ignore_blank_lines = true,
            OptEvent::Option { val, .. } if val == b'a' as i32 => opts.text = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'w' as i32 => {
                width = core::str::from_utf8(a).ok().and_then(|s| s.parse().ok()).unwrap_or(130);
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

    let p1 = operands[0];
    let p2 = operands[1];
    let d1 = if p1 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p1) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, b"diff", p1, e);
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
                emit_path_errno(sys, b"diff", p2, e);
                return 2;
            }
        }
    };

    let (st, out) = diff_file_pair(
        &d1,
        &d2,
        p1,
        p2,
        None,
        None,
        DiffFormat::SideBySide,
        opts,
        width,
        left_col,
        suppress_common,
        b"",
        None,
        None,
    );
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    finish_stdout(sys, program_name, st as i32, 2)
}
