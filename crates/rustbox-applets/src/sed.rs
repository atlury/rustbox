// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::append_strerror;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_core::text_diff::sed_step_match;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked};

const SED_VERSION_TAIL: &[u8] = b"\
 (GNU sed) 4.10
Copyright (C) 2026 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Jay Fenlason, Tom Lord, Ken Pizzini,
Paolo Bonzini, Jim Meyering, and Assaf Gordon.

This sed program was built with SELinux support.
SELinux is disabled on this system.

GNU sed home page: <https://www.gnu.org/software/sed/>.
General help using GNU software: <https://www.gnu.org/gethelp/>.
E-mail bug reports to: <bug-sed@gnu.org>.
";

const SED_USAGE_TAIL: &[u8] = b"\
 [OPTION]... {script-only-if-no-other-script} [input-file]...

  -n, --quiet, --silent
                 suppress automatic printing of pattern space
      --debug
                 annotate program execution
  -e script, --expression=script
                 add the script to the commands to be executed
  -f script-file, --file=script-file
                 add the contents of script-file to the commands to be executed
  --follow-symlinks
                 follow symlinks when processing in place
  -i[SUFFIX], --in-place[=SUFFIX]
                 edit files in place (makes backup if SUFFIX supplied)
  -l N, --line-length=N
                 specify the desired line-wrap length for the 'l' command
  --posix
                 disable all GNU extensions.
  -E, -r, --regexp-extended
                 use extended regular expressions in the script
                 (for portability use POSIX -E).
  -s, --separate
                 consider files as separate rather than as a single,
                 continuous long stream.
      --sandbox
                 operate in sandbox mode (disable e/r/w commands).
  -u, --unbuffered
                 load minimal amounts of data from the input files and flush
                 the output buffers more often
  -z, --null-data
                 separate lines by NUL characters
      --help     display this help and exit
      --version  output version information and exit

If no -e, --expression, -f, or --file option is given, then the first
non-option argument is taken as the sed script to interpret.  All
remaining arguments are names of input files; if no input files are
specified, then the standard input is read.

GNU sed home page: <https://www.gnu.org/software/sed/>.
General help using GNU software: <https://www.gnu.org/gethelp/>.
";

const SED_HELP_EMAIL: &[u8] = b"E-mail bug reports to: <bug-sed@gnu.org>.\n";

const SED_SPECS: [OptSpec<'static>; 18] = [
    OptSpec { long: "binary", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "quiet", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "expression", short: Some(b'e'), arg_kind: OptArgKind::Required, val: b'e' as i32 },
    OptSpec { long: "file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "follow-symlinks", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "in-place", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
    OptSpec { long: "line-length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "posix", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "regexp-extended", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "separate", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "sandbox", short: None, arg_kind: OptArgKind::None, val: 259 },
    OptSpec { long: "unbuffered", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "null-data", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "zero-terminated", short: None, arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

#[derive(Clone)]
enum AddrSpec {
    Line(u32),
    Step(u32, u32),
    Last,
    Regex(CompiledRegex),
}

#[derive(Clone)]
enum AddrRange {
    All,
    One(AddrSpec),
    Two(AddrSpec, AddrSpec),
    Plus(AddrSpec, u32),
}

#[derive(Clone)]
enum SedCmdKind {
    Noop,
    Delete,
    DeleteFirstLine,
    Print,
    PrintFirstLine,
    HoldCopy,
    HoldAppend,
    GetCopy,
    GetAppend,
    Exchange,
    Next,
    NextAppend,
    LineNumber,
    List,
    AppendText(Vec<u8>),
    InsertText(Vec<u8>),
    ChangeText(Vec<u8>),
    ReadFile(Vec<u8>),
    WriteFile(Vec<u8>),
    Label(Vec<u8>),
    Branch(Option<Vec<u8>>),
    BranchSub(Option<Vec<u8>>, bool),
    Quit { code: i32, silent: bool },
    Subst {
        regex: CompiledRegex,
        repl: Vec<u8>,
        global: bool,
        nth: Option<usize>,
        print: bool,
        write_file: Option<Vec<u8>>,
    },
    Translit {
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Block(Vec<usize>),
}

#[derive(Clone)]
struct SedCmd {
    range: AddrRange,
    negated: bool,
    active: bool,
    kind: SedCmdKind,
}

fn emit_usage(sys: &mut dyn Sys, prog: &[u8], to_stderr: bool) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"Usage: ");
    msg.extend_from_slice(prog);
    msg.push(b' ');
    msg.extend_from_slice(SED_USAGE_TAIL);
    if !to_stderr {
        msg.extend_from_slice(SED_HELP_EMAIL);
        if let Err(c) = write_stdout_checked(sys, prog, &msg, 1) {
            return c;
        }
        0
    } else {
        emit_stderr(sys, &msg);
        1
    }
}

fn emit_sed_compile_err(
    sys: &mut dyn Sys,
    prog: &[u8],
    expr_idx: usize,
    char_pos: usize,
    msg: &[u8],
) -> i32 {
    let mut out = Vec::new();
    out.extend_from_slice(prog);
    out.extend_from_slice(format!(": -e expression #{expr_idx}, char {char_pos}: ").as_bytes());
    out.extend_from_slice(msg);
    out.push(b'\n');
    emit_stderr(sys, &out);
    1
}

fn parse_uint_prefix(s: &[u8], pos: &mut usize) -> Option<u32> {
    let start = *pos;
    let mut val = 0u64;
    while *pos < s.len() && s[*pos].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add(u64::from(s[*pos] - b'0'));
        *pos += 1;
    }
    if *pos == start {
        None
    } else {
        Some(val.min(u32::MAX as u64) as u32)
    }
}

fn skip_sed_ws(s: &[u8], pos: &mut usize, include_semi: bool) {
    while *pos < s.len() {
        let b = s[*pos];
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || (include_semi && b == b';') {
            *pos += 1;
        } else if b == b'#' {
            while *pos < s.len() && s[*pos] != b'\n' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
}

fn parse_delimited(
    s: &[u8],
    pos: &mut usize,
    delim: u8,
    keep_escapes: bool,
    s_command: bool,
    is_regex: bool,
    posix_warn: bool,
    prog: &[u8],
    warnings: &mut Vec<u8>,
) -> Result<Vec<u8>, &'static [u8]> {
    let mut out = Vec::new();
    let mut in_bracket = false;
    let mut bracket_first = false;
    while *pos < s.len() {
        let b = s[*pos];
        *pos += 1;
        if b == delim && !in_bracket {
            return Ok(out);
        }
        if is_regex && !in_bracket && b == b'[' {
            in_bracket = true;
            bracket_first = true;
            out.push(b);
            continue;
        }
        if is_regex && in_bracket {
            if b == b'^' && bracket_first {
                out.push(b);
                continue;
            }
            if b == b']' && !bracket_first {
                in_bracket = false;
                out.push(b);
                continue;
            }
            bracket_first = false;
            out.push(b);
            continue;
        }
        if b == b'\\' && *pos < s.len() {
            let nxt = s[*pos];
            *pos += 1;
            if s_command
                && posix_warn
                && nxt != b'&'
                && nxt != b'\\'
                && !nxt.is_ascii_digit()
                && nxt != b'\n'
                && nxt != delim
            {
                warnings.extend_from_slice(prog);
                warnings.extend_from_slice(b": warning: using \"\\");
                warnings.push(nxt);
                warnings.extend_from_slice(b"\" in the 's' command is not portable\n");
            }
            if nxt == delim {
                out.push(delim);
            } else if nxt == b'n' && !keep_escapes {
                out.push(b'\n');
            } else if keep_escapes {
                out.push(b'\\');
                out.push(nxt);
            } else {
                out.push(b'\\');
                out.push(nxt);
            }
            continue;
        }
        out.push(b);
    }
    Err(b"unterminated `s' command")
}

fn parse_addr(
    s: &[u8],
    pos: &mut usize,
    ere: bool,
    posix_warn: bool,
    prog: &[u8],
    warnings: &mut Vec<u8>,
) -> Result<Option<AddrSpec>, &'static [u8]> {
    skip_sed_ws(s, pos, false);
    if *pos >= s.len() {
        return Ok(None);
    }
    if s[*pos].is_ascii_digit() {
        let n = parse_uint_prefix(s, pos).unwrap();
        if *pos < s.len() && s[*pos] == b'~' {
            *pos += 1;
            let step = parse_uint_prefix(s, pos).unwrap_or(0);
            return Ok(Some(AddrSpec::Step(n, step)));
        }
        return Ok(Some(AddrSpec::Line(n)));
    }
    if s[*pos] == b'$' {
        *pos += 1;
        return Ok(Some(AddrSpec::Last));
    }
    let delim = if s[*pos] == b'/' {
        *pos += 1;
        b'/'
    } else if s[*pos] == b'\\' && *pos + 1 < s.len() {
        *pos += 2;
        s[*pos - 1]
    } else {
        return Ok(None);
    };
    let pat = parse_delimited(s, pos, delim, true, false, true, posix_warn, prog, warnings)?;
    let mut icase = false;
    while *pos < s.len() && matches!(s[*pos], b'I' | b'M') {
        if s[*pos] == b'I' {
            icase = true;
        }
        *pos += 1;
    }
    let syn = if ere {
        RegexSyntax::PosixExtendedNewline
    } else {
        RegexSyntax::PosixBasicNewline
    };
    let re = compile_regex_icase(&pat, syn, icase)?;
    Ok(Some(AddrSpec::Regex(re)))
}

fn parse_inline_text(s: &[u8], pos: &mut usize) -> Vec<u8> {
    if *pos < s.len() && s[*pos] == b'\\' {
        *pos += 1;
        if *pos < s.len() && s[*pos] == b'\n' {
            *pos += 1;
        }
    } else {
        while *pos < s.len() && matches!(s[*pos], b' ' | b'\t') {
            *pos += 1;
        }
    }
    let mut out = Vec::new();
    while *pos < s.len() {
        let b = s[*pos];
        *pos += 1;
        if b == b'\n' {
            break;
        }
        if b == b'\\' && *pos < s.len() && s[*pos] == b'\n' {
            *pos += 1;
            out.push(b'\n');
        } else {
            out.push(b);
        }
    }
    out
}

fn parse_word_arg(s: &[u8], pos: &mut usize) -> Vec<u8> {
    while *pos < s.len() && matches!(s[*pos], b' ' | b'\t') {
        *pos += 1;
    }
    let start = *pos;
    while *pos < s.len() && !matches!(s[*pos], b';' | b'\n' | b'\r' | b'}') {
        *pos += 1;
    }
    let mut end = *pos;
    while end > start && matches!(s[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    s[start..end].to_vec()
}

struct CompiledScript {
    cmds: Vec<SedCmd>,
    top: Vec<usize>,
}

fn parse_script_block(
    s: &[u8],
    pos: &mut usize,
    ere: bool,
    sandbox: bool,
    posix_warn: bool,
    prog: &[u8],
    warnings: &mut Vec<u8>,
    cmds: &mut Vec<SedCmd>,
    in_block: bool,
    last_regex: &mut Option<CompiledRegex>,
) -> Result<Vec<usize>, (usize, &'static [u8])> {
    let mut seq = Vec::new();
    loop {
        skip_sed_ws(s, pos, true);
        if *pos >= s.len() {
            if in_block {
                return Err((*pos, b"unexpected EOF"));
            }
            break;
        }
        if s[*pos] == b'}' {
            if !in_block {
                return Err((*pos + 1, b"unexpected `}'"));
            }
            *pos += 1;
            break;
        }
        let a1 = parse_addr(s, pos, ere, posix_warn, prog, warnings).map_err(|e| (*pos, e))?;
        if let Some(AddrSpec::Regex(ref re)) = a1 {
            *last_regex = Some(re.clone());
        }
        let range = if let Some(addr1) = a1 {
            skip_sed_ws(s, pos, false);
            if *pos < s.len() && s[*pos] == b',' {
                *pos += 1;
                skip_sed_ws(s, pos, false);
                if *pos < s.len() && s[*pos] == b'+' {
                    *pos += 1;
                    let cnt = parse_uint_prefix(s, pos).unwrap_or(0);
                    AddrRange::Plus(addr1, cnt)
                } else {
                    let a2 = parse_addr(s, pos, ere, posix_warn, prog, warnings)
                        .map_err(|e| (*pos, e))?
                        .ok_or((*pos, b"missing second address" as &[u8]))?;
                    if let AddrSpec::Regex(ref re) = a2 {
                        *last_regex = Some(re.clone());
                    }
                    AddrRange::Two(addr1, a2)
                }
            } else {
                AddrRange::One(addr1)
            }
        } else {
            AddrRange::All
        };

        let mut negated = false;
        loop {
            skip_sed_ws(s, pos, false);
            if *pos < s.len() && s[*pos] == b'!' {
                negated = !negated;
                *pos += 1;
            } else {
                break;
            }
        }
        if *pos >= s.len() {
            return Err((*pos, b"missing command"));
        }
        let cmd_pos = *pos + 1;
        let cmd_ch = s[*pos];
        *pos += 1;
        let kind = match cmd_ch {
            b'{' => {
                let inner = parse_script_block(
                    s, pos, ere, sandbox, posix_warn, prog, warnings, cmds, true, last_regex,
                )?;
                SedCmdKind::Block(inner)
            }
            b':' => SedCmdKind::Label(parse_word_arg(s, pos)),
            b'b' => {
                let w = parse_word_arg(s, pos);
                SedCmdKind::Branch(if w.is_empty() { None } else { Some(w) })
            }
            b't' => {
                let w = parse_word_arg(s, pos);
                SedCmdKind::BranchSub(if w.is_empty() { None } else { Some(w) }, true)
            }
            b'T' => {
                let w = parse_word_arg(s, pos);
                SedCmdKind::BranchSub(if w.is_empty() { None } else { Some(w) }, false)
            }
            b'd' => SedCmdKind::Delete,
            b'D' => SedCmdKind::DeleteFirstLine,
            b'p' => SedCmdKind::Print,
            b'P' => SedCmdKind::PrintFirstLine,
            b'h' => SedCmdKind::HoldCopy,
            b'H' => SedCmdKind::HoldAppend,
            b'g' => SedCmdKind::GetCopy,
            b'G' => SedCmdKind::GetAppend,
            b'x' => SedCmdKind::Exchange,
            b'n' => SedCmdKind::Next,
            b'N' => SedCmdKind::NextAppend,
            b'=' => SedCmdKind::LineNumber,
            b'l' => {
                let _ = parse_word_arg(s, pos);
                SedCmdKind::List
            }
            b'a' => SedCmdKind::AppendText(parse_inline_text(s, pos)),
            b'i' => SedCmdKind::InsertText(parse_inline_text(s, pos)),
            b'c' => SedCmdKind::ChangeText(parse_inline_text(s, pos)),
            b'r' => {
                if sandbox {
                    return Err((cmd_pos, b"e/r/w commands disabled in sandbox mode"));
                }
                SedCmdKind::ReadFile(parse_word_arg(s, pos))
            }
            b'w' => {
                if sandbox {
                    return Err((cmd_pos, b"e/r/w commands disabled in sandbox mode"));
                }
                SedCmdKind::WriteFile(parse_word_arg(s, pos))
            }
            b'q' | b'Q' => {
                let silent = cmd_ch == b'Q';
                while *pos < s.len() && matches!(s[*pos], b' ' | b'\t') {
                    *pos += 1;
                }
                let code = if let Some(v) = parse_uint_prefix(s, pos) {
                    v as i32
                } else {
                    0
                };
                while *pos < s.len() && matches!(s[*pos], b' ' | b'\t') {
                    *pos += 1;
                }
                if *pos < s.len() && !matches!(s[*pos], b';' | b'\n' | b'\r' | b'}' | b'#') {
                    return Err((*pos + 1, b"extra characters after command"));
                }
                SedCmdKind::Quit { code, silent }
            }
            b's' => {
                if *pos >= s.len() {
                    return Err((*pos, b"unterminated `s' command"));
                }
                let delim = s[*pos];
                *pos += 1;
                let pat = parse_delimited(
                    s, pos, delim, true, true, true, posix_warn, prog, warnings,
                )
                .map_err(|e| (*pos, e))?;
                let repl = parse_delimited(
                    s, pos, delim, true, true, false, posix_warn, prog, warnings,
                )
                .map_err(|e| (*pos, e))?;
                let mut global = false;
                let mut print = false;
                let mut icase = false;
                let mut nth = None;
                let mut write_file = None;
                while *pos < s.len() {
                    let fb = s[*pos];
                    if matches!(fb, b';' | b'\n' | b'\r' | b'}' | b'#') {
                        break;
                    }
                    *pos += 1;
                    match fb {
                        b'g' => global = true,
                        b'p' => print = true,
                        b'i' | b'I' => icase = true,
                        b'1'..=b'9' => {
                            let mut val = usize::from(fb - b'0');
                            while *pos < s.len() && s[*pos].is_ascii_digit() {
                                val = val * 10 + usize::from(s[*pos] - b'0');
                                *pos += 1;
                            }
                            nth = Some(val);
                        }
                        b'w' => {
                            if sandbox {
                                return Err((cmd_pos, b"e/r/w commands disabled in sandbox mode"));
                            }
                            write_file = Some(parse_word_arg(s, pos));
                            break;
                        }
                        b' ' | b'\t' => {}
                        _ => return Err((*pos, b"unknown option to `s'")),
                    }
                }
                let syn = if ere {
                    RegexSyntax::PosixExtendedNewline
                } else {
                    RegexSyntax::PosixBasicNewline
                };
                let regex = if pat.is_empty() {
                    match last_regex {
                        Some(prev) => prev.clone(),
                        None => return Err((*pos, b"no previous regular expression")),
                    }
                } else {
                    let compiled = compile_regex_icase(&pat, syn, icase).map_err(|e| (*pos, e))?;
                    *last_regex = Some(compiled.clone());
                    compiled
                };
                SedCmdKind::Subst {
                    regex,
                    repl,
                    global,
                    nth,
                    print,
                    write_file,
                }
            }
            b'y' => {
                if *pos >= s.len() {
                    return Err((*pos, b"unterminated `y' command"));
                }
                let delim = s[*pos];
                *pos += 1;
                let from = parse_delimited(s, pos, delim, false, false, false, false, prog, warnings)
                    .map_err(|e| (*pos, e))?;
                let to = parse_delimited(s, pos, delim, false, false, false, false, prog, warnings)
                    .map_err(|e| (*pos, e))?;
                if from.len() != to.len() {
                    return Err((*pos, b"strings for `y' command are different lengths"));
                }
                SedCmdKind::Translit { from, to }
            }
            b';' | b'\n' | b'\r' | b'#' => {
                if cmd_ch == b'#' {
                    while *pos < s.len() && s[*pos] != b'\n' {
                        *pos += 1;
                    }
                }
                SedCmdKind::Noop
            }
            _ => return Err((cmd_pos, b"unknown command")),
        };
        let idx = cmds.len();
        cmds.push(SedCmd {
            range,
            negated,
            active: false,
            kind,
        });
        seq.push(idx);
    }
    Ok(seq)
}

fn addr_matches(spec: &AddrSpec, line: u32, is_last: bool, pat: &[u8]) -> bool {
    match spec {
        AddrSpec::Line(n) => line == *n,
        AddrSpec::Step(f, step) => sed_step_match(*f, *step, line),
        AddrSpec::Last => is_last,
        AddrSpec::Regex(re) => re.find_next_captures(pat, 0, true).is_some(),
    }
}

fn eval_addr_range(cmd: &mut SedCmd, line: u32, is_last: bool, pat: &[u8]) -> bool {
    let matched = match &cmd.range {
        AddrRange::All => true,
        AddrRange::One(a) => addr_matches(a, line, is_last, pat),
        AddrRange::Two(a1, a2) => {
            if !cmd.active {
                if addr_matches(a1, line, is_last, pat) {
                    let end_immediately = match a2 {
                        AddrSpec::Line(n2) => line >= *n2,
                        _ => false,
                    };
                    cmd.active = !end_immediately;
                    true
                } else {
                    false
                }
            } else if addr_matches(a2, line, is_last, pat) {
                cmd.active = false;
                true
            } else {
                true
            }
        }
        AddrRange::Plus(a1, n) => {
            if !cmd.active {
                if addr_matches(a1, line, is_last, pat) {
                    if *n > 0 {
                        cmd.active = true;
                    }
                    true
                } else {
                    false
                }
            } else {
                true
            }
        }
    };
    if cmd.negated { !matched } else { matched }
}

fn expand_replacement(repl: &[u8], pat: &[u8], start: usize, end: usize, caps: &[Option<(usize, usize)>], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < repl.len() {
        if repl[i] == b'&' {
            out.extend_from_slice(&pat[start..end]);
            i += 1;
        } else if repl[i] == b'\\' && i + 1 < repl.len() {
            let nxt = repl[i + 1];
            match nxt {
                b'&' | b'\\' => out.push(nxt),
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'0' => out.extend_from_slice(&pat[start..end]),
                b'1'..=b'9' => {
                    let g = usize::from(nxt - b'1');
                    if let Some(Some((gs, ge))) = caps.get(g) {
                        out.extend_from_slice(&pat[*gs..*ge]);
                    }
                }
                _ => {
                    out.push(nxt);
                }
            }
            i += 2;
        } else {
            out.push(repl[i]);
            i += 1;
        }
    }
}

fn apply_subst(
    regex: &CompiledRegex,
    repl: &[u8],
    global: bool,
    nth: Option<usize>,
    pat: &mut Vec<u8>,
) -> bool {
    let target = nth.unwrap_or(1);
    let mut out = Vec::with_capacity(pat.len());
    let mut pos = 0usize;
    let mut occ = 0usize;
    let mut replaced = false;
    let mut last_was_nonempty_end = false;
    while pos <= pat.len() {
        let Some((ms, me, caps)) = regex.find_next_captures(pat, pos, true) else {
            break;
        };
        if last_was_nonempty_end && ms == pos && me == pos {
            if pos < pat.len() {
                out.push(pat[pos]);
                pos += 1;
                last_was_nonempty_end = false;
                continue;
            } else {
                break;
            }
        }
        occ += 1;
        if global || occ == target {
            out.extend_from_slice(&pat[pos..ms]);
            expand_replacement(repl, pat, ms, me, &caps, &mut out);
            replaced = true;
            if !global {
                out.extend_from_slice(&pat[me..]);
                *pat = out;
                return true;
            }
            if ms == me {
                if me < pat.len() {
                    out.push(pat[me]);
                    pos = me + 1;
                } else {
                    pos = me + 1;
                }
                last_was_nonempty_end = false;
            } else {
                pos = me;
                last_was_nonempty_end = true;
            }
        } else {
            let advance = if me == ms { ms + 1 } else { me };
            let copy_end = advance.min(pat.len());
            out.extend_from_slice(&pat[pos..copy_end]);
            pos = advance;
            last_was_nonempty_end = false;
            if !global && occ > target {
                break;
            }
        }
    }
    if replaced {
        if pos <= pat.len() {
            out.extend_from_slice(&pat[pos..]);
        }
        *pat = out;
    }
    replaced
}

fn format_sed_list(pat: &[u8], delim: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in pat {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x07 => out.extend_from_slice(b"\\a"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0x0d => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x0b => out.extend_from_slice(b"\\v"),
            0x20..=0x7e => out.push(b),
            _ => {
                out.push(b'\\');
                out.push(b'0' + ((b >> 6) & 7));
                out.push(b'0' + ((b >> 3) & 7));
                out.push(b'0' + (b & 7));
            }
        }
    }
    out.push(b'$');
    out.push(delim);
    out
}

struct SedVm<'a> {
    sys: &'a mut dyn Sys,
    quiet: bool,
    posix: bool,
    delim: u8,
    cmds: Vec<SedCmd>,
    top: Vec<usize>,
    hold: Vec<u8>,
}

enum CycleControl {
    Continue,
    NextCycle,
    Restart,
    BranchTo(Option<Vec<u8>>),
    Quit(i32),
}

impl<'a> SedVm<'a> {
    fn run_records(
        &mut self,
        records: &[(Vec<u8>, bool)],
        out: &mut Vec<u8>,
    ) -> i32 {
        let mut idx = 0usize;
        while idx < records.len() {
            let line_num = (idx + 1) as u32;
            let is_last = idx + 1 == records.len();
            let mut pat = records[idx].0.clone();
            let mut has_eol = records[idx].1;
            let mut append_queue: Vec<u8> = Vec::new();
            let mut sub_since_read = false;
            let mut suppressed = false;
            let mut quit_code: Option<i32> = None;

            let mut cur_line = line_num;
            let mut cur_last = is_last;

            let seq = self.top.clone();
            let mut target_label: Option<Vec<u8>> = None;
            loop {
                let mut seeking = target_label.clone();
                let ctrl = self.exec_list(
                    &seq,
                    &mut pat,
                    &mut has_eol,
                    &mut cur_line,
                    &mut cur_last,
                    &mut idx,
                    records,
                    &mut append_queue,
                    &mut sub_since_read,
                    &mut suppressed,
                    out,
                    &mut seeking,
                );
                match ctrl {
                    CycleControl::Continue => break,
                    CycleControl::NextCycle => {
                        suppressed = true;
                        break;
                    }
                    CycleControl::Restart => {
                        target_label = None;
                        continue;
                    }
                    CycleControl::BranchTo(lbl) => {
                        if let Some(name) = lbl {
                            target_label = Some(name);
                            continue;
                        }
                        break;
                    }
                    CycleControl::Quit(code) => {
                        quit_code = Some(code);
                        break;
                    }
                }
            }

            if !suppressed && !self.quiet {
                out.extend_from_slice(&pat);
                if has_eol {
                    out.push(self.delim);
                }
            }
            out.extend_from_slice(&append_queue);
            if let Some(code) = quit_code {
                return code;
            }
            idx += 1;
        }
        0
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_list(
        &mut self,
        list: &[usize],
        pat: &mut Vec<u8>,
        has_eol: &mut bool,
        line_num: &mut u32,
        is_last: &mut bool,
        rec_idx: &mut usize,
        records: &[(Vec<u8>, bool)],
        append_queue: &mut Vec<u8>,
        sub_since_read: &mut bool,
        suppressed: &mut bool,
        out: &mut Vec<u8>,
        seeking: &mut Option<Vec<u8>>,
    ) -> CycleControl {
        for &cid in list {
            if let Some(ref target) = *seeking {
                match &self.cmds[cid].kind {
                    SedCmdKind::Label(lbl) if lbl == target => {
                        *seeking = None;
                        continue;
                    }
                    SedCmdKind::Block(inner) => {
                        let inner = inner.clone();
                        let res = self.exec_list(
                            &inner, pat, has_eol, line_num, is_last, rec_idx, records,
                            append_queue, sub_since_read, suppressed, out, seeking,
                        );
                        if seeking.is_none() {
                            if !matches!(res, CycleControl::Continue) {
                                return res;
                            }
                            continue;
                        }
                    }
                    _ => {}
                }
                continue;
            }

            let matches = eval_addr_range(&mut self.cmds[cid], *line_num, *is_last, pat);
            if !matches {
                continue;
            }
            let kind = self.cmds[cid].kind.clone();
            match kind {
                SedCmdKind::Noop | SedCmdKind::Label(_) => {}
                SedCmdKind::Block(inner) => {
                    let res = self.exec_list(
                        &inner, pat, has_eol, line_num, is_last, rec_idx, records,
                        append_queue, sub_since_read, suppressed, out, seeking,
                    );
                    if !matches!(res, CycleControl::Continue) {
                        return res;
                    }
                }
                SedCmdKind::Delete => return CycleControl::NextCycle,
                SedCmdKind::DeleteFirstLine => {
                    if let Some(nl) = pat.iter().position(|&b| b == self.delim) {
                        pat.drain(..=nl);
                        return CycleControl::Restart;
                    }
                    return CycleControl::NextCycle;
                }
                SedCmdKind::Print => {
                    out.extend_from_slice(pat);
                    if *has_eol {
                        out.push(self.delim);
                    }
                }
                SedCmdKind::PrintFirstLine => {
                    if let Some(nl) = pat.iter().position(|&b| b == self.delim) {
                        out.extend_from_slice(&pat[..=nl]);
                    } else {
                        out.extend_from_slice(pat);
                        if *has_eol {
                            out.push(self.delim);
                        }
                    }
                }
                SedCmdKind::HoldCopy => {
                    self.hold.clear();
                    self.hold.extend_from_slice(pat);
                }
                SedCmdKind::HoldAppend => {
                    self.hold.push(self.delim);
                    self.hold.extend_from_slice(pat);
                }
                SedCmdKind::GetCopy => {
                    pat.clear();
                    pat.extend_from_slice(&self.hold);
                }
                SedCmdKind::GetAppend => {
                    pat.push(self.delim);
                    pat.extend_from_slice(&self.hold);
                }
                SedCmdKind::Exchange => core::mem::swap(pat, &mut self.hold),
                SedCmdKind::Next => {
                    if !self.quiet {
                        out.extend_from_slice(pat);
                        if *has_eol {
                            out.push(self.delim);
                        }
                    }
                    out.extend_from_slice(append_queue);
                    append_queue.clear();
                    if *rec_idx + 1 >= records.len() {
                        *suppressed = true;
                        return CycleControl::Quit(0);
                    }
                    *rec_idx += 1;
                    *line_num = (*rec_idx + 1) as u32;
                    *is_last = *rec_idx + 1 == records.len();
                    *pat = records[*rec_idx].0.clone();
                    *has_eol = records[*rec_idx].1;
                    *sub_since_read = false;
                }
                SedCmdKind::NextAppend => {
                    out.extend_from_slice(append_queue);
                    append_queue.clear();
                    if *rec_idx + 1 >= records.len() {
                        if self.posix {
                            *suppressed = true;
                        }
                        return CycleControl::Quit(0);
                    }
                    *rec_idx += 1;
                    *line_num = (*rec_idx + 1) as u32;
                    *is_last = *rec_idx + 1 == records.len();
                    pat.push(self.delim);
                    pat.extend_from_slice(&records[*rec_idx].0);
                    *has_eol = records[*rec_idx].1;
                    *sub_since_read = false;
                }
                SedCmdKind::LineNumber => {
                    out.extend_from_slice(format!("{line_num}").as_bytes());
                    out.push(self.delim);
                }
                SedCmdKind::List => out.extend_from_slice(&format_sed_list(pat, self.delim)),
                SedCmdKind::AppendText(txt) => {
                    append_queue.extend_from_slice(&txt);
                    append_queue.push(self.delim);
                }
                SedCmdKind::InsertText(txt) => {
                    out.extend_from_slice(&txt);
                    out.push(self.delim);
                }
                SedCmdKind::ChangeText(txt) => {
                    out.extend_from_slice(&txt);
                    out.push(self.delim);
                    return CycleControl::NextCycle;
                }
                SedCmdKind::ReadFile(path) => {
                    if let Ok(data) = self.sys.read_file(&path) {
                        append_queue.extend_from_slice(&data);
                    }
                }
                SedCmdKind::WriteFile(path) => {
                    if let Ok(fd) = self.sys.open_write_target(&path, true) {
                        let _ = self.sys.write_fd(fd, pat);
                        if *has_eol {
                            let _ = self.sys.write_fd(fd, &[self.delim]);
                        }
                        let _ = self.sys.close_fd(fd);
                    }
                }
                SedCmdKind::Branch(lbl) => return CycleControl::BranchTo(lbl),
                SedCmdKind::BranchSub(lbl, on_true) => {
                    let cond = *sub_since_read == on_true;
                    *sub_since_read = false;
                    if cond {
                        return CycleControl::BranchTo(lbl);
                    }
                }
                SedCmdKind::Quit { code, silent } => {
                    if silent {
                        *suppressed = true;
                    }
                    return CycleControl::Quit(code);
                }
                SedCmdKind::Subst {
                    regex,
                    repl,
                    global,
                    nth,
                    print,
                    write_file,
                } => {
                    if apply_subst(&regex, &repl, global, nth, pat) {
                        *sub_since_read = true;
                        if print {
                            out.extend_from_slice(pat);
                            if *has_eol {
                                out.push(self.delim);
                            }
                        }
                        if let Some(wpath) = write_file {
                            if let Ok(fd) = self.sys.open_write_target(&wpath, true) {
                                let _ = self.sys.write_fd(fd, pat);
                                if *has_eol {
                                    let _ = self.sys.write_fd(fd, &[self.delim]);
                                }
                                let _ = self.sys.close_fd(fd);
                            }
                        }
                    }
                }
                SedCmdKind::Translit { from, to } => {
                    for b in pat.iter_mut() {
                        if let Some(pos) = from.iter().position(|&f| f == *b) {
                            *b = to[pos];
                        }
                    }
                }
            }
        }
        CycleControl::Continue
    }
}

fn split_records(data: &[u8], delim: u8) -> Vec<(Vec<u8>, bool)> {
    let mut records = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == delim {
            records.push((data[start..i].to_vec(), true));
            start = i + 1;
        }
    }
    if start < data.len() {
        records.push((data[start..].to_vec(), false));
    }
    records
}

fn read_all_stdin(sys: &mut dyn Sys) -> Vec<u8> {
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

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut quiet = false;
    let mut ere = false;
    let mut separate = false;
    let mut sandbox = false;
    let mut posix_flag = false;
    let mut delim = b'\n';
    let mut in_place: Option<Vec<u8>> = None;
    let mut exprs: Vec<Vec<u8>> = Vec::new();
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SED_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(err) => {
            if let Some(first_line_end) = err.stderr.iter().position(|&b| b == b'\n') {
                emit_stderr(sys, &err.stderr[..=first_line_end]);
            }
            return emit_usage(sys, program_name, true);
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, .. } if val == b'n' as i32 => quiet = true,
            OptEvent::Option { val, .. } if val == b'E' as i32 => ere = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => separate = true,
            OptEvent::Option { val: 259, .. } => sandbox = true,
            OptEvent::Option { val, .. } if val == b'z' as i32 => delim = 0,
            OptEvent::Option { val, arg: Some(a) } if val == b'e' as i32 => {
                exprs.push(a.to_vec())
            }
            OptEvent::Option { val, arg: Some(p) } if val == b'f' as i32 => {
                match sys.read_file(p) {
                    Ok(data) => exprs.push(data),
                    Err(e) => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": couldn't open file ");
                        msg.extend_from_slice(p);
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        return 4;
                    }
                }
            }
            OptEvent::Option { val, arg } if val == b'i' as i32 => {
                in_place = Some(arg.map_or_else(Vec::new, |a| a.to_vec()));
                separate = true;
            }
            OptEvent::Option { val, .. } if val == 258 => posix_flag = true,
            OptEvent::Option { val, .. }
                if val == b'b' as i32
                    || val == b'l' as i32
                    || matches!(val, 256 | 257)
                    || val == b'u' as i32 => {}
            OptEvent::Help => return emit_usage(sys, program_name, false),
            OptEvent::Version => {
                let mut msg = Vec::new();
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(SED_VERSION_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                let mut msg = Vec::new();
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(SED_VERSION_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    let mut file_ops = &operands[..];
    if exprs.is_empty() {
        let Some((first, rest)) = operands.split_first() else {
            return emit_usage(sys, program_name, true);
        };
        exprs.push(first.to_vec());
        file_ops = rest;
    }

    let mut full_script = Vec::new();
    for (i, ex) in exprs.iter().enumerate() {
        if i > 0 {
            full_script.push(b'\n');
        }
        full_script.extend_from_slice(ex);
    }

    let mut cmds = Vec::new();
    let mut pos = 0usize;
    let mut last_regex = None;
    let mut warnings = Vec::new();
    let posix_warn = posix_flag || is_posixly_correct(sys);
    let parse_res = parse_script_block(
        &full_script,
        &mut pos,
        ere,
        sandbox,
        posix_warn,
        program_name,
        &mut warnings,
        &mut cmds,
        false,
        &mut last_regex,
    );
    if !warnings.is_empty() {
        emit_stderr(sys, &warnings);
    }
    let top = match parse_res {
        Ok(t) => t,
        Err((cpos, msg)) => return emit_sed_compile_err(sys, program_name, 1, cpos, msg),
    };
    let script = CompiledScript { cmds, top };

    if let Some(ref bak_suffix) = in_place {
        let mut exit_code = 0;
        for &path in file_ops {
            let st = match sys.stat(path, false) {
                Ok(s) => s,
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": can't read ");
                    msg.extend_from_slice(path);
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    exit_code = 2;
                    continue;
                }
            };
            let data = match sys.read_file(path) {
                Ok(d) => d,
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": can't read ");
                    msg.extend_from_slice(path);
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    exit_code = 2;
                    continue;
                }
            };
            if !bak_suffix.is_empty() {
                let mut bak = path.to_vec();
                bak.extend_from_slice(bak_suffix);
                if let Ok(fd) = sys.open_truncate_target(&bak, false) {
                    let _ = sys.ftruncate_fd(fd, 0);
                    let _ = sys.write_fd(fd, &data);
                    let _ = sys.close_fd(fd);
                    let _ = sys.chmod_path(&bak, st.mode & 0o7777);
                }
            }
            let records = split_records(&data, delim);
            let mut out = Vec::new();
            let mut vm = SedVm {
                sys,
                quiet,
                posix: posix_warn,
                delim,
                cmds: script.cmds.clone(),
                top: script.top.clone(),
                hold: Vec::new(),
            };
            let qcode = vm.run_records(&records, &mut out);
            if let Ok(fd) = sys.open_truncate_target(path, false) {
                let _ = sys.ftruncate_fd(fd, 0);
                let _ = sys.write_fd(fd, &out);
                let _ = sys.close_fd(fd);
                let _ = sys.chmod_path(path, st.mode & 0o7777);
            }
            if qcode != 0 {
                exit_code = qcode;
            }
        }
        return exit_code;
    }

    if separate && !file_ops.is_empty() {
        let mut out = Vec::new();
        let mut read_err_code = 0;
        let mut vm = SedVm {
            sys,
            quiet,
            posix: posix_warn,
            delim,
            cmds: script.cmds,
            top: script.top,
            hold: Vec::new(),
        };
        for &path in file_ops {
            let data = if path == b"-" {
                read_all_stdin(vm.sys)
            } else {
                match vm.sys.read_file(path) {
                    Ok(d) => d,
                    Err(e) => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": can't read ");
                        msg.extend_from_slice(path);
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(vm.sys, &msg);
                        read_err_code = 2;
                        continue;
                    }
                }
            };
            let records = split_records(&data, delim);
            let qcode = vm.run_records(&records, &mut out);
            if qcode != 0 {
                if let Err(c) = write_stdout_checked(sys, program_name, &out, 1) {
                    return c;
                }
                return qcode;
            }
            for c in &mut vm.cmds {
                c.active = false;
            }
        }
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 1) {
            return c;
        }
        return finish_stdout(sys, program_name, read_err_code, 1);
    }

    let mut all_records = Vec::new();
    let mut read_err_code = 0;
    if file_ops.is_empty() {
        let data = read_all_stdin(sys);
        all_records.extend(split_records(&data, delim));
    } else {
        for &path in file_ops {
            let data = if path == b"-" {
                read_all_stdin(sys)
            } else {
                match sys.read_file(path) {
                    Ok(d) => d,
                    Err(e) => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": can't read ");
                        msg.extend_from_slice(path);
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        read_err_code = 2;
                        continue;
                    }
                }
            };
            all_records.extend(split_records(&data, delim));
        }
    }

    let mut out = Vec::new();
    let mut vm = SedVm {
        sys,
        quiet,
        posix: posix_warn,
        delim,
        cmds: script.cmds,
        top: script.top,
        hold: Vec::new(),
    };
    let mut code = if all_records.is_empty() && read_err_code != 0 {
        read_err_code
    } else {
        vm.run_records(&all_records, &mut out)
    };
    if code == 0 && read_err_code != 0 {
        code = read_err_code;
    }
    if let Err(c) = write_stdout_checked(sys, program_name, &out, 1) {
        return c;
    }
    finish_stdout(sys, program_name, code, 1)
}
