// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::archive_net_awk::ustar_pad_blocks;
use rustbox_core::diag::format_error;
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{FileKind, FileStat, Sys};

use crate::common::{
    current_locale, emit_stderr, finish_stdout, is_posixly_correct, read_all_stdin,
    write_stdout_checked,
};
use crate::gzip_cmd::gzip_decompress_bytes;

const UTIME_OMIT: i64 = 1_073_741_822;
const USTAR_MAX_OCTAL_7: u64 = 0o777_7777;
const USTAR_MAX_OCTAL_11: u64 = 0o777_7777_7777;
const CPIO_ODC_TRAILER: &[u8] = b"TRAILER!!!";

const SPECS: [OptSpec<'static>; 21] = [
    OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
    OptSpec { long: "", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    OptSpec { long: "", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum PaxMode {
    List,
    Read,
    Write,
    Copy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArchiveFormat {
    Ustar,
    Pax,
    Cpio,
    CpioNewc,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SymlinkPolicy {
    Physical,
    CmdlineOnly,
    Logical,
}

#[derive(Clone, Copy)]
struct PrivFlags {
    preserve_atime: bool,
    preserve_mtime: bool,
    preserve_mode: bool,
    preserve_owner: bool,
}

impl Default for PrivFlags {
    fn default() -> Self {
        Self {
            preserve_atime: true,
            preserve_mtime: true,
            preserve_mode: false,
            preserve_owner: false,
        }
    }
}

#[derive(Clone)]
struct SubstRule {
    regex: CompiledRegex,
    repl: Vec<u8>,
    global: bool,
    print_stderr: bool,
    symlink_mode: Option<bool>,
}

#[derive(Default)]
struct PaxOptArgs {
    delete_patterns: Vec<Vec<u8>>,
    times: bool,
    linkdata: bool,
    global_kws: Vec<(Vec<u8>, Vec<u8>)>,
    per_file_kws: Vec<(Vec<u8>, Vec<u8>)>,
    exthdr_name: Option<Vec<u8>>,
    globexthdr_name: Option<Vec<u8>>,
    listopt: Option<Vec<u8>>,
    invalid_action: Option<Vec<u8>>,
}

struct PaxOpts<'a> {
    mode: PaxMode,
    append: bool,
    blocksize: Option<usize>,
    complement: bool,
    no_descend: bool,
    archive: Option<&'a [u8]>,
    symlink_policy: SymlinkPolicy,
    interactive: bool,
    keep_existing: bool,
    hardlink_copy: bool,
    first_match: bool,
    privs: PrivFlags,
    substs: Vec<SubstRule>,
    preserve_read_atime: bool,
    update: bool,
    verbose: bool,
    format: ArchiveFormat,
    format_explicit: bool,
    same_dev: bool,
    opt_args: PaxOptArgs,
    operands: Vec<&'a [u8]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Regular,
    HardLink,
    Symlink,
    CharDev,
    BlockDev,
    Dir,
    Fifo,
    Socket,
}

impl EntryKind {
    fn from_typeflag(tf: u8) -> Self {
        match tf {
            b'1' => Self::HardLink,
            b'2' => Self::Symlink,
            b'3' => Self::CharDev,
            b'4' => Self::BlockDev,
            b'5' => Self::Dir,
            b'6' => Self::Fifo,
            _ => Self::Regular,
        }
    }

    fn to_typeflag(self) -> u8 {
        match self {
            Self::Regular | Self::Socket => b'0',
            Self::HardLink => b'1',
            Self::Symlink => b'2',
            Self::CharDev => b'3',
            Self::BlockDev => b'4',
            Self::Dir => b'5',
            Self::Fifo => b'6',
        }
    }

    fn from_mode(mode: u32) -> Self {
        match mode & 0o170000 {
            0o040000 => Self::Dir,
            0o120000 => Self::Symlink,
            0o010000 => Self::Fifo,
            0o020000 => Self::CharDev,
            0o060000 => Self::BlockDev,
            0o140000 => Self::Socket,
            _ => Self::Regular,
        }
    }

    fn s_ifmt(self) -> u32 {
        match self {
            Self::Regular | Self::HardLink => 0o100000,
            Self::Dir => 0o040000,
            Self::Symlink => 0o120000,
            Self::Fifo => 0o010000,
            Self::CharDev => 0o020000,
            Self::BlockDev => 0o060000,
            Self::Socket => 0o140000,
        }
    }
}

#[derive(Clone)]
struct ArchiveEntry {
    path: Vec<u8>,
    mode: u32,
    kind: EntryKind,
    uid: u32,
    gid: u32,
    uname: Vec<u8>,
    gname: Vec<u8>,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    atime: Option<(i64, i64)>,
    devmajor: u32,
    devminor: u32,
    linkname: Vec<u8>,
    nlink: u64,
    dev: u64,
    ino: u64,
    data: Vec<u8>,
    ext_attrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [-dv] [-c|-n] [-H|-L] [-o options]... [-f archive] [-s replstr]... [pattern...]\n",
        "       pax -r [-c|-n] [-dikuv] [-H|-L] [-f archive] [-o options]... [-p string]... [-s replstr]... [pattern...]\n",
        "       pax -w [-dituvX] [-H|-L] [-b blocksize] [[-a] [-f archive]] [-o options]... [-s replstr]... [-x format] [file...]\n",
        "       pax -r -w [-dikltuvX] [-H|-L] [-o options]... [-p string]... [-s replstr]... [file...] directory\n",
    ).as_bytes());
    out
}

fn emit_diag(sys: &mut dyn Sys, prog: &[u8], errno: Option<i32>, msg: &[u8]) {
    let formatted = format_error(prog, errno, msg);
    emit_stderr(sys, &formatted);
}

fn parse_positive_usize(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let (num_bytes, mult) = match bytes.last().copied() {
        Some(b'b') => (&bytes[..bytes.len() - 1], 512usize),
        Some(b'k') => (&bytes[..bytes.len() - 1], 1024usize),
        _ => (bytes, 1usize),
    };
    if num_bytes.is_empty() || !num_bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let s = core::str::from_utf8(num_bytes).ok()?;
    let val = s.parse::<usize>().ok()?;
    let total = val.checked_mul(mult)?;
    if total == 0 { None } else { Some(total) }
}

fn parse_priv_string(s: &[u8], privs: &mut PrivFlags) -> Result<(), &'static [u8]> {
    for &b in s {
        match b {
            b'a' => privs.preserve_atime = false,
            b'm' => privs.preserve_mtime = false,
            b'p' => privs.preserve_mode = true,
            b'o' => privs.preserve_owner = true,
            b'e' => {
                privs.preserve_atime = true;
                privs.preserve_mtime = true;
                privs.preserve_mode = true;
                privs.preserve_owner = true;
            }
            _ => return Err(b"invalid -p privilege character"),
        }
    }
    Ok(())
}

fn upsert_kw(list: &mut Vec<(Vec<u8>, Vec<u8>)>, key: Vec<u8>, val: Vec<u8>) {
    if let Some(existing) = list.iter_mut().find(|(k, _)| *k == key) {
        existing.1 = val;
    } else {
        list.push((key, val));
    }
}

fn parse_o_option(arg: &[u8], opt_args: &mut PaxOptArgs) -> Result<(), &'static [u8]> {
    let mut i = 0usize;
    while i < arg.len() {
        while i < arg.len() && (arg[i] == b',' || arg[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= arg.len() {
            break;
        }
        // Check listopt=format: consumes the remainder of the -o argument verbatim.
        if arg[i..].starts_with(b"listopt=") {
            let val = &arg[i + 8..];
            match &mut opt_args.listopt {
                Some(buf) => buf.extend_from_slice(val),
                None => opt_args.listopt = Some(val.to_vec()),
            }
            break;
        }
        // Scan keyword up to ':', '=', or ','
        let kstart = i;
        while i < arg.len() && arg[i] != b'=' && arg[i] != b':' && arg[i] != b',' {
            i += 1;
        }
        let key = &arg[kstart..i];
        if key.is_empty() {
            return Err(b"invalid empty keyword in -o option");
        }
        let mut is_colon_eq = false;
        let mut has_value = false;
        let mut val = Vec::new();
        if i < arg.len() && arg[i] == b':' {
            if i + 1 >= arg.len() || arg[i + 1] != b'=' {
                return Err(b"expected ':=' in -o option");
            }
            is_colon_eq = true;
            has_value = true;
            i += 2;
        } else if i < arg.len() && arg[i] == b'=' {
            has_value = true;
            i += 1;
        }
        if has_value {
            while i < arg.len() {
                if arg[i] == b'\\' && i + 1 < arg.len() && arg[i + 1] == b',' {
                    val.push(b',');
                    i += 2;
                } else if arg[i] == b',' {
                    i += 1;
                    break;
                } else {
                    val.push(arg[i]);
                    i += 1;
                }
            }
        } else if i < arg.len() && arg[i] == b',' {
            i += 1;
        }

        if !has_value {
            match key {
                b"times" => opt_args.times = true,
                b"linkdata" => opt_args.linkdata = true,
                _ => return Err(b"unknown flag keyword in -o option"),
            }
        } else if !is_colon_eq {
            match key {
                b"delete" => opt_args.delete_patterns.push(val),
                b"exthdr.name" => opt_args.exthdr_name = Some(val),
                b"globexthdr.name" => opt_args.globexthdr_name = Some(val),
                b"invalid" => opt_args.invalid_action = Some(val),
                _ => upsert_kw(&mut opt_args.global_kws, key.to_vec(), val),
            }
        } else {
            upsert_kw(&mut opt_args.per_file_kws, key.to_vec(), val);
        }
    }
    Ok(())
}

fn parse_subst_expr(spec: &[u8]) -> Result<SubstRule, &'static [u8]> {
    if spec.len() < 3 {
        return Err(b"invalid -s substitution expression");
    }
    let delim = spec[0];
    if delim == b'\n' || delim == b'\\' {
        return Err(b"invalid delimiter in -s expression");
    }

    let mut i = 1usize;
    let mut old = Vec::new();
    let mut in_bracket = false;
    let mut found_mid = false;
    while i < spec.len() {
        let b = spec[i];
        if b == b'\\' && i + 1 < spec.len() {
            let next = spec[i + 1];
            if next == delim {
                old.push(delim);
            } else {
                old.push(b'\\');
                old.push(next);
            }
            i += 2;
            continue;
        }
        if !in_bracket && b == delim {
            found_mid = true;
            i += 1;
            break;
        }
        if b == b'[' && !in_bracket {
            in_bracket = true;
            old.push(b);
            i += 1;
            if i < spec.len() && (spec[i] == b'^' || spec[i] == b'!') {
                old.push(spec[i]);
                i += 1;
            }
            if i < spec.len() && spec[i] == b']' {
                old.push(b']');
                i += 1;
            }
            continue;
        }
        if b == b']' && in_bracket {
            in_bracket = false;
        }
        old.push(b);
        i += 1;
    }
    if !found_mid {
        return Err(b"unterminated pattern in -s expression");
    }

    let mut new_pat = Vec::new();
    let mut found_end = false;
    while i < spec.len() {
        let b = spec[i];
        if b == b'\\' && i + 1 < spec.len() {
            let next = spec[i + 1];
            if next == delim {
                new_pat.push(delim);
            } else {
                new_pat.push(b'\\');
                new_pat.push(next);
            }
            i += 2;
            continue;
        }
        if b == delim {
            found_end = true;
            i += 1;
            break;
        }
        new_pat.push(b);
        i += 1;
    }
    if !found_end {
        return Err(b"unterminated replacement in -s expression");
    }

    let mut global = false;
    let mut print_stderr = false;
    let mut symlink_mode = None;
    for &flag in &spec[i..] {
        match flag {
            b'g' => global = true,
            b'p' => print_stderr = true,
            b's' => symlink_mode = Some(false),
            b'S' => symlink_mode = Some(true),
            _ => return Err(b"invalid flag in -s expression"),
        }
    }

    let regex = compile_regex(&old, RegexSyntax::PosixBasicNewline)
        .map_err(|_| &b"invalid regular expression in -s"[..])?;

    Ok(SubstRule {
        regex,
        repl: new_pat,
        global,
        print_stderr,
        symlink_mode,
    })
}

fn expand_replacement(
    repl: &[u8],
    hay: &[u8],
    mstart: usize,
    mend: usize,
    caps: &[Option<(usize, usize)>],
    out: &mut Vec<u8>,
) {
    let mut i = 0usize;
    while i < repl.len() {
        let b = repl[i];
        if b == b'&' {
            out.extend_from_slice(&hay[mstart..mend]);
            i += 1;
        } else if b == b'\\' && i + 1 < repl.len() {
            let next = repl[i + 1];
            match next {
                b'1'..=b'9' => {
                    let idx = (next - b'1') as usize;
                    if let Some(Some((cs, ce))) = caps.get(idx) {
                        out.extend_from_slice(&hay[*cs..*ce]);
                    }
                }
                b'0' => out.extend_from_slice(&hay[mstart..mend]),
                b'&' | b'\\' => out.push(next),
                other => out.push(other),
            }
            i += 2;
        } else {
            out.push(b);
            i += 1;
        }
    }
}

fn apply_subst_rule(rule: &SubstRule, input: &[u8]) -> Option<Vec<u8>> {
    let first = rule.regex.find_next_captures(input, 0, true)?;
    let mut out = Vec::with_capacity(input.len());
    let (mut mstart, mut mend, mut caps) = first;
    let mut last_end = 0usize;

    loop {
        out.extend_from_slice(&input[last_end..mstart]);
        expand_replacement(&rule.repl, input, mstart, mend, &caps, &mut out);
        if !rule.global {
            out.extend_from_slice(&input[mend..]);
            break;
        }
        let search_from = if mend > mstart {
            last_end = mend;
            mend
        } else if mend < input.len() {
            out.push(input[mend]);
            last_end = mend + 1;
            mend + 1
        } else {
            break;
        };
        if search_from > input.len() {
            break;
        }
        match rule.regex.find_next_captures(input, search_from, true) {
            Some(next) => {
                mstart = next.0;
                mend = next.1;
                caps = next.2;
            }
            None => {
                out.extend_from_slice(&input[last_end..]);
                break;
            }
        }
    }
    Some(out)
}

fn apply_substs(
    rules: &[SubstRule],
    input: &[u8],
    is_symlink_target: bool,
    sys: &mut dyn Sys,
) -> Vec<u8> {
    for rule in rules {
        if is_symlink_target && rule.symlink_mode != Some(true) {
            continue;
        }
        if let Some(replaced) = apply_subst_rule(rule, input) {
            if rule.print_stderr {
                let mut msg = Vec::with_capacity(input.len() + replaced.len() + 6);
                msg.extend_from_slice(input);
                msg.extend_from_slice(b" >> ");
                msg.extend_from_slice(&replaced);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
            }
            return replaced;
        }
    }
    input.to_vec()
}

fn prompt_interactive(sys: &mut dyn Sys, name: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    let fd = sys.open_file_rdwr(b"/dev/tty").map_err(|_| ())?;
    let mut prompt = Vec::with_capacity(name.len() + 24);
    prompt.extend_from_slice(b"ATTENTION: ");
    prompt.extend_from_slice(name);
    prompt.extend_from_slice(b"\nRename (enter new name, '.' to keep, empty to skip): ");
    if sys.write_fd(fd, &prompt).is_err() {
        let _ = sys.close_fd(fd);
        return Err(());
    }
    let mut line = Vec::new();
    let mut buf = [0u8; 1];
    let mut saw_any = false;
    loop {
        match sys.read_fd(fd, &mut buf) {
            Ok(0) => {
                let _ = sys.close_fd(fd);
                if !saw_any {
                    return Err(());
                }
                break;
            }
            Ok(_) => {
                saw_any = true;
                if buf[0] == b'\n' {
                    break;
                }
                line.push(buf[0]);
            }
            Err(_) => {
                let _ = sys.close_fd(fd);
                return Err(());
            }
        }
    }
    let _ = sys.close_fd(fd);
    if line.is_empty() {
        Ok(None)
    } else if line == b"." {
        Ok(Some(name.to_vec()))
    } else {
        Ok(Some(line))
    }
}

fn trim_trailing_slashes(path: &[u8]) -> &[u8] {
    if path == b"/" {
        return path;
    }
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    &path[..end]
}

fn path_matches_pattern_direct(pat: &[u8], member: &[u8], no_descend: bool) -> bool {
    let norm_pat = trim_trailing_slashes(pat);
    let norm_member = trim_trailing_slashes(member);
    if fnmatch_noflags(norm_pat, norm_member) {
        return true;
    }
    if !no_descend {
        for (idx, &b) in norm_member.iter().enumerate() {
            if b == b'/' && idx > 0 && fnmatch_noflags(norm_pat, &norm_member[..idx]) {
                return true;
            }
        }
    }
    false
}

struct PatternSelector<'a> {
    patterns: &'a [&'a [u8]],
    complement: bool,
    no_descend: bool,
    first_match: bool,
    // For -n: None = unmatched; Some(Vec::new()) = non-dir exhausted; Some(dir) = matched dir prefix
    matched_roots: Vec<Option<Vec<u8>>>,
}

impl<'a> PatternSelector<'a> {
    fn new(patterns: &'a [&'a [u8]], complement: bool, no_descend: bool, first_match: bool) -> Self {
        Self {
            patterns,
            complement,
            no_descend,
            first_match,
            matched_roots: vec![None; patterns.len()],
        }
    }

    fn matches_prelim(&self, member: &[u8]) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        let norm_member = trim_trailing_slashes(member);
        let mut hit = false;
        if self.first_match {
            for (idx, pat) in self.patterns.iter().enumerate() {
                match &self.matched_roots[idx] {
                    None => {
                        if path_matches_pattern_direct(pat, norm_member, self.no_descend) {
                            hit = true;
                            break;
                        }
                    }
                    Some(dir) if !dir.is_empty() && !self.no_descend => {
                        if norm_member.starts_with(dir.as_slice())
                            && norm_member.get(dir.len()) == Some(&b'/')
                        {
                            hit = true;
                            break;
                        }
                    }
                    Some(_) => {}
                }
            }
        } else {
            hit = self
                .patterns
                .iter()
                .any(|pat| path_matches_pattern_direct(pat, norm_member, self.no_descend));
        }
        if self.complement { !hit } else { hit }
    }

    fn record_accepted(&mut self, member: &[u8], is_dir: bool) {
        if !self.first_match || self.patterns.is_empty() {
            return;
        }
        let norm_member = trim_trailing_slashes(member);
        for (idx, pat) in self.patterns.iter().enumerate() {
            if self.matched_roots[idx].is_none()
                && path_matches_pattern_direct(pat, norm_member, self.no_descend)
            {
                if is_dir && !self.no_descend {
                    self.matched_roots[idx] = Some(norm_member.to_vec());
                } else {
                    self.matched_roots[idx] = Some(Vec::new());
                }
            }
        }
    }
}

fn cstr(src: &[u8]) -> &[u8] {
    let len = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    &src[..len]
}

fn parse_octal_slice(src: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    let mut saw_digit = false;
    for &b in src {
        if b == 0 || b == b' ' {
            if saw_digit {
                break;
            }
            continue;
        }
        if matches!(b, b'0'..=b'7') {
            saw_digit = true;
            v = v.checked_shl(3)?.checked_add((b - b'0') as u64)?;
        } else {
            return None;
        }
    }
    Some(v)
}

fn parse_hex_slice(src: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for &b in src {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            b'A'..=b'F' => (b - b'A' + 10) as u64,
            _ => return None,
        };
        v = v.checked_shl(4)?.checked_add(d)?;
    }
    Some(v)
}

fn write_octal_nul(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let mut v = val;
    for i in (0..width).rev() {
        dst[i] = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    dst[width] = 0;
}

fn write_octal_fixed(dst: &mut [u8], mut val: u64) {
    for i in (0..dst.len()).rev() {
        dst[i] = b'0' + (val & 7) as u8;
        val >>= 3;
    }
}

fn verify_tar_checksum(hdr: &[u8]) -> bool {
    let Some(expected) = parse_octal_slice(&hdr[148..156]) else {
        return false;
    };
    let mut unsigned_sum = 0u32;
    let mut signed_sum = 0i32;
    for (idx, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&idx) {
            unsigned_sum += b' ' as u32;
            signed_sum += b' ' as i32;
        } else {
            unsigned_sum += b as u32;
            signed_sum += (b as i8) as i32;
        }
    }
    expected == unsigned_sum as u64 || (signed_sum >= 0 && expected == signed_sum as u64)
}

fn maybe_decompress_archive(raw: Vec<u8>) -> Result<Vec<u8>, &'static [u8]> {
    if raw.starts_with(b"\x1f\x8b") {
        if let Ok(decompressed) = gzip_decompress_bytes(&raw) {
            return Ok(decompressed);
        }
    }
    if raw.len() >= 6
        && !raw.starts_with(b"070707")
        && !raw.starts_with(b"070701")
        && !raw.starts_with(b"070702")
        && !(raw.len() >= 512 && (&raw[257..262] == b"ustar" || verify_tar_checksum(&raw[..512])))
    {
        let cmf = raw[0];
        let flg = raw[1];
        if (cmf & 0x0f) == 8
            && (cmf >> 4) <= 7
            && ((((cmf as u16) << 8) | (flg as u16)) % 31 == 0)
        {
            if let Ok(decompressed) = zlib_decompress(&raw, 256 * 1024 * 1024) {
                return Ok(decompressed);
            }
        }
    }
    Ok(raw)
}

fn detect_archive_format(data: &[u8]) -> Result<Option<ArchiveFormat>, &'static [u8]> {
    if data.is_empty() {
        return Ok(None);
    }
    if data.starts_with(b"070707") {
        return Ok(Some(ArchiveFormat::Cpio));
    }
    if data.starts_with(b"070701") || data.starts_with(b"070702") {
        return Ok(Some(ArchiveFormat::CpioNewc));
    }
    if data.len() >= 512 {
        let hdr = &data[..512];
        if hdr.iter().all(|&b| b == 0) {
            return Ok(Some(ArchiveFormat::Ustar));
        }
        if &hdr[257..262] == b"ustar" || verify_tar_checksum(hdr) {
            return Ok(Some(ArchiveFormat::Ustar));
        }
    }
    Err(b"unrecognized archive format")
}

fn parse_pax_records(payload: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, &'static [u8]> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let rem = &payload[pos..];
        let Some(sp) = rem.iter().position(|&b| b == b' ') else {
            return Err(b"malformed pax extended header record");
        };
        let len_str = core::str::from_utf8(&rem[..sp])
            .map_err(|_| &b"invalid pax record length"[..])?;
        let rec_len = len_str
            .parse::<usize>()
            .map_err(|_| &b"invalid pax record length"[..])?;
        if rec_len < sp + 3 || pos + rec_len > payload.len() || payload[pos + rec_len - 1] != b'\n'
        {
            return Err(b"invalid pax extended header length");
        }
        let body = &payload[pos + sp + 1..pos + rec_len - 1];
        let Some(eq) = body.iter().position(|&b| b == b'=') else {
            return Err(b"missing '=' in pax extended header record");
        };
        records.push((body[..eq].to_vec(), body[eq + 1..].to_vec()));
        pos += rec_len;
    }
    Ok(records)
}

fn parse_pax_time(val: &[u8]) -> Option<(i64, i64)> {
    if val.is_empty() {
        return None;
    }
    let (neg, digits) = if val[0] == b'-' {
        (true, &val[1..])
    } else {
        (false, val)
    };
    let dot = digits.iter().position(|&b| b == b'.');
    let sec_bytes = dot.map(|d| &digits[..d]).unwrap_or(digits);
    if sec_bytes.is_empty() || !sec_bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sec_abs = core::str::from_utf8(sec_bytes).ok()?.parse::<i64>().ok()?;
    let mut nsec = 0i64;
    if let Some(d) = dot {
        let frac = &digits[d + 1..];
        if !frac.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut mul = 100_000_000i64;
        for &b in frac.iter().take(9) {
            nsec += ((b - b'0') as i64) * mul;
            mul /= 10;
        }
    }
    if !neg {
        Some((sec_abs, nsec))
    } else if nsec == 0 {
        Some((-sec_abs, 0))
    } else {
        // Negative fractional time truncated toward -infinity: e.g. -1.25 -> (-2, 750_000_000)
        Some((-sec_abs - 1, 1_000_000_000 - nsec))
    }
}

fn format_pax_time(sec: i64, nsec: i64) -> Vec<u8> {
    let mut s = sec;
    let mut ns = nsec;
    if ns >= 1_000_000_000 {
        s += ns / 1_000_000_000;
        ns %= 1_000_000_000;
    } else if ns < 0 {
        let borrow = (-ns + 999_999_999) / 1_000_000_000;
        s -= borrow;
        ns += borrow * 1_000_000_000;
    }
    if ns == 0 {
        return format!("{s}").into_bytes();
    }
    let (neg, disp_s, disp_ns) = if s < 0 {
        // e.g. s=-1, ns=250_000_000 => -0.75
        (true, -(s + 1), 1_000_000_000 - ns)
    } else {
        (false, s, ns)
    };
    let mut frac = format!("{disp_ns:09}").into_bytes();
    while frac.last() == Some(&b'0') {
        frac.pop();
    }
    let mut out = Vec::new();
    if neg {
        out.push(b'-');
    }
    out.extend_from_slice(format!("{disp_s}.").as_bytes());
    out.extend_from_slice(&frac);
    out
}

fn decimal_len(mut n: usize) -> usize {
    let mut d = 1;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

fn format_pax_record(key: &[u8], val: &[u8]) -> Vec<u8> {
    let body_len = 1 + key.len() + 1 + val.len() + 1;
    let mut digits = 1usize;
    let total = loop {
        let cand = digits + body_len;
        let actual = decimal_len(cand);
        if actual == digits {
            break cand;
        }
        digits = actual;
    };
    let mut rec = Vec::with_capacity(total);
    rec.extend_from_slice(format!("{total} ").as_bytes());
    rec.extend_from_slice(key);
    rec.push(b'=');
    rec.extend_from_slice(val);
    rec.push(b'\n');
    rec
}

fn is_deleted_kw(key: &[u8], delete_patterns: &[Vec<u8>]) -> bool {
    delete_patterns.iter().any(|p| fnmatch_noflags(p, key))
}

fn resolve_pax_attr<'a>(
    key: &[u8],
    opt_args: &'a PaxOptArgs,
    file_ext: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    global_ext: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Option<&'a [u8]> {
    if is_deleted_kw(key, &opt_args.delete_patterns) {
        return None;
    }
    // POSIX read-mode precedence:
    // 1. delete=, 2. -o kw:= (empty), 3. -o kw:=val, 4. typeflag x,
    // 5. -o kw=val, 6. typeflag g, 7. ustar header (handled by caller on None).
    if let Some((_, val)) = opt_args.per_file_kws.iter().rfind(|(k, _)| k.as_slice() == key) {
        return if val.is_empty() { None } else { Some(val.as_slice()) };
    }
    if let Some(opt_val) = file_ext.get(key) {
        return opt_val.as_deref();
    }
    if let Some((_, val)) = opt_args.global_kws.iter().rfind(|(k, _)| k.as_slice() == key) {
        return if val.is_empty() { None } else { Some(val.as_slice()) };
    }
    if let Some(opt_val) = global_ext.get(key) {
        return opt_val.as_deref();
    }
    None
}

fn is_attr_cleared(
    key: &[u8],
    opt_args: &PaxOptArgs,
    file_ext: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    global_ext: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> bool {
    if is_deleted_kw(key, &opt_args.delete_patterns) {
        return true;
    }
    if let Some((_, val)) = opt_args.per_file_kws.iter().rfind(|(k, _)| k.as_slice() == key) {
        return val.is_empty();
    }
    if let Some(opt_val) = file_ext.get(key) {
        return opt_val.is_none();
    }
    if let Some((_, val)) = opt_args.global_kws.iter().rfind(|(k, _)| k.as_slice() == key) {
        return val.is_empty();
    }
    if let Some(opt_val) = global_ext.get(key) {
        return opt_val.is_none();
    }
    false
}

fn parse_ustar_or_pax(
    data: &[u8],
    opt_args: &PaxOptArgs,
) -> Result<(Vec<ArchiveEntry>, usize), &'static [u8]> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    let mut eof_off = data.len();
    let mut global_ext: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let mut file_ext: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let mut gnu_long_name: Option<Vec<u8>> = None;
    let mut gnu_long_link: Option<Vec<u8>> = None;

    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            eof_off = off;
            break;
        }
        if !verify_tar_checksum(hdr) {
            return Err(b"invalid tar/ustar header checksum");
        }
        off += 512;

        let typeflag = hdr[156];
        let mut raw_name = cstr(&hdr[0..100]).to_vec();
        let pfx = cstr(&hdr[345..500]);
        if !pfx.is_empty() && !matches!(typeflag, b'x' | b'g' | b'L' | b'K') {
            let mut full = pfx.to_vec();
            full.push(b'/');
            full.extend_from_slice(&raw_name);
            raw_name = full;
        }

        let hdr_mode = parse_octal_slice(&hdr[100..108]).unwrap_or(0) as u32;
        let hdr_uid = parse_octal_slice(&hdr[108..116]).unwrap_or(0) as u32;
        let hdr_gid = parse_octal_slice(&hdr[116..124]).unwrap_or(0) as u32;
        let hdr_size = parse_octal_slice(&hdr[124..136]).unwrap_or(0);
        let hdr_mtime = parse_octal_slice(&hdr[136..148]).unwrap_or(0) as i64;
        let hdr_link = cstr(&hdr[157..257]).to_vec();
        let hdr_uname = cstr(&hdr[265..297]).to_vec();
        let hdr_gname = cstr(&hdr[297..329]).to_vec();
        let hdr_devmajor = parse_octal_slice(&hdr[329..337]).unwrap_or(0) as u32;
        let hdr_devminor = parse_octal_slice(&hdr[337..345]).unwrap_or(0) as u32;

        if typeflag == b'x' || typeflag == b'X' {
            let sz = hdr_size as usize;
            if off.checked_add(sz).is_none_or(|e| e > data.len()) {
                return Err(b"truncated pax extended header");
            }
            let payload = &data[off..off + sz];
            off = off.saturating_add(ustar_pad_blocks(sz));
            for (k, v) in parse_pax_records(payload)? {
                if v.is_empty() {
                    file_ext.insert(k, None);
                } else {
                    file_ext.insert(k, Some(v));
                }
            }
            continue;
        }

        if typeflag == b'g' {
            let sz = hdr_size as usize;
            if off.checked_add(sz).is_none_or(|e| e > data.len()) {
                return Err(b"truncated pax global extended header");
            }
            let payload = &data[off..off + sz];
            off = off.saturating_add(ustar_pad_blocks(sz));
            for (k, v) in parse_pax_records(payload)? {
                if v.is_empty() {
                    global_ext.insert(k, None);
                } else {
                    global_ext.insert(k, Some(v));
                }
            }
            continue;
        }

        if typeflag == b'L' || typeflag == b'K' {
            let sz = hdr_size as usize;
            if off.checked_add(sz).is_none_or(|e| e > data.len()) {
                return Err(b"truncated GNU long name header");
            }
            let payload = cstr(&data[off..off + sz]).to_vec();
            off = off.saturating_add(ustar_pad_blocks(sz));
            if typeflag == b'L' {
                gnu_long_name = Some(payload);
            } else {
                gnu_long_link = Some(payload);
            }
            continue;
        }

        let size = match resolve_pax_attr(b"size", opt_args, &file_ext, &global_ext) {
            Some(v) => core::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(hdr_size),
            None => hdr_size,
        };

        let sz_usize = usize::try_from(size).map_err(|_| &b"archive entry too large"[..])?;
        if off.checked_add(sz_usize).is_none_or(|e| e > data.len()) {
            return Err(b"truncated archive entry data");
        }
        let payload = data[off..off + sz_usize].to_vec();
        off = off.saturating_add(ustar_pad_blocks(sz_usize));

        let path = resolve_pax_attr(b"path", opt_args, &file_ext, &global_ext)
            .map(|v| v.to_vec())
            .or_else(|| gnu_long_name.take())
            .unwrap_or(raw_name);

        let linkname = if is_attr_cleared(b"linkpath", opt_args, &file_ext, &global_ext) {
            Vec::new()
        } else {
            resolve_pax_attr(b"linkpath", opt_args, &file_ext, &global_ext)
                .map(|v| v.to_vec())
                .or_else(|| gnu_long_link.take())
                .unwrap_or(hdr_link)
        };

        let uid = match resolve_pax_attr(b"uid", opt_args, &file_ext, &global_ext) {
            Some(v) => core::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(hdr_uid),
            None => hdr_uid,
        };
        let gid = match resolve_pax_attr(b"gid", opt_args, &file_ext, &global_ext) {
            Some(v) => core::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(hdr_gid),
            None => hdr_gid,
        };
        let uname = if is_attr_cleared(b"uname", opt_args, &file_ext, &global_ext) {
            Vec::new()
        } else {
            resolve_pax_attr(b"uname", opt_args, &file_ext, &global_ext)
                .map(|v| v.to_vec())
                .unwrap_or(hdr_uname)
        };
        let gname = if is_attr_cleared(b"gname", opt_args, &file_ext, &global_ext) {
            Vec::new()
        } else {
            resolve_pax_attr(b"gname", opt_args, &file_ext, &global_ext)
                .map(|v| v.to_vec())
                .unwrap_or(hdr_gname)
        };
        let (mtime_sec, mtime_nsec) =
            match resolve_pax_attr(b"mtime", opt_args, &file_ext, &global_ext) {
                Some(v) => parse_pax_time(v).unwrap_or((hdr_mtime, 0)),
                None => (hdr_mtime, 0),
            };
        let atime = resolve_pax_attr(b"atime", opt_args, &file_ext, &global_ext)
            .and_then(parse_pax_time);

        let mut ext_attrs = BTreeMap::new();
        for (k, v_opt) in &global_ext {
            if !is_deleted_kw(k, &opt_args.delete_patterns) {
                if let Some(v) = v_opt {
                    ext_attrs.insert(k.clone(), v.clone());
                }
            }
        }
        for (k, v_opt) in &file_ext {
            if !is_deleted_kw(k, &opt_args.delete_patterns) {
                match v_opt {
                    Some(v) => {
                        ext_attrs.insert(k.clone(), v.clone());
                    }
                    None => {
                        ext_attrs.remove(k);
                    }
                }
            }
        }
        file_ext.clear();

        let kind = EntryKind::from_typeflag(typeflag);
        entries.push(ArchiveEntry {
            path,
            mode: hdr_mode & 0o7777,
            kind,
            uid,
            gid,
            uname,
            gname,
            size,
            mtime_sec,
            mtime_nsec,
            atime,
            devmajor: hdr_devmajor,
            devminor: hdr_devminor,
            linkname,
            nlink: 1,
            dev: 0,
            ino: 0,
            data: payload,
            ext_attrs,
        });
    }

    Ok((entries, eof_off))
}

fn resolve_cpio_hardlinks(entries: &mut [ArchiveEntry]) {
    let mut groups: BTreeMap<(u64, u64), Vec<usize>> = BTreeMap::new();
    for (idx, e) in entries.iter().enumerate() {
        if e.nlink > 1 && e.kind == EntryKind::Regular {
            groups.entry((e.dev, e.ino)).or_default().push(idx);
        }
    }
    for indices in groups.into_values() {
        if indices.len() < 2 {
            continue;
        }
        // Find which member carries the data (if any); in odc cpio it may be the last or first.
        let data_idx = indices
            .iter()
            .copied()
            .find(|&i| !entries[i].data.is_empty() || entries[i].size > 0)
            .unwrap_or(indices[0]);
        if data_idx != indices[0] {
            let data = core::mem::take(&mut entries[data_idx].data);
            let sz = entries[data_idx].size;
            entries[indices[0]].data = data;
            entries[indices[0]].size = sz;
            entries[data_idx].size = 0;
        }
        let primary_path = entries[indices[0]].path.clone();
        for &idx in &indices[1..] {
            entries[idx].kind = EntryKind::HardLink;
            entries[idx].linkname = primary_path.clone();
            entries[idx].data.clear();
            entries[idx].size = 0;
        }
    }
}

fn parse_cpio_odc(data: &[u8]) -> Result<(Vec<ArchiveEntry>, usize), &'static [u8]> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    let mut trailer_off = data.len();

    while off + 76 <= data.len() {
        let hdr = &data[off..off + 76];
        if &hdr[0..6] != b"070707" {
            return Err(b"invalid cpio 070707 header");
        }
        let header_off = off;
        let c_dev = parse_octal_slice(&hdr[6..12]).ok_or(&b"invalid cpio c_dev"[..])?;
        let c_ino = parse_octal_slice(&hdr[12..18]).ok_or(&b"invalid cpio c_ino"[..])?;
        let c_mode = parse_octal_slice(&hdr[18..24]).ok_or(&b"invalid cpio c_mode"[..])? as u32;
        let c_uid = parse_octal_slice(&hdr[24..30]).ok_or(&b"invalid cpio c_uid"[..])? as u32;
        let c_gid = parse_octal_slice(&hdr[30..36]).ok_or(&b"invalid cpio c_gid"[..])? as u32;
        let c_nlink = parse_octal_slice(&hdr[36..42]).ok_or(&b"invalid cpio c_nlink"[..])?;
        let c_rdev = parse_octal_slice(&hdr[42..48]).ok_or(&b"invalid cpio c_rdev"[..])?;
        let c_mtime = parse_octal_slice(&hdr[48..59]).ok_or(&b"invalid cpio c_mtime"[..])? as i64;
        let c_namesize = parse_octal_slice(&hdr[59..65]).ok_or(&b"invalid cpio c_namesize"[..])? as usize;
        let c_filesize = parse_octal_slice(&hdr[65..76]).ok_or(&b"invalid cpio c_filesize"[..])?;
        off += 76;

        if c_namesize == 0 || off + c_namesize > data.len() {
            return Err(b"truncated cpio pathname");
        }
        let name = cstr(&data[off..off + c_namesize]).to_vec();
        off += c_namesize;

        let fsize = usize::try_from(c_filesize).map_err(|_| &b"cpio entry too large"[..])?;
        if off.checked_add(fsize).is_none_or(|e| e > data.len()) {
            return Err(b"truncated cpio file data");
        }
        let payload = data[off..off + fsize].to_vec();
        off += fsize;

        if name == CPIO_ODC_TRAILER {
            trailer_off = header_off;
            break;
        }

        let kind = EntryKind::from_mode(c_mode);
        let (linkname, file_data) = if kind == EntryKind::Symlink {
            (payload, Vec::new())
        } else {
            (Vec::new(), payload)
        };
        entries.push(ArchiveEntry {
            path: name,
            mode: c_mode & 0o7777,
            kind,
            uid: c_uid,
            gid: c_gid,
            uname: Vec::new(),
            gname: Vec::new(),
            size: c_filesize,
            mtime_sec: c_mtime,
            mtime_nsec: 0,
            atime: None,
            devmajor: ((c_rdev >> 8) & 0xff) as u32,
            devminor: (c_rdev & 0xff) as u32,
            linkname,
            nlink: c_nlink,
            dev: c_dev,
            ino: c_ino,
            data: file_data,
            ext_attrs: BTreeMap::new(),
        });
    }
    resolve_cpio_hardlinks(&mut entries);
    Ok((entries, trailer_off))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn parse_cpio_newc(data: &[u8]) -> Result<(Vec<ArchiveEntry>, usize), &'static [u8]> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    let mut trailer_off = data.len();

    while off + 110 <= data.len() {
        let hdr = &data[off..off + 110];
        if &hdr[0..6] != b"070701" && &hdr[0..6] != b"070702" {
            return Err(b"invalid cpio newc header");
        }
        let header_off = off;
        let c_ino = parse_hex_slice(&hdr[6..14]).ok_or(&b"invalid cpio newc c_ino"[..])?;
        let c_mode = parse_hex_slice(&hdr[14..22]).ok_or(&b"invalid cpio newc c_mode"[..])? as u32;
        let c_uid = parse_hex_slice(&hdr[22..30]).ok_or(&b"invalid cpio newc c_uid"[..])? as u32;
        let c_gid = parse_hex_slice(&hdr[30..38]).ok_or(&b"invalid cpio newc c_gid"[..])? as u32;
        let c_nlink = parse_hex_slice(&hdr[38..46]).ok_or(&b"invalid cpio newc c_nlink"[..])?;
        let c_mtime = parse_hex_slice(&hdr[46..54]).ok_or(&b"invalid cpio newc c_mtime"[..])? as i64;
        let c_filesize = parse_hex_slice(&hdr[54..62]).ok_or(&b"invalid cpio newc c_filesize"[..])?;
        let c_devmajor = parse_hex_slice(&hdr[62..70]).ok_or(&b"invalid cpio newc devmajor"[..])?;
        let c_devminor = parse_hex_slice(&hdr[70..78]).ok_or(&b"invalid cpio newc devminor"[..])?;
        let c_rdevmajor =
            parse_hex_slice(&hdr[78..86]).ok_or(&b"invalid cpio newc rdevmajor"[..])? as u32;
        let c_rdevminor =
            parse_hex_slice(&hdr[86..94]).ok_or(&b"invalid cpio newc rdevminor"[..])? as u32;
        let c_namesize =
            parse_hex_slice(&hdr[94..102]).ok_or(&b"invalid cpio newc c_namesize"[..])? as usize;
        off += 110;

        if c_namesize == 0 || off + c_namesize > data.len() {
            return Err(b"truncated cpio newc pathname");
        }
        let name = cstr(&data[off..off + c_namesize]).to_vec();
        off = header_off + align4(110 + c_namesize);
        if off > data.len() {
            return Err(b"truncated cpio newc name padding");
        }

        let fsize = usize::try_from(c_filesize).map_err(|_| &b"cpio entry too large"[..])?;
        if off.checked_add(fsize).is_none_or(|e| e > data.len()) {
            return Err(b"truncated cpio newc file data");
        }
        let payload = data[off..off + fsize].to_vec();
        off += align4(fsize);

        if name == CPIO_ODC_TRAILER {
            trailer_off = header_off;
            break;
        }

        let kind = EntryKind::from_mode(c_mode);
        let (linkname, file_data) = if kind == EntryKind::Symlink {
            (payload, Vec::new())
        } else {
            (Vec::new(), payload)
        };
        entries.push(ArchiveEntry {
            path: name,
            mode: c_mode & 0o7777,
            kind,
            uid: c_uid,
            gid: c_gid,
            uname: Vec::new(),
            gname: Vec::new(),
            size: c_filesize,
            mtime_sec: c_mtime,
            mtime_nsec: 0,
            atime: None,
            devmajor: c_rdevmajor,
            devminor: c_rdevminor,
            linkname,
            nlink: c_nlink,
            dev: (c_devmajor << 32) | c_devminor,
            ino: c_ino,
            data: file_data,
            ext_attrs: BTreeMap::new(),
        });
    }
    resolve_cpio_hardlinks(&mut entries);
    Ok((entries, trailer_off))
}

fn read_archive_entries(
    raw: Vec<u8>,
    opt_args: &PaxOptArgs,
) -> Result<(Option<ArchiveFormat>, Vec<ArchiveEntry>, usize, Vec<u8>), &'static [u8]> {
    let data = maybe_decompress_archive(raw)?;
    let fmt = detect_archive_format(&data)?;
    let (entries, eof_off) = match fmt {
        None => (Vec::new(), 0),
        Some(ArchiveFormat::Cpio) => parse_cpio_odc(&data)?,
        Some(ArchiveFormat::CpioNewc) => parse_cpio_newc(&data)?,
        Some(ArchiveFormat::Ustar | ArchiveFormat::Pax) => parse_ustar_or_pax(&data, opt_args)?,
    };
    Ok((fmt, entries, eof_off, data))
}

fn split_ustar_path(path: &[u8]) -> Option<(&[u8], &[u8])> {
    if path.len() <= 100 {
        return Some((b"", path));
    }
    if path.len() > 256 {
        return None;
    }
    for (idx, &b) in path.iter().enumerate() {
        if b == b'/' && idx > 0 && idx <= 155 {
            let name = &path[idx + 1..];
            if !name.is_empty() && name.len() <= 100 {
                return Some((&path[..idx], name));
            }
        }
    }
    None
}

fn is_portable_name_bytes(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| b >= 0x20 && b <= 0x7e)
}

fn is_alnum_bytes(s: &[u8]) -> bool {
    s.iter().all(|b| b.is_ascii_alphanumeric())
}

fn format_ustar_header(
    name: &[u8],
    prefix: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    linkname: &[u8],
    uname: &[u8],
    gname: &[u8],
    devmajor: u32,
    devminor: u32,
) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nlen = name.len().min(100);
    hdr[..nlen].copy_from_slice(&name[..nlen]);
    write_octal_nul(&mut hdr[100..108], (mode & 0o7777) as u64);
    write_octal_nul(&mut hdr[108..116], (uid as u64).min(USTAR_MAX_OCTAL_7));
    write_octal_nul(&mut hdr[116..124], (gid as u64).min(USTAR_MAX_OCTAL_7));
    write_octal_nul(&mut hdr[124..136], size.min(USTAR_MAX_OCTAL_11));
    write_octal_nul(&mut hdr[136..148], mtime.max(0) as u64);
    hdr[156] = typeflag;
    let llen = linkname.len().min(100);
    hdr[157..157 + llen].copy_from_slice(&linkname[..llen]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let ulen = uname.len().min(31);
    hdr[265..265 + ulen].copy_from_slice(&uname[..ulen]);
    let glen = gname.len().min(31);
    hdr[297..297 + glen].copy_from_slice(&gname[..glen]);
    write_octal_nul(&mut hdr[329..337], devmajor as u64);
    write_octal_nul(&mut hdr[337..345], devminor as u64);
    let plen = prefix.len().min(155);
    hdr[345..345 + plen].copy_from_slice(&prefix[..plen]);

    hdr[148..156].fill(b' ');
    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let chk = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    hdr
}

fn expand_exthdr_template(
    tmpl: &[u8],
    file_path: &[u8],
    pid: i32,
    seq: usize,
) -> Vec<u8> {
    let (dir, base) = match file_path.iter().rposition(|&b| b == b'/') {
        Some(0) => (&b"/"[..], &file_path[1..]),
        Some(pos) => (&file_path[..pos], &file_path[pos + 1..]),
        None => (&b"."[..], file_path),
    };
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tmpl.len() {
        if tmpl[i] == b'%' && i + 1 < tmpl.len() {
            match tmpl[i + 1] {
                b'd' => out.extend_from_slice(dir),
                b'f' => out.extend_from_slice(base),
                b'p' => out.extend_from_slice(format!("{pid}").as_bytes()),
                b'n' => out.extend_from_slice(format!("{seq}").as_bytes()),
                b'%' => out.push(b'%'),
                other => {
                    out.push(b'%');
                    out.push(other);
                }
            }
            i += 2;
        } else {
            out.push(tmpl[i]);
            i += 1;
        }
    }
    if out.len() > 100 {
        out.truncate(100);
    }
    out
}

fn write_ustar_or_pax_archive(
    entries: &[ArchiveEntry],
    is_pax: bool,
    opt_args: &PaxOptArgs,
    pid: i32,
    tmpdir: &[u8],
    sys: &mut dyn Sys,
    prog: &[u8],
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut had_err = false;

    if is_pax && !opt_args.global_kws.is_empty() {
        let mut g_payload = Vec::new();
        for (k, v) in &opt_args.global_kws {
            if !is_deleted_kw(k, &opt_args.delete_patterns) {
                g_payload.extend_from_slice(&format_pax_record(k, v));
            }
        }
        if !g_payload.is_empty() {
            let default_tmpl = [tmpdir, b"/GlobalHead.%p.%n"].concat();
            let tmpl = opt_args.globexthdr_name.as_deref().unwrap_or(&default_tmpl);
            let gname = expand_exthdr_template(tmpl, b"", pid, 1);
            let (gpfx, gbase) = split_ustar_path(&gname).unwrap_or((b"", &gname[..gname.len().min(100)]));
            let ghdr = format_ustar_header(
                gbase,
                gpfx,
                0o644,
                0,
                0,
                g_payload.len() as u64,
                0,
                b'g',
                b"",
                b"",
                b"",
                0,
                0,
            );
            out.extend_from_slice(&ghdr);
            out.extend_from_slice(&g_payload);
            let padded = ustar_pad_blocks(g_payload.len());
            if padded > g_payload.len() {
                out.resize(out.len() + (padded - g_payload.len()), 0);
            }
        }
    }

    for entry in entries {
        if !is_pax && entry.kind == EntryKind::Socket {
            let mut msg = entry.path.clone();
            msg.extend_from_slice(b": cannot archive socket in ustar format");
            emit_diag(sys, prog, None, &msg);
            had_err = true;
            continue;
        }

        let mut ext_records = Vec::new();
        let split = split_ustar_path(&entry.path);

        if !is_pax {
            let Some((prefix, name)) = split else {
                let mut msg = entry.path.clone();
                msg.extend_from_slice(b": pathname too long for ustar format");
                emit_diag(sys, prog, None, &msg);
                had_err = true;
                continue;
            };
            if entry.linkname.len() > 100 {
                let mut msg = entry.path.clone();
                msg.extend_from_slice(b": linkname too long for ustar format");
                emit_diag(sys, prog, None, &msg);
                had_err = true;
                continue;
            }
            if entry.size > USTAR_MAX_OCTAL_11 {
                let mut msg = entry.path.clone();
                msg.extend_from_slice(b": file size too large for ustar format");
                emit_diag(sys, prog, None, &msg);
                had_err = true;
                continue;
            }
            let data_slice = match entry.kind {
                EntryKind::Regular => entry.data.as_slice(),
                _ => b"",
            };
            let hdr = format_ustar_header(
                name,
                prefix,
                entry.mode,
                entry.uid,
                entry.gid,
                data_slice.len() as u64,
                entry.mtime_sec,
                entry.kind.to_typeflag(),
                &entry.linkname,
                &entry.uname,
                &entry.gname,
                entry.devmajor,
                entry.devminor,
            );
            out.extend_from_slice(&hdr);
            if !data_slice.is_empty() {
                out.extend_from_slice(data_slice);
                let padded = ustar_pad_blocks(data_slice.len());
                if padded > data_slice.len() {
                    out.resize(out.len() + (padded - data_slice.len()), 0);
                }
            }
            continue;
        }

        // pax format: collect any needed extended header records.
        let mut add_rec = |k: &[u8], v: &[u8]| {
            if !is_deleted_kw(k, &opt_args.delete_patterns) {
                ext_records.extend_from_slice(&format_pax_record(k, v));
            }
        };

        for (k, v) in &opt_args.per_file_kws {
            add_rec(k, v);
        }

        let needs_path_ext = split.is_none() || !is_portable_name_bytes(&entry.path);
        if needs_path_ext {
            add_rec(b"path", &entry.path);
        }
        if !entry.linkname.is_empty()
            && (entry.linkname.len() > 100 || !is_portable_name_bytes(&entry.linkname))
        {
            add_rec(b"linkpath", &entry.linkname);
        }
        let data_slice = match entry.kind {
            EntryKind::Regular => entry.data.as_slice(),
            EntryKind::HardLink if opt_args.linkdata => entry.data.as_slice(),
            _ => b"",
        };
        let actual_size = data_slice.len() as u64;
        if actual_size > USTAR_MAX_OCTAL_11 {
            add_rec(b"size", format!("{actual_size}").as_bytes());
        }
        if (entry.uid as u64) > USTAR_MAX_OCTAL_7 {
            add_rec(b"uid", format!("{}", entry.uid).as_bytes());
        }
        if (entry.gid as u64) > USTAR_MAX_OCTAL_7 {
            add_rec(b"gid", format!("{}", entry.gid).as_bytes());
        }
        if !entry.uname.is_empty() && (entry.uname.len() > 31 || !is_alnum_bytes(&entry.uname)) {
            add_rec(b"uname", &entry.uname);
        }
        if !entry.gname.is_empty() && (entry.gname.len() > 31 || !is_alnum_bytes(&entry.gname)) {
            add_rec(b"gname", &entry.gname);
        }
        if opt_args.times
            || entry.mtime_sec < 0
            || (entry.mtime_sec as u64) > USTAR_MAX_OCTAL_11
            || entry.mtime_nsec != 0
        {
            add_rec(b"mtime", &format_pax_time(entry.mtime_sec, entry.mtime_nsec));
        }
        if opt_args.times {
            let (asec, ansec) = entry.atime.unwrap_or((entry.mtime_sec, entry.mtime_nsec));
            add_rec(b"atime", &format_pax_time(asec, ansec));
        }

        if !ext_records.is_empty() {
            let tmpl = opt_args
                .exthdr_name
                .as_deref()
                .unwrap_or(b"%d/PaxHeaders.%p/%f");
            let xname = expand_exthdr_template(tmpl, &entry.path, pid, 0);
            let (xpfx, xbase) =
                split_ustar_path(&xname).unwrap_or((b"", &xname[..xname.len().min(100)]));
            let xhdr = format_ustar_header(
                xbase,
                xpfx,
                0o644,
                0,
                0,
                ext_records.len() as u64,
                entry.mtime_sec,
                b'x',
                b"",
                b"",
                b"",
                0,
                0,
            );
            out.extend_from_slice(&xhdr);
            out.extend_from_slice(&ext_records);
            let padded = ustar_pad_blocks(ext_records.len());
            if padded > ext_records.len() {
                out.resize(out.len() + (padded - ext_records.len()), 0);
            }
        }

        let (prefix, name) = split.unwrap_or_else(|| {
            let tail_start = entry.path.len().saturating_sub(100);
            (b"", &entry.path[tail_start..])
        });
        let link_trunc = &entry.linkname[..entry.linkname.len().min(100)];
        let hdr = format_ustar_header(
            name,
            prefix,
            entry.mode,
            entry.uid,
            entry.gid,
            actual_size,
            entry.mtime_sec,
            entry.kind.to_typeflag(),
            link_trunc,
            &entry.uname,
            &entry.gname,
            entry.devmajor,
            entry.devminor,
        );
        out.extend_from_slice(&hdr);
        if !data_slice.is_empty() {
            out.extend_from_slice(data_slice);
            let padded = ustar_pad_blocks(data_slice.len());
            if padded > data_slice.len() {
                out.resize(out.len() + (padded - data_slice.len()), 0);
            }
        }
    }

    out.resize(out.len() + 1024, 0);
    (out, had_err)
}

fn write_cpio_odc_archive(entries: &[ArchiveEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ino_map: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    let mut next_ino = 1u64;

    // Pre-assign unique 18-bit inode numbers for hardlink groups and regular entries.
    let mut link_counts: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    for e in entries {
        if e.dev != 0 || e.ino != 0 {
            let key = (e.dev, e.ino);
            *link_counts.entry(key).or_insert(0) += 1;
        }
    }

    for entry in entries {
        let c_ino = if entry.dev != 0 || entry.ino != 0 {
            *ino_map.entry((entry.dev, entry.ino)).or_insert_with(|| {
                let id = next_ino;
                next_ino += 1;
                id
            })
        } else {
            let id = next_ino;
            next_ino += 1;
            id
        };
        let c_dev = 1u64;
        let c_nlink = if entry.dev != 0 || entry.ino != 0 {
            link_counts.get(&(entry.dev, entry.ino)).copied().unwrap_or(1).max(entry.nlink)
        } else {
            entry.nlink.max(1)
        };
        let c_mode = (entry.kind.s_ifmt() | (entry.mode & 0o7777)) as u64;
        let payload: &[u8] = match entry.kind {
            EntryKind::Symlink => &entry.linkname,
            EntryKind::Regular => &entry.data,
            EntryKind::HardLink => b"",
            _ => b"",
        };
        let c_namesize = (entry.path.len() + 1) as u64;
        let c_filesize = payload.len() as u64;
        let c_rdev = ((entry.devmajor as u64 & 0xff) << 8) | (entry.devminor as u64 & 0xff);

        let mut hdr = [b'0'; 76];
        hdr[0..6].copy_from_slice(b"070707");
        write_octal_fixed(&mut hdr[6..12], c_dev & 0o77_7777);
        write_octal_fixed(&mut hdr[12..18], c_ino & 0o77_7777);
        write_octal_fixed(&mut hdr[18..24], c_mode & 0o77_7777);
        write_octal_fixed(&mut hdr[24..30], (entry.uid as u64) & 0o77_7777);
        write_octal_fixed(&mut hdr[30..36], (entry.gid as u64) & 0o77_7777);
        write_octal_fixed(&mut hdr[36..42], c_nlink & 0o77_7777);
        write_octal_fixed(&mut hdr[42..48], c_rdev & 0o77_7777);
        write_octal_fixed(&mut hdr[48..59], entry.mtime_sec.max(0) as u64);
        write_octal_fixed(&mut hdr[59..65], c_namesize & 0o77_7777);
        write_octal_fixed(&mut hdr[65..76], c_filesize & 0o777_7777_7777);

        out.extend_from_slice(&hdr);
        out.extend_from_slice(&entry.path);
        out.push(0);
        out.extend_from_slice(payload);
    }

    let mut tr = [b'0'; 76];
    tr[0..6].copy_from_slice(b"070707");
    write_octal_fixed(&mut tr[36..42], 1);
    write_octal_fixed(&mut tr[59..65], (CPIO_ODC_TRAILER.len() + 1) as u64);
    out.extend_from_slice(&tr);
    out.extend_from_slice(CPIO_ODC_TRAILER);
    out.push(0);

    let rem = out.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    out
}

fn format_mode_string(mode: u32, kind: EntryKind) -> [u8; 10] {
    let mut m = [b'-'; 10];
    m[0] = match kind {
        EntryKind::Dir => b'd',
        EntryKind::Symlink => b'l',
        EntryKind::CharDev => b'c',
        EntryKind::BlockDev => b'b',
        EntryKind::Fifo => b'p',
        EntryKind::Socket => b's',
        EntryKind::Regular | EntryKind::HardLink => b'-',
    };
    let bits = [
        (0o400, b'r'),
        (0o200, b'w'),
        (0o100, b'x'),
        (0o040, b'r'),
        (0o020, b'w'),
        (0o010, b'x'),
        (0o004, b'r'),
        (0o002, b'w'),
        (0o001, b'x'),
    ];
    for (idx, &(mask, ch)) in bits.iter().enumerate() {
        if (mode & mask) != 0 {
            m[idx + 1] = ch;
        }
    }
    if (mode & 0o4000) != 0 {
        m[3] = if (mode & 0o100) != 0 { b's' } else { b'S' };
    }
    if (mode & 0o2000) != 0 {
        m[6] = if (mode & 0o010) != 0 { b's' } else { b'S' };
    }
    if (mode & 0o1000) != 0 {
        m[9] = if (mode & 0o001) != 0 { b't' } else { b'T' };
    }
    m
}

fn format_ls_time(sec: i64, now_sec: i64) -> Vec<u8> {
    let (y, mon, d, hh, mm, _) = unix_to_ymd_hms_utc(sec);
    let mon_s = core::str::from_utf8(MONTH_ABBR[(mon as usize).saturating_sub(1).min(11)])
        .unwrap_or("Jan");
    let six_months = 180 * 86400;
    if (now_sec - sec).abs() > six_months && now_sec > 0 {
        format!("{mon_s} {d:2}  {y:4}").into_bytes()
    } else {
        format!("{mon_s} {d:2} {hh:02}:{mm:02}").into_bytes()
    }
}

fn format_verbose_line(entry: &ArchiveEntry, display_name: &[u8], link_display: &[u8], now_sec: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let mode_str = format_mode_string(entry.mode, entry.kind);
    out.extend_from_slice(&mode_str);
    out.extend_from_slice(format!(" {:2} ", entry.nlink.max(1)).as_bytes());

    if !entry.uname.is_empty() {
        out.extend_from_slice(&entry.uname);
    } else {
        out.extend_from_slice(format!("{}", entry.uid).as_bytes());
    }
    out.push(b' ');
    if !entry.gname.is_empty() {
        out.extend_from_slice(&entry.gname);
    } else {
        out.extend_from_slice(format!("{}", entry.gid).as_bytes());
    }
    out.push(b' ');

    match entry.kind {
        EntryKind::CharDev | EntryKind::BlockDev => {
            out.extend_from_slice(format!("{:3}, {:3}", entry.devmajor, entry.devminor).as_bytes());
        }
        _ => {
            out.extend_from_slice(format!("{:8}", entry.size).as_bytes());
        }
    }
    out.push(b' ');
    out.extend_from_slice(&format_ls_time(entry.mtime_sec, now_sec));
    out.push(b' ');
    out.extend_from_slice(display_name);
    match entry.kind {
        EntryKind::Symlink => {
            out.extend_from_slice(b" -> ");
            out.extend_from_slice(link_display);
        }
        EntryKind::HardLink => {
            out.extend_from_slice(b" == ");
            out.extend_from_slice(link_display);
        }
        _ => {}
    }
    out.push(b'\n');
    out
}

fn get_keyword_bytes(entry: &ArchiveEntry, display_name: &[u8], kw: &[u8]) -> Option<Vec<u8>> {
    if let Some(v) = entry.ext_attrs.get(kw) {
        return Some(v.clone());
    }
    match kw {
        b"path" | b"name" | b"c_name" => Some(display_name.to_vec()),
        b"prefix" => Some(Vec::new()),
        b"mode" | b"c_mode" => Some(format!("{:o}", entry.mode).into_bytes()),
        b"uid" | b"c_uid" => Some(format!("{}", entry.uid).into_bytes()),
        b"gid" | b"c_gid" => Some(format!("{}", entry.gid).into_bytes()),
        b"uname" => Some(entry.uname.clone()),
        b"gname" => Some(entry.gname.clone()),
        b"size" | b"c_filesize" => Some(format!("{}", entry.size).into_bytes()),
        b"mtime" | b"c_mtime" => Some(format!("{}", entry.mtime_sec).into_bytes()),
        b"atime" => Some(format!("{}", entry.atime.map(|t| t.0).unwrap_or(entry.mtime_sec)).into_bytes()),
        b"linkname" | b"linkpath" => Some(entry.linkname.clone()),
        b"devmajor" => Some(format!("{}", entry.devmajor).into_bytes()),
        b"devminor" => Some(format!("{}", entry.devminor).into_bytes()),
        _ => None,
    }
}

fn format_listopt_line(fmt: &[u8], entry: &ArchiveEntry, display_name: &[u8], link_display: &[u8], now_sec: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'\\' && i + 1 < fmt.len() {
            match fmt[i + 1] {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'\\' => out.push(b'\\'),
                other => out.push(other),
            }
            i += 2;
            continue;
        }
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i < fmt.len() && fmt[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }
        let mut left_align = false;
        while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            if fmt[i] == b'-' {
                left_align = true;
            }
            i += 1;
        }
        let mut width: Option<usize> = None;
        let wstart = i;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            i += 1;
        }
        if i > wstart {
            width = core::str::from_utf8(&fmt[wstart..i]).ok().and_then(|s| s.parse().ok());
        }
        let mut prec: Option<usize> = None;
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            let pstart = i;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                i += 1;
            }
            prec = if i > pstart {
                core::str::from_utf8(&fmt[pstart..i]).ok().and_then(|s| s.parse().ok())
            } else {
                Some(0)
            };
        }
        let mut kw_spec: Option<&[u8]> = None;
        if i < fmt.len() && fmt[i] == b'(' {
            if let Some(close_rel) = fmt[i + 1..].iter().position(|&b| b == b')') {
                kw_spec = Some(&fmt[i + 1..i + 1 + close_rel]);
                i = i + 1 + close_rel + 1;
            }
        }
        if i >= fmt.len() {
            break;
        }
        let conv = fmt[i];
        i += 1;
        let mut rendered = match conv {
            b'M' => format_mode_string(entry.mode, entry.kind).to_vec(),
            b'T' => {
                let kw = kw_spec
                    .and_then(|s| s.split(|&b| b == b'=').next())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(b"mtime");
                let sec = if kw == b"atime" {
                    entry.atime.map(|t| t.0).unwrap_or(entry.mtime_sec)
                } else {
                    entry.mtime_sec
                };
                format_ls_time(sec, now_sec)
            }
            b'D' => {
                if matches!(entry.kind, EntryKind::CharDev | EntryKind::BlockDev) {
                    format!("{}, {}", entry.devmajor, entry.devminor).into_bytes()
                } else if let Some(kw) = kw_spec {
                    get_keyword_bytes(entry, display_name, kw).unwrap_or_else(|| b" ".to_vec())
                } else {
                    b" ".to_vec()
                }
            }
            b'F' => {
                if let Some(kws) = kw_spec {
                    let mut parts = Vec::new();
                    for part_kw in kws.split(|&b| b == b',') {
                        if let Some(v) = get_keyword_bytes(entry, display_name, part_kw) {
                            if !v.is_empty() {
                                if !parts.is_empty() {
                                    parts.push(b'/');
                                }
                                parts.extend_from_slice(&v);
                            }
                        }
                    }
                    parts
                } else {
                    display_name.to_vec()
                }
            }
            b'L' => {
                let base = kw_spec
                    .and_then(|kw| get_keyword_bytes(entry, display_name, kw))
                    .unwrap_or_else(|| display_name.to_vec());
                if entry.kind == EntryKind::Symlink {
                    let mut v = base;
                    v.extend_from_slice(b" -> ");
                    v.extend_from_slice(link_display);
                    v
                } else {
                    base
                }
            }
            b's' | b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                let kw = kw_spec.unwrap_or(b"name");
                get_keyword_bytes(entry, display_name, kw).unwrap_or_default()
            }
            _ => Vec::new(),
        };
        if let Some(p) = prec {
            if rendered.len() > p {
                rendered.truncate(p);
            }
        }
        if let Some(w) = width {
            if rendered.len() < w {
                let pad = w - rendered.len();
                if left_align {
                    out.extend_from_slice(&rendered);
                    out.resize(out.len() + pad, b' ');
                } else {
                    out.resize(out.len() + pad, b' ');
                    out.extend_from_slice(&rendered);
                }
                continue;
            }
        }
        out.extend_from_slice(&rendered);
    }
    out.push(b'\n');
    out
}

fn lookup_name(etc_bytes: &[u8], id: u32) -> Option<Vec<u8>> {
    for line in etc_bytes.split(|&b| b == b'\n') {
        let mut fields = line.split(|&b| b == b':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let id_s = fields.next()?;
        if core::str::from_utf8(id_s).ok().and_then(|s| s.parse::<u32>().ok()) == Some(id) {
            return Some(name.to_vec());
        }
    }
    None
}

fn join_path(dir: &[u8], child: &[u8]) -> Vec<u8> {
    if dir.is_empty() {
        return child.to_vec();
    }
    let mut out = dir.to_vec();
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(child);
    out
}

fn pax_rel_is_safe(rel: &[u8]) -> bool {
    if rel.is_empty() || rel.contains(&0) || rel.starts_with(b"/") {
        return false;
    }
    !rel.split(|&b| b == b'/').any(|seg| seg == b"..")
}

fn join_dest_path_safe(dest_dir: &[u8], rel: &[u8]) -> Option<Vec<u8>> {
    if rel.contains(&0) {
        return None;
    }
    let mut r = rel;
    while r.starts_with(b"/") {
        r = &r[1..];
    }
    if r.split(|&b| b == b'/').any(|seg| seg == b"..") {
        return None;
    }
    if r.is_empty() || r == b"." {
        return Some(dest_dir.to_vec());
    }
    Some(join_path(dest_dir, r))
}

fn open_pax_parent_nofollow(
    sys: &mut dyn Sys,
    anchor_dir: Option<&[u8]>,
    rel_target: &[u8],
    create_missing: bool,
) -> Result<(i32, bool, Vec<u8>), i32> {
    if rel_target.contains(&0) {
        return Err(22);
    }
    let (mut cur_dfd, mut owns_fd, rel_slice) = match anchor_dir {
        Some(dir) => {
            let d = sys.open_dir_at(rustbox_sys::AT_FDCWD, dir, false)?;
            let mut r = rel_target;
            while r.starts_with(b"/") {
                r = &r[1..];
            }
            (d, true, r)
        }
        None => {
            if rel_target.starts_with(b"/") {
                return Err(1);
            }
            (rustbox_sys::AT_FDCWD, false, rel_target)
        }
    };
    let comps: Vec<&[u8]> = rel_slice
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .collect();
    if comps.is_empty() || comps.contains(&b"..".as_slice()) {
        if owns_fd {
            let _ = sys.close_fd(cur_dfd);
        }
        return Err(1);
    }
    for &part in &comps[..comps.len() - 1] {
        let next = match sys.open_dir_at(cur_dfd, part, true) {
            Ok(fd) => fd,
            Err(2) if create_missing => {
                match sys.mkdir_at(cur_dfd, part, 0o777) {
                    Ok(()) | Err(17) => {}
                    Err(e) => {
                        if owns_fd {
                            let _ = sys.close_fd(cur_dfd);
                        }
                        return Err(e);
                    }
                }
                match sys.open_dir_at(cur_dfd, part, true) {
                    Ok(fd) => fd,
                    Err(e) => {
                        if owns_fd {
                            let _ = sys.close_fd(cur_dfd);
                        }
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                if owns_fd {
                    let _ = sys.close_fd(cur_dfd);
                }
                return Err(e);
            }
        };
        if owns_fd {
            let _ = sys.close_fd(cur_dfd);
        }
        cur_dfd = next;
        owns_fd = true;
    }
    Ok((cur_dfd, owns_fd, comps[comps.len() - 1].to_vec()))
}

fn close_pax_dfd(sys: &mut dyn Sys, dfd: i32, owns: bool) {
    if owns {
        let _ = sys.close_fd(dfd);
    }
}

fn make_parent_dirs(sys: &mut dyn Sys, dir_path: &[u8]) {
    let mut cur = Vec::new();
    for (idx, part) in dir_path.split(|&b| b == b'/').enumerate() {
        if idx > 0 {
            cur.push(b'/');
        }
        cur.extend_from_slice(part);
        if !cur.is_empty() && cur != b"." && cur != b"/" {
            if sys.lstat_kind(&cur) == Ok(FileKind::Symlink) {
                return;
            }
            let _ = sys.mkdir(&cur, 0o777);
        }
    }
}

fn ensure_parents_for_file(sys: &mut dyn Sys, target: &[u8]) {
    if let Some(sl) = target.iter().rposition(|&b| b == b'/') {
        if sl > 0 {
            make_parent_dirs(sys, &target[..sl]);
        }
    }
}

fn resolve_rel_symlink(link_path: &[u8], target: &[u8]) -> Vec<u8> {
    if target.starts_with(b"/") {
        return target.to_vec();
    }
    let parent = match link_path.iter().rposition(|&b| b == b'/') {
        Some(0) => &b"/"[..],
        Some(sl) => &link_path[..sl],
        None => b"",
    };
    let joined = if parent.is_empty() {
        target.to_vec()
    } else {
        join_path(parent, target)
    };
    let is_abs = joined.starts_with(b"/");
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in joined.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            if let Some(&last) = parts.last() {
                if last != b".." {
                    parts.pop();
                    continue;
                }
            }
            if !is_abs {
                parts.push(b"..");
            }
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        return if is_abs { b"/".to_vec() } else { b".".to_vec() };
    }
    let mut out = Vec::new();
    if is_abs {
        out.push(b'/');
    }
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(p);
    }
    out
}

fn stat_with_symlink_fallback(
    sys: &dyn Sys,
    path: &[u8],
    follow: bool,
) -> Result<(FileStat, bool, Vec<u8>), i32> {
    let lkind = sys.lstat_kind(path);
    if lkind == Ok(FileKind::Symlink) {
        if !follow {
            let st = match sys.stat(path, false) {
                Ok(s) if (s.mode & 0o170000) == 0o120000 => s,
                Ok(mut s) => {
                    s.mode = 0o120777;
                    s
                }
                Err(_) => FileStat {
                    mode: 0o120777,
                    nlink: 1,
                    ..Default::default()
                },
            };
            return Ok((st, false, path.to_vec()));
        }
        // Resolve symlink chain so both real Linux and MockSys can read/traverse the target.
        let mut cur = path.to_vec();
        for _ in 0..40 {
            match sys.lstat_kind(&cur) {
                Ok(FileKind::Symlink) => {
                    let target = sys.readlink(&cur)?;
                    cur = resolve_rel_symlink(&cur, &target);
                }
                Ok(_) => {
                    return sys.stat(&cur, true).map(|s| (s, true, cur));
                }
                Err(e) => {
                    if let Ok(st) = sys.stat(path, true) {
                        return Ok((st, true, path.to_vec()));
                    }
                    return Err(e);
                }
            }
        }
        return Err(40);
    }
    sys.stat(path, follow).map(|s| (s, false, path.to_vec()))
}

struct FsItem {
    fs_path: Vec<u8>,
    arch_name: Vec<u8>,
    stat: FileStat,
    symlink_target: Option<Vec<u8>>,
    followed_symlink: bool,
}

fn collect_fs_tree(
    sys: &mut dyn Sys,
    fs_path: &[u8],
    arch_name: &[u8],
    is_cmdline: bool,
    root_dev: Option<u64>,
    opts: &PaxOpts<'_>,
    ancestors: &mut Vec<(u64, u64)>,
    visited_sym_targets: &mut Vec<Vec<u8>>,
    out: &mut Vec<FsItem>,
) -> Result<(), (Option<i32>, Vec<u8>, bool)> {
    let follow = match opts.symlink_policy {
        SymlinkPolicy::Physical => false,
        SymlinkPolicy::CmdlineOnly => is_cmdline,
        SymlinkPolicy::Logical => true,
    };

    let (st, followed_sym, effective_fs_path) =
        match stat_with_symlink_fallback(sys, fs_path, follow) {
            Ok(res) => res,
            Err(e) => return Err((Some(e), fs_path.to_vec(), false)),
        };

    let cur_root_dev = root_dev.unwrap_or(st.dev);
    let kind = EntryKind::from_mode(st.mode);
    let symlink_target = if kind == EntryKind::Symlink {
        Some(sys.readlink(&effective_fs_path).unwrap_or_default())
    } else {
        None
    };

    out.push(FsItem {
        fs_path: effective_fs_path.clone(),
        arch_name: arch_name.to_vec(),
        stat: st,
        symlink_target,
        followed_symlink: followed_sym,
    });

    if kind == EntryKind::Dir && !opts.no_descend {
        if opts.same_dev && st.dev != cur_root_dev {
            return Ok(());
        }
        // Infinite loop detection (while avoiding MockSys's hardcoded (1,1) for all dirs).
        if (st.dev != 1 || st.ino != 1) && ancestors.contains(&(st.dev, st.ino)) {
            return Err((None, fs_path.to_vec(), true));
        }
        let pushed_sym = if followed_sym {
            if let Ok(tgt) = sys.readlink(fs_path) {
                if visited_sym_targets.contains(&tgt) {
                    return Err((None, fs_path.to_vec(), true));
                }
                visited_sym_targets.push(tgt);
                true
            } else {
                false
            }
        } else {
            false
        };
        ancestors.push((st.dev, st.ino));

        let mut entries = match sys.read_dir(&effective_fs_path) {
            Ok(e) => e,
            Err(e) => {
                ancestors.pop();
                if pushed_sym {
                    visited_sym_targets.pop();
                }
                return Err((Some(e), fs_path.to_vec(), false));
            }
        };
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (child, _) in entries {
            if child == b"." || child == b".." {
                continue;
            }
            let child_fs = join_path(&effective_fs_path, &child);
            let child_arch = if arch_name == b"." {
                child.clone()
            } else {
                join_path(arch_name, &child)
            };
            collect_fs_tree(
                sys,
                &child_fs,
                &child_arch,
                false,
                Some(cur_root_dev),
                opts,
                ancestors,
                visited_sym_targets,
                out,
            )?;
        }

        ancestors.pop();
        if pushed_sym {
            visited_sym_targets.pop();
        }
    }

    Ok(())
}

fn read_stdin_path_lines(sys: &mut dyn Sys) -> Result<Vec<Vec<u8>>, i32> {
    let raw = read_all_stdin(sys)?;
    let mut paths = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        if !line.is_empty() {
            paths.push(line.to_vec());
        }
    }
    Ok(paths)
}

fn apply_times_and_perms(
    sys: &mut dyn Sys,
    target: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    atime: Option<(i64, i64)>,
    mtime: (i64, i64),
    is_symlink: bool,
    privs: PrivFlags,
    prog: &[u8],
    had_err: &mut bool,
) {
    let mut owner_ok = false;
    if privs.preserve_owner {
        if let Err(e) = sys.chown_path(target, Some(uid), Some(gid), false) {
            let mut msg = target.to_vec();
            msg.extend_from_slice(b": cannot set owner/group");
            emit_diag(sys, prog, Some(e), &msg);
            *had_err = true;
        } else {
            owner_ok = true;
        }
    }
    if !is_symlink && privs.preserve_mode {
        let masked_mode = if owner_ok { mode & 0o7777 } else { mode & 0o0777 };
        if let Err(e) = sys.chmod_path(target, masked_mode) {
            let mut msg = target.to_vec();
            msg.extend_from_slice(b": cannot set permissions");
            emit_diag(sys, prog, Some(e), &msg);
            *had_err = true;
        }
    }
    if privs.preserve_atime || privs.preserve_mtime {
        let a_ts = if privs.preserve_atime {
            atime.unwrap_or(mtime)
        } else {
            (0, UTIME_OMIT)
        };
        let m_ts = if privs.preserve_mtime {
            mtime
        } else {
            (0, UTIME_OMIT)
        };
        let _ = sys.utimensat_path(None, Some(target), Some([a_ts, m_ts]), is_symlink);
    }
}

fn is_entry_newer(entry_sec: i64, entry_nsec: i64, existing: &FileStat) -> bool {
    (entry_sec, entry_nsec) > (existing.mtime_sec, existing.mtime_nsec)
}

#[allow(clippy::too_many_arguments)]
fn apply_times_and_perms_fd(
    sys: &mut dyn Sys,
    fd: i32,
    target: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    atime: Option<(i64, i64)>,
    mtime: (i64, i64),
    privs: PrivFlags,
    prog: &[u8],
    had_err: &mut bool,
) {
    let mut owner_ok = false;
    if privs.preserve_owner {
        let u = (uid != u32::MAX).then_some(uid);
        let g = (gid != u32::MAX).then_some(gid);
        match sys.fchown_fd(fd, u, g) {
            Ok(()) => owner_ok = true,
            Err(38) => {
                if sys.chown_path(target, u, g, false).is_ok() {
                    owner_ok = true;
                } else {
                    *had_err = true;
                }
            }
            Err(e) => {
                let mut msg = target.to_vec();
                msg.extend_from_slice(b": cannot set owner/group");
                emit_diag(sys, prog, Some(e), &msg);
                *had_err = true;
            }
        }
    }
    if privs.preserve_mode {
        let masked_mode = if owner_ok { mode & 0o7777 } else { mode & 0o0777 };
        match sys.fchmod_fd(fd, masked_mode) {
            Ok(()) | Err(38) => {}
            Err(e) => {
                let mut msg = target.to_vec();
                msg.extend_from_slice(b": cannot set permissions");
                emit_diag(sys, prog, Some(e), &msg);
                *had_err = true;
            }
        }
    }
    if privs.preserve_atime || privs.preserve_mtime {
        let a_ts = if privs.preserve_atime {
            atime.unwrap_or(mtime)
        } else {
            (0, UTIME_OMIT)
        };
        let m_ts = if privs.preserve_mtime {
            mtime
        } else {
            (0, UTIME_OMIT)
        };
        let _ = sys.utimensat_path(Some(fd), None, Some([a_ts, m_ts]), false);
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_one_entry(
    sys: &mut dyn Sys,
    anchor_dir: Option<&[u8]>,
    rel_target: &[u8],
    target: &[u8],
    kind: EntryKind,
    mode: u32,
    uid: u32,
    gid: u32,
    atime: Option<(i64, i64)>,
    mtime: (i64, i64),
    devmajor: u32,
    devminor: u32,
    link_rel: &[u8],
    link_target: &[u8],
    data: &[u8],
    opts: &PaxOpts<'_>,
    deferred_dirs: &mut Vec<(Vec<u8>, u32, u32, u32, Option<(i64, i64)>, (i64, i64))>,
    prog: &[u8],
) -> Result<bool, ()> {
    let parent_res = open_pax_parent_nofollow(sys, anchor_dir, rel_target, true);
    let use_at = match &parent_res {
        Ok(_) => true,
        Err(38) => false,
        Err(e) => {
            emit_diag(sys, prog, Some(*e), target);
            return Err(());
        }
    };
    let existing_kind = if let Ok((pfd, _, ref leaf)) = parent_res {
        match sys.fstat_at(pfd, leaf, false) {
            Ok(st) => match st.mode & 0o170000 {
                0o040000 => Ok(FileKind::Dir),
                0o120000 => Ok(FileKind::Symlink),
                _ => Ok(FileKind::Other),
            },
            Err(e) => Err(e),
        }
    } else {
        sys.lstat_kind(target)
    };
    if existing_kind.is_ok() {
        if opts.keep_existing {
            if let Ok((pfd, owns, _)) = parent_res {
                close_pax_dfd(sys, pfd, owns);
            }
            return Ok(false);
        }
        if opts.update {
            let ex_st_opt = if let Ok((pfd, _, ref leaf)) = parent_res {
                sys.fstat_at(pfd, leaf, false).ok()
            } else {
                sys.stat(target, false).ok()
            };
            if let Some(ex_st) = ex_st_opt {
                if !is_entry_newer(mtime.0, mtime.1, &ex_st) {
                    if let Ok((pfd, owns, _)) = parent_res {
                        close_pax_dfd(sys, pfd, owns);
                    }
                    return Ok(false);
                }
            }
        }
    }

    let mut had_err = false;
    match kind {
        EntryKind::Dir => {
            if existing_kind.is_ok() && existing_kind != Ok(FileKind::Dir) {
                let ur = if let Ok((pfd, _, ref leaf)) = parent_res {
                    sys.unlink_at(pfd, leaf, false)
                } else {
                    sys.unlink(target)
                };
                if let Err(e) = ur {
                    if let Ok((pfd, owns, _)) = parent_res {
                        close_pax_dfd(sys, pfd, owns);
                    }
                    emit_diag(sys, prog, Some(e), target);
                    return Err(());
                }
            }
            if !use_at {
                ensure_parents_for_file(sys, target);
            }
            if existing_kind != Ok(FileKind::Dir) {
                let mr = if let Ok((pfd, _, ref leaf)) = parent_res {
                    sys.mkdir_at(pfd, leaf, 0o777)
                } else {
                    sys.mkdir(target, 0o777)
                };
                if let Err(e) = mr {
                    if e != 17 {
                        if let Ok((pfd, owns, _)) = parent_res {
                            close_pax_dfd(sys, pfd, owns);
                        }
                        emit_diag(sys, prog, Some(e), target);
                        return Err(());
                    }
                }
            }
            deferred_dirs.push((target.to_vec(), mode, uid, gid, atime, mtime));
        }
        EntryKind::Symlink => {
            if !use_at {
                ensure_parents_for_file(sys, target);
            }
            if existing_kind.is_ok() {
                if let Ok((pfd, _, ref leaf)) = parent_res {
                    let _ = sys.unlink_at(pfd, leaf, false);
                } else {
                    let _ = sys.unlink(target);
                }
            }
            let sr = if let Ok((pfd, _, ref leaf)) = parent_res {
                sys.symlink_at(link_target, pfd, leaf)
            } else {
                sys.symlink(link_target, target)
            };
            if let Err(e) = sr {
                if let Ok((pfd, owns, _)) = parent_res {
                    close_pax_dfd(sys, pfd, owns);
                }
                emit_diag(sys, prog, Some(e), target);
                return Err(());
            }
            if let Ok((pfd, _, ref leaf)) = parent_res {
                if opts.privs.preserve_owner {
                    let u = (uid != u32::MAX).then_some(uid);
                    let g = (gid != u32::MAX).then_some(gid);
                    if let Err(e) = sys.fchown_at(pfd, leaf, u, g, false) {
                        if e != 38 {
                            had_err = true;
                        }
                    }
                }
                if opts.privs.preserve_atime || opts.privs.preserve_mtime {
                    let a_ts = if opts.privs.preserve_atime {
                        atime.unwrap_or(mtime)
                    } else {
                        (0, UTIME_OMIT)
                    };
                    let m_ts = if opts.privs.preserve_mtime {
                        mtime
                    } else {
                        (0, UTIME_OMIT)
                    };
                    let _ = sys.utimensat_at(pfd, leaf, Some([a_ts, m_ts]), true);
                }
            } else {
                apply_times_and_perms(
                    sys,
                    target,
                    mode,
                    uid,
                    gid,
                    atime,
                    mtime,
                    true,
                    opts.privs,
                    prog,
                    &mut had_err,
                );
            }
        }
        EntryKind::HardLink => {
            if !use_at {
                ensure_parents_for_file(sys, target);
            }
            if existing_kind.is_ok() {
                if let Ok((pfd, _, ref leaf)) = parent_res {
                    let _ = sys.unlink_at(pfd, leaf, false);
                } else {
                    let _ = sys.unlink(target);
                }
            }
            let lr = if let Ok((dpfd, _, ref dleaf)) = parent_res {
                match open_pax_parent_nofollow(sys, anchor_dir, link_rel, false) {
                    Ok((spfd, sowns, sleaf)) => {
                        let r = sys.link_at(spfd, &sleaf, dpfd, dleaf, false);
                        close_pax_dfd(sys, spfd, sowns);
                        r
                    }
                    Err(e) => Err(e),
                }
            } else {
                sys.linkat_follow(link_target, target, false)
            };
            if let Err(e) = lr {
                if let Ok((pfd, owns, _)) = parent_res {
                    close_pax_dfd(sys, pfd, owns);
                }
                emit_diag(sys, prog, Some(e), target);
                return Err(());
            }
        }
        EntryKind::Fifo => {
            if !use_at {
                ensure_parents_for_file(sys, target);
            }
            let already_fifo = if let Ok((pfd, _, ref leaf)) = parent_res {
                sys.fstat_at(pfd, leaf, false)
                    .map(|s| (s.mode & 0o170000) == 0o010000)
                    .unwrap_or(false)
            } else {
                sys.stat(target, false)
                    .map(|s| (s.mode & 0o170000) == 0o010000)
                    .unwrap_or(false)
            };
            if !already_fifo {
                if existing_kind.is_ok() {
                    if let Ok((pfd, _, ref leaf)) = parent_res {
                        let _ = sys.unlink_at(pfd, leaf, false);
                    } else {
                        let _ = sys.unlink(target);
                    }
                }
                let fr = if let Ok((pfd, _, ref leaf)) = parent_res {
                    match sys.mkfifo_at(pfd, leaf, mode & 0o777) {
                        Err(38) => sys.mkfifo(target, mode & 0o777),
                        other => other,
                    }
                } else {
                    sys.mkfifo(target, mode & 0o777)
                };
                if let Err(e) = fr {
                    if let Ok((pfd, owns, _)) = parent_res {
                        close_pax_dfd(sys, pfd, owns);
                    }
                    emit_diag(sys, prog, Some(e), target);
                    return Err(());
                }
            }
            apply_times_and_perms(
                sys,
                target,
                mode,
                uid,
                gid,
                atime,
                mtime,
                false,
                opts.privs,
                prog,
                &mut had_err,
            );
        }
        EntryKind::CharDev | EntryKind::BlockDev => {
            if !use_at {
                ensure_parents_for_file(sys, target);
            }
            if existing_kind.is_ok() {
                if let Ok((pfd, _, ref leaf)) = parent_res {
                    let _ = sys.unlink_at(pfd, leaf, false);
                } else {
                    let _ = sys.unlink(target);
                }
            }
            let dev = ((devminor as u64) & 0xff)
                | (((devmajor as u64) & 0xfff) << 8)
                | (((devminor as u64) & !0xff) << 12)
                | (((devmajor as u64) & !0xfff) << 32);
            let mr = if let Ok((pfd, _, ref leaf)) = parent_res {
                match sys.mknod_at(pfd, leaf, kind.s_ifmt() | (mode & 0o777), dev) {
                    Err(38) => sys.mknod(target, kind.s_ifmt() | (mode & 0o777), dev),
                    other => other,
                }
            } else {
                sys.mknod(target, kind.s_ifmt() | (mode & 0o777), dev)
            };
            if let Err(e) = mr {
                if let Ok((pfd, owns, _)) = parent_res {
                    close_pax_dfd(sys, pfd, owns);
                }
                emit_diag(sys, prog, Some(e), target);
                return Err(());
            }
            apply_times_and_perms(
                sys,
                target,
                mode,
                uid,
                gid,
                atime,
                mtime,
                false,
                opts.privs,
                prog,
                &mut had_err,
            );
        }
        EntryKind::Regular | EntryKind::Socket => {
            if !use_at {
                ensure_parents_for_file(sys, target);
            }
            if existing_kind.is_ok() {
                if let Ok((pfd, _, ref leaf)) = parent_res {
                    let _ = sys.unlink_at(pfd, leaf, false);
                } else {
                    let _ = sys.unlink(target);
                }
            }
            let fd = if let Ok((pfd, _, ref leaf)) = parent_res {
                match sys.open_create_at_nofollow(pfd, leaf, 0o600, true, true) {
                    Ok(fd) => fd,
                    Err(e) => {
                        close_pax_dfd(sys, pfd, parent_res.as_ref().map(|x| x.1).unwrap_or(false));
                        emit_diag(sys, prog, Some(e), target);
                        return Err(());
                    }
                }
            } else {
                match sys.open_create_mode(target, 0o600, true, false) {
                    Ok(fd) => fd,
                    Err(e) => {
                        emit_diag(sys, prog, Some(e), target);
                        return Err(());
                    }
                }
            };
            let mut off = 0usize;
            while off < data.len() {
                let chunk = (data.len() - off).min(65536);
                if let Err(e) = sys.write_fd(fd, &data[off..off + chunk]) {
                    let _ = sys.close_fd(fd);
                    if let Ok((pfd, owns, _)) = parent_res {
                        close_pax_dfd(sys, pfd, owns);
                    }
                    emit_diag(sys, prog, Some(e), target);
                    return Err(());
                }
                off += chunk;
            }
            if use_at {
                apply_times_and_perms_fd(
                    sys,
                    fd,
                    target,
                    mode,
                    uid,
                    gid,
                    atime,
                    mtime,
                    opts.privs,
                    prog,
                    &mut had_err,
                );
                if !opts.privs.preserve_mode {
                    let _ = sys.fchmod_fd(fd, mode & 0o0777);
                }
                if let Err(e) = sys.close_fd(fd) {
                    emit_diag(sys, prog, Some(e), target);
                    had_err = true;
                }
            } else {
                let _ = sys.fchmod_fd(fd, mode & 0o0777);
                let _ = sys.close_fd(fd);
                apply_times_and_perms(
                    sys,
                    target,
                    mode,
                    uid,
                    gid,
                    atime,
                    mtime,
                    false,
                    opts.privs,
                    prog,
                    &mut had_err,
                );
            }
        }
    }

    if let Ok((pfd, owns, _)) = parent_res {
        close_pax_dfd(sys, pfd, owns);
    }

    if had_err { Err(()) } else { Ok(true) }
}

fn flush_deferred_dirs(
    sys: &mut dyn Sys,
    deferred_dirs: Vec<(Vec<u8>, u32, u32, u32, Option<(i64, i64)>, (i64, i64))>,
    opts: &PaxOpts<'_>,
    prog: &[u8],
    had_err: &mut bool,
) {
    for (dpath, mode, uid, gid, atime, mtime) in deferred_dirs.into_iter().rev() {
        match sys.open_dir_at(rustbox_sys::AT_FDCWD, &dpath, true) {
            Ok(dfd) => {
                apply_times_and_perms_fd(
                    sys,
                    dfd,
                    &dpath,
                    mode,
                    uid,
                    gid,
                    atime,
                    mtime,
                    opts.privs,
                    prog,
                    had_err,
                );
                let _ = sys.close_fd(dfd);
            }
            Err(38) => {
                if sys.lstat_kind(&dpath) == Ok(FileKind::Dir) {
                    apply_times_and_perms(
                        sys,
                        &dpath,
                        mode,
                        uid,
                        gid,
                        atime,
                        mtime,
                        false,
                        opts.privs,
                        prog,
                        had_err,
                    );
                }
            }
            Err(_) => {}
        }
    }
}

fn read_archive_source(sys: &mut dyn Sys, archive: Option<&[u8]>, prog: &[u8]) -> Result<Vec<u8>, i32> {
    match archive {
        None | Some(b"-") => read_all_stdin(sys).map_err(|e| {
            emit_diag(sys, prog, Some(e), b"stdin");
            1
        }),
        Some(path) => sys.read_file(path).map_err(|e| {
            emit_diag(sys, prog, Some(e), path);
            1
        }),
    }
}

fn write_archive_output(
    sys: &mut dyn Sys,
    archive: Option<&[u8]>,
    mut data: Vec<u8>,
    blocksize: Option<usize>,
    prog: &[u8],
) -> i32 {
    if let Some(bs) = blocksize {
        if bs > 0 {
            let rem = data.len() % bs;
            if rem != 0 {
                data.resize(data.len() + (bs - rem), 0);
            }
        }
    }
    match archive {
        None | Some(b"-") => {
            if let Err(c) = write_stdout_checked(sys, prog, &data, 1) {
                return c;
            }
            finish_stdout(sys, prog, 0, 1)
        }
        Some(path) => {
            let fd = match sys.open_create_mode(path, 0o666, true, false) {
                Ok(fd) => fd,
                Err(e) => {
                    emit_diag(sys, prog, Some(e), path);
                    return 1;
                }
            };
            let mut off = 0usize;
            while off < data.len() {
                let n = (data.len() - off).min(65536);
                if let Err(e) = sys.write_fd(fd, &data[off..off + n]) {
                    let _ = sys.close_fd(fd);
                    emit_diag(sys, prog, Some(e), path);
                    return 1;
                }
                off += n;
            }
            let _ = sys.close_fd(fd);
            0
        }
    }
}

fn run_list_mode(sys: &mut dyn Sys, opts: &PaxOpts<'_>, prog: &[u8]) -> i32 {
    let raw = match read_archive_source(sys, opts.archive, prog) {
        Ok(d) => d,
        Err(c) => return c,
    };
    let (_, entries, _, _) = match read_archive_entries(raw, &opts.opt_args) {
        Ok(res) => res,
        Err(msg) => {
            emit_diag(sys, prog, None, msg);
            return 1;
        }
    };

    let now_sec = sys.clock_realtime_sec().unwrap_or(0);
    let mut selector = PatternSelector::new(
        &opts.operands,
        opts.complement,
        opts.no_descend,
        opts.first_match,
    );

    for entry in &entries {
        if !selector.matches_prelim(&entry.path) {
            continue;
        }
        selector.record_accepted(&entry.path, entry.kind == EntryKind::Dir);

        let display_name = apply_substs(&opts.substs, &entry.path, false, sys);
        if display_name.is_empty() {
            continue;
        }
        let link_display = if entry.kind == EntryKind::HardLink {
            apply_substs(&opts.substs, &entry.linkname, false, sys)
        } else if entry.kind == EntryKind::Symlink {
            apply_substs(&opts.substs, &entry.linkname, true, sys)
        } else {
            entry.linkname.clone()
        };

        let line = if let Some(fmt) = opts.opt_args.listopt.as_deref() {
            format_listopt_line(fmt, entry, &display_name, &link_display, now_sec)
        } else if opts.verbose {
            format_verbose_line(entry, &display_name, &link_display, now_sec)
        } else {
            let mut l = display_name;
            l.push(b'\n');
            l
        };

        if let Err(c) = write_stdout_checked(sys, prog, &line, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, 0, 1)
}

fn run_read_mode(sys: &mut dyn Sys, opts: &PaxOpts<'_>, prog: &[u8]) -> i32 {
    let raw = match read_archive_source(sys, opts.archive, prog) {
        Ok(d) => d,
        Err(c) => return c,
    };
    let (_, entries, _, _) = match read_archive_entries(raw, &opts.opt_args) {
        Ok(res) => res,
        Err(msg) => {
            emit_diag(sys, prog, None, msg);
            return 1;
        }
    };

    let mut selector = PatternSelector::new(
        &opts.operands,
        opts.complement,
        opts.no_descend,
        opts.first_match,
    );
    let mut deferred_dirs = Vec::new();
    let mut hardlink_renames: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut had_err = false;

    for entry in entries {
        if !selector.matches_prelim(&entry.path) {
            continue;
        }
        if opts.update {
            // Check -u before -n consumes pattern (per POSIX OPT#97).
            if let Ok(ex_st) = sys.stat(&entry.path, false) {
                if !is_entry_newer(entry.mtime_sec, entry.mtime_nsec, &ex_st) {
                    continue;
                }
            }
        }
        selector.record_accepted(&entry.path, entry.kind == EntryKind::Dir);

        let mut target = apply_substs(&opts.substs, &entry.path, false, sys);
        if target.is_empty() {
            continue;
        }
        if opts.interactive {
            match prompt_interactive(sys, &target) {
                Ok(Some(new_name)) => target = new_name,
                Ok(None) => continue,
                Err(()) => {
                    emit_diag(sys, prog, None, b"cannot read interactive response from /dev/tty");
                    return 1;
                }
            }
        }

        if !pax_rel_is_safe(&target) {
            emit_diag(sys, prog, Some(1), &target);
            had_err = true;
            continue;
        }

        let link_target = if entry.kind == EntryKind::HardLink {
            if let Some(mapped) = hardlink_renames.get(&entry.linkname) {
                mapped.clone()
            } else {
                apply_substs(&opts.substs, &entry.linkname, false, sys)
            }
        } else if entry.kind == EntryKind::Symlink {
            apply_substs(&opts.substs, &entry.linkname, true, sys)
        } else {
            entry.linkname.clone()
        };
        if entry.kind == EntryKind::HardLink && !pax_rel_is_safe(&link_target) {
            emit_diag(sys, prog, Some(1), &link_target);
            had_err = true;
            continue;
        }

        hardlink_renames.insert(entry.path.clone(), target.clone());

        match extract_one_entry(
            sys,
            None,
            &target,
            &target,
            entry.kind,
            entry.mode,
            entry.uid,
            entry.gid,
            entry.atime,
            (entry.mtime_sec, entry.mtime_nsec),
            entry.devmajor,
            entry.devminor,
            &link_target,
            &link_target,
            &entry.data,
            opts,
            &mut deferred_dirs,
            prog,
        ) {
            Ok(true) => {
                if opts.verbose {
                    let mut v = target;
                    v.push(b'\n');
                    emit_stderr(sys, &v);
                }
            }
            Ok(false) => {}
            Err(()) => had_err = true,
        }
    }

    flush_deferred_dirs(sys, deferred_dirs, opts, prog, &mut had_err);
    if had_err { 1 } else { 0 }
}

fn collect_write_items(
    sys: &mut dyn Sys,
    input_paths: &[Vec<u8>],
    opts: &PaxOpts<'_>,
    prog: &[u8],
) -> (Vec<FsItem>, bool) {
    let mut items = Vec::new();
    let mut had_err = false;
    let mut ancestors = Vec::new();
    let mut visited_syms = Vec::new();
    for path in input_paths {
        if let Err((errno_opt, err_path, is_loop)) = collect_fs_tree(
            sys,
            path,
            path,
            true,
            None,
            opts,
            &mut ancestors,
            &mut visited_syms,
            &mut items,
        ) {
            if is_loop {
                let mut msg = err_path;
                msg.extend_from_slice(b": directory cycle detected");
                emit_diag(sys, prog, None, &msg);
            } else {
                emit_diag(sys, prog, errno_opt, &err_path);
            }
            had_err = true;
        }
    }
    (items, had_err)
}

fn run_write_mode(sys: &mut dyn Sys, opts: &PaxOpts<'_>, prog: &[u8]) -> i32 {
    let mut out_format = opts.format;
    let mut prefix_bytes = Vec::new();
    let mut existing_mtimes: BTreeMap<Vec<u8>, (i64, i64)> = BTreeMap::new();

    if opts.append {
        let Some(arch_path) = opts.archive.filter(|&p| p != b"-") else {
            emit_diag(sys, prog, None, b"-a requires an existing archive file (-f)");
            return 1;
        };
        if let Ok(raw) = sys.read_file(arch_path) {
            if !raw.is_empty() {
                let (detected, existing_entries, eof_off, decoded) =
                    match read_archive_entries(raw, &opts.opt_args) {
                        Ok(r) => r,
                        Err(msg) => {
                            emit_diag(sys, prog, None, msg);
                            return 1;
                        }
                    };
                if let Some(det_fmt) = detected {
                    let norm_det = if det_fmt == ArchiveFormat::CpioNewc {
                        ArchiveFormat::Cpio
                    } else {
                        det_fmt
                    };
                    if opts.format_explicit {
                        let req = if opts.format == ArchiveFormat::Pax {
                            ArchiveFormat::Ustar
                        } else {
                            opts.format
                        };
                        if req != norm_det {
                            emit_diag(
                                sys,
                                prog,
                                None,
                                b"archive format mismatch on append (-a)",
                            );
                            return 1;
                        }
                    } else {
                        out_format = norm_det;
                    }
                    prefix_bytes = decoded[..eof_off].to_vec();
                    for e in existing_entries {
                        existing_mtimes.insert(e.path, (e.mtime_sec, e.mtime_nsec));
                    }
                }
            }
        }
    }

    let input_paths: Vec<Vec<u8>> = if opts.operands.is_empty() {
        match read_stdin_path_lines(sys) {
            Ok(v) => v,
            Err(e) => {
                emit_diag(sys, prog, Some(e), b"stdin");
                return 1;
            }
        }
    } else {
        opts.operands.iter().map(|s| s.to_vec()).collect()
    };

    let (items, mut had_err) = collect_write_items(sys, &input_paths, opts, prog);
    let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let group_db = sys.read_file(b"/etc/group").unwrap_or_default();

    let mut seen_inodes: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
    let mut archive_entries = Vec::new();
    let mut emitted_names = Vec::new();

    for item in items {
        let mut arch_name = apply_substs(&opts.substs, &item.arch_name, false, sys);
        if arch_name.is_empty() {
            continue;
        }
        if opts.interactive {
            match prompt_interactive(sys, &arch_name) {
                Ok(Some(new_name)) => arch_name = new_name,
                Ok(None) => continue,
                Err(()) => {
                    emit_diag(sys, prog, None, b"cannot read interactive response from /dev/tty");
                    return 1;
                }
            }
        }

        if opts.update && opts.append {
            if let Some(&ex_mtime) = existing_mtimes.get(&arch_name) {
                if !is_entry_newer(item.stat.mtime_sec, item.stat.mtime_nsec, &FileStat {
                    mtime_sec: ex_mtime.0,
                    mtime_nsec: ex_mtime.1,
                    ..Default::default()
                }) {
                    continue;
                }
            }
        }

        let mut kind = EntryKind::from_mode(item.stat.mode);
        let mut linkname = match item.symlink_target {
            Some(ref tgt) => apply_substs(&opts.substs, tgt, true, sys),
            None => Vec::new(),
        };
        let mut data = Vec::new();

        if kind == EntryKind::Regular {
            let is_hardlink = if item.stat.nlink > 1 {
                if let Some(first_name) = seen_inodes.get(&(item.stat.dev, item.stat.ino)) {
                    kind = EntryKind::HardLink;
                    linkname = first_name.clone();
                    true
                } else {
                    seen_inodes.insert((item.stat.dev, item.stat.ino), arch_name.clone());
                    false
                }
            } else {
                false
            };

            if !is_hardlink || (out_format == ArchiveFormat::Pax && opts.opt_args.linkdata) {
                match sys.read_file(&item.fs_path) {
                    Ok(bytes) => {
                        data = bytes;
                        if opts.preserve_read_atime {
                            let _ = sys.utimensat_path(
                                None,
                                Some(&item.fs_path),
                                Some([
                                    (item.stat.atime_sec, item.stat.atime_nsec),
                                    (item.stat.mtime_sec, item.stat.mtime_nsec),
                                ]),
                                !item.followed_symlink,
                            );
                        }
                    }
                    Err(e) => {
                        emit_diag(sys, prog, Some(e), &item.fs_path);
                        had_err = true;
                        continue;
                    }
                }
            }
        }

        let uname = lookup_name(&passwd, item.stat.uid).unwrap_or_default();
        let gname = lookup_name(&group_db, item.stat.gid).unwrap_or_default();
        let size = match kind {
            EntryKind::Regular => data.len() as u64,
            EntryKind::HardLink if out_format == ArchiveFormat::Pax && opts.opt_args.linkdata => {
                data.len() as u64
            }
            EntryKind::Symlink if out_format == ArchiveFormat::Cpio => linkname.len() as u64,
            _ => 0,
        };

        emitted_names.push(arch_name.clone());
        archive_entries.push(ArchiveEntry {
            path: arch_name,
            mode: item.stat.mode & 0o7777,
            kind,
            uid: item.stat.uid,
            gid: item.stat.gid,
            uname,
            gname,
            size,
            mtime_sec: item.stat.mtime_sec,
            mtime_nsec: item.stat.mtime_nsec,
            atime: Some((item.stat.atime_sec, item.stat.atime_nsec)),
            devmajor: ((item.stat.rdev >> 8) & 0xff) as u32,
            devminor: (item.stat.rdev & 0xff) as u32,
            linkname,
            nlink: item.stat.nlink.max(1),
            dev: item.stat.dev,
            ino: item.stat.ino,
            data,
            ext_attrs: BTreeMap::new(),
        });
    }

    let pid = sys.getpid();
    let tmpdir = sys.env_var(b"TMPDIR").filter(|v| !v.is_empty()).unwrap_or_else(|| b"/tmp".to_vec());
    let (body_bytes, write_err) = match out_format {
        ArchiveFormat::Cpio | ArchiveFormat::CpioNewc => {
            (write_cpio_odc_archive(&archive_entries), false)
        }
        ArchiveFormat::Ustar => write_ustar_or_pax_archive(
            &archive_entries,
            false,
            &opts.opt_args,
            pid,
            &tmpdir,
            sys,
            prog,
        ),
        ArchiveFormat::Pax => write_ustar_or_pax_archive(
            &archive_entries,
            true,
            &opts.opt_args,
            pid,
            &tmpdir,
            sys,
            prog,
        ),
    };
    if write_err {
        had_err = true;
    }

    let final_bytes = if prefix_bytes.is_empty() {
        body_bytes
    } else {
        prefix_bytes.extend_from_slice(&body_bytes);
        prefix_bytes
    };

    if opts.verbose {
        for name in emitted_names {
            let mut v = name;
            v.push(b'\n');
            emit_stderr(sys, &v);
        }
    }

    let rc = write_archive_output(sys, opts.archive, final_bytes, opts.blocksize, prog);
    if rc != 0 || had_err { 1 } else { 0 }
}

fn run_copy_mode(sys: &mut dyn Sys, opts: &PaxOpts<'_>, prog: &[u8]) -> i32 {
    if opts.operands.is_empty() {
        emit_diag(sys, prog, None, b"missing destination directory operand");
        return 1;
    }
    let dest_dir = opts.operands[opts.operands.len() - 1];
    match sys.stat(dest_dir, true) {
        Ok(st) if (st.mode & 0o170000) == 0o040000 => {}
        Ok(_) => {
            let mut msg = dest_dir.to_vec();
            msg.extend_from_slice(b": not a directory");
            emit_diag(sys, prog, None, &msg);
            return 1;
        }
        Err(e) => {
            emit_diag(sys, prog, Some(e), dest_dir);
            return 1;
        }
    }

    let input_paths: Vec<Vec<u8>> = if opts.operands.len() == 1 {
        match read_stdin_path_lines(sys) {
            Ok(v) => v,
            Err(e) => {
                emit_diag(sys, prog, Some(e), b"stdin");
                return 1;
            }
        }
    } else {
        opts.operands[..opts.operands.len() - 1]
            .iter()
            .map(|s| s.to_vec())
            .collect()
    };

    let (items, mut had_err) = collect_write_items(sys, &input_paths, opts, prog);
    let mut seen_inodes: BTreeMap<(u64, u64), (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    let mut deferred_dirs = Vec::new();
    let mut created_dirs: BTreeSet<Vec<u8>> = BTreeSet::new();

    for item in items {
        let mut rel_name = apply_substs(&opts.substs, &item.arch_name, false, sys);
        if rel_name.is_empty() {
            continue;
        }
        if opts.interactive {
            match prompt_interactive(sys, &rel_name) {
                Ok(Some(new_name)) => rel_name = new_name,
                Ok(None) => continue,
                Err(()) => {
                    emit_diag(sys, prog, None, b"cannot read interactive response from /dev/tty");
                    return 1;
                }
            }
        }

        let Some(target) = join_dest_path_safe(dest_dir, &rel_name) else {
            emit_diag(sys, prog, Some(1), &rel_name);
            had_err = true;
            continue;
        };
        let mut kind = EntryKind::from_mode(item.stat.mode);
        let link_target = match item.symlink_target {
            Some(ref tgt) => apply_substs(&opts.substs, tgt, true, sys),
            None => Vec::new(),
        };

        if kind == EntryKind::Dir {
            if !created_dirs.insert(target.clone()) {
                continue;
            }
        }

        if opts.hardlink_copy && kind != EntryKind::Dir {
            let existing = sys.lstat_kind(&target);
            if existing.is_ok() {
                if opts.keep_existing {
                    continue;
                }
                if opts.update {
                    if let Ok(ex_st) = sys.stat(&target, false) {
                        if !is_entry_newer(item.stat.mtime_sec, item.stat.mtime_nsec, &ex_st) {
                            continue;
                        }
                    }
                }
                let _ = sys.unlink(&target);
            }
            ensure_parents_for_file(sys, &target);
            if sys.linkat_follow(&item.fs_path, &target, item.followed_symlink).is_ok() {
                if opts.verbose {
                    let mut v = rel_name;
                    v.push(b'\n');
                    emit_stderr(sys, &v);
                }
                continue;
            }
        }

        let mut hardlink_src = Vec::new();
        let mut hardlink_src_rel = Vec::new();
        let mut data = Vec::new();
        if kind == EntryKind::Regular {
            if item.stat.nlink > 1 {
                if let Some((first_dest, first_rel)) = seen_inodes.get(&(item.stat.dev, item.stat.ino)) {
                    kind = EntryKind::HardLink;
                    hardlink_src = first_dest.clone();
                    hardlink_src_rel = first_rel.clone();
                } else {
                    seen_inodes.insert((item.stat.dev, item.stat.ino), (target.clone(), rel_name.clone()));
                }
            }
            if kind == EntryKind::Regular {
                match sys.read_file(&item.fs_path) {
                    Ok(bytes) => {
                        data = bytes;
                        if opts.preserve_read_atime {
                            let _ = sys.utimensat_path(
                                None,
                                Some(&item.fs_path),
                                Some([
                                    (item.stat.atime_sec, item.stat.atime_nsec),
                                    (item.stat.mtime_sec, item.stat.mtime_nsec),
                                ]),
                                !item.followed_symlink,
                            );
                        }
                    }
                    Err(e) => {
                        emit_diag(sys, prog, Some(e), &item.fs_path);
                        had_err = true;
                        continue;
                    }
                }
            }
        }

        let eff_link = if kind == EntryKind::HardLink {
            &hardlink_src
        } else {
            &link_target
        };
        let eff_link_rel = if kind == EntryKind::HardLink {
            &hardlink_src_rel
        } else {
            &link_target
        };

        match extract_one_entry(
            sys,
            Some(dest_dir),
            &rel_name,
            &target,
            kind,
            item.stat.mode & 0o7777,
            item.stat.uid,
            item.stat.gid,
            Some((item.stat.atime_sec, item.stat.atime_nsec)),
            (item.stat.mtime_sec, item.stat.mtime_nsec),
            ((item.stat.rdev >> 8) & 0xff) as u32,
            (item.stat.rdev & 0xff) as u32,
            eff_link_rel,
            eff_link,
            &data,
            opts,
            &mut deferred_dirs,
            prog,
        ) {
            Ok(true) => {
                if opts.verbose {
                    let mut v = rel_name;
                    v.push(b'\n');
                    emit_stderr(sys, &v);
                }
            }
            Ok(false) => {}
            Err(()) => had_err = true,
        }
    }

    flush_deferred_dirs(sys, deferred_dirs, opts, prog, &mut had_err);
    if had_err { 1 } else { 0 }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut flag_r = false;
    let mut flag_w = false;
    let mut opts = PaxOpts {
        mode: PaxMode::List,
        append: false,
        blocksize: None,
        complement: false,
        no_descend: false,
        archive: None,
        symlink_policy: SymlinkPolicy::Physical,
        interactive: false,
        keep_existing: false,
        hardlink_copy: false,
        first_match: false,
        privs: PrivFlags::default(),
        substs: Vec::new(),
        preserve_read_atime: false,
        update: false,
        verbose: false,
        format: ArchiveFormat::Ustar,
        format_explicit: false,
        same_dev: false,
        opt_args: PaxOptArgs::default(),
        operands: parsed.operands,
    };

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, b"pax (rustbox)\n", 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'r' => flag_r = true,
                b'w' => flag_w = true,
                b'a' => opts.append = true,
                b'b' => {
                    let bs_bytes = arg.unwrap_or_default();
                    let Some(bs) = parse_positive_usize(bs_bytes) else {
                        emit_diag(sys, program_name, None, b"invalid blocksize");
                        return 1;
                    };
                    opts.blocksize = Some(bs);
                }
                b'c' => opts.complement = true,
                b'd' => opts.no_descend = true,
                b'f' => opts.archive = *arg,
                b'H' => opts.symlink_policy = SymlinkPolicy::CmdlineOnly,
                b'L' => opts.symlink_policy = SymlinkPolicy::Logical,
                b'i' => opts.interactive = true,
                b'k' => opts.keep_existing = true,
                b'l' => opts.hardlink_copy = true,
                b'n' => opts.first_match = true,
                b'o' => {
                    if let Err(msg) = parse_o_option(arg.unwrap_or_default(), &mut opts.opt_args) {
                        emit_diag(sys, program_name, None, msg);
                        return 1;
                    }
                }
                b'p' => {
                    if let Err(msg) = parse_priv_string(arg.unwrap_or_default(), &mut opts.privs) {
                        emit_diag(sys, program_name, None, msg);
                        return 1;
                    }
                }
                b's' => {
                    match parse_subst_expr(arg.unwrap_or_default()) {
                        Ok(rule) => opts.substs.push(rule),
                        Err(msg) => {
                            emit_diag(sys, program_name, None, msg);
                            return 1;
                        }
                    }
                }
                b't' => opts.preserve_read_atime = true,
                b'u' => opts.update = true,
                b'v' => opts.verbose = true,
                b'x' => {
                    opts.format_explicit = true;
                    match arg.unwrap_or_default() {
                        b"ustar" => opts.format = ArchiveFormat::Ustar,
                        b"pax" => opts.format = ArchiveFormat::Pax,
                        b"cpio" => opts.format = ArchiveFormat::Cpio,
                        _ => {
                            emit_diag(sys, program_name, None, b"unsupported archive format");
                            return 1;
                        }
                    }
                }
                b'X' => opts.same_dev = true,
                _ => {}
            },
        }
    }

    if opts.complement && opts.first_match {
        emit_diag(sys, program_name, None, b"-c and -n are mutually exclusive");
        return 1;
    }

    opts.mode = match (flag_r, flag_w) {
        (false, false) => PaxMode::List,
        (true, false) => PaxMode::Read,
        (false, true) => PaxMode::Write,
        (true, true) => PaxMode::Copy,
    };

    if opts.append && opts.mode != PaxMode::Write {
        emit_diag(sys, program_name, None, b"-a is only valid in write mode (-w)");
        return 1;
    }

    match opts.mode {
        PaxMode::List => run_list_mode(sys, &opts, program_name),
        PaxMode::Read => run_read_mode(sys, &opts, program_name),
        PaxMode::Write => run_write_mode(sys, &opts, program_name),
        PaxMode::Copy => run_copy_mode(sys, &opts, program_name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{
        BlkZoneInfo, FloppyParam, NetlinkRoute, RtcDateTime, RtcWkalm, SchedUclampAttr,
        StatFsInfo, SyncMode, SyncStep, TermiosState, TimeoutOutcome, UtsName, WatchdogDevInfo,
    };

    #[derive(Default)]
    struct TestSys {
        mock: MockSys,
        open_writes: BTreeMap<i32, (Vec<u8>, Vec<u8>)>,
        next_fd: i32,
        utimens_log: Vec<(Vec<u8>, Option<[(i64, i64); 2]>, bool)>,
        chown_log: Vec<(Vec<u8>, Option<u32>, Option<u32>)>,
        tty_in: Vec<u8>,
        tty_pos: usize,
        tty_out: Vec<u8>,
        has_tty: bool,
    }

    impl TestSys {
        fn new() -> Self {
            Self {
                mock: MockSys::default(),
                open_writes: BTreeMap::new(),
                next_fd: 100,
                utimens_log: Vec::new(),
                chown_log: Vec::new(),
                tty_in: Vec::new(),
                tty_pos: 0,
                tty_out: Vec::new(),
                has_tty: false,
            }
        }
    }

    impl Sys for TestSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.mock.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.mock.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.mock.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.mock.is_tty(fd) }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.mock.tty_name(fd) }
        fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> { self.mock.link(oldpath, newpath) }
        fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
            self.mock.files.remove(path);
            self.mock.symlinks.remove(path);
            self.mock.unlink(path)
        }
        fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.mock.read_file(path) }
        fn geteuid(&self) -> u32 { self.mock.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.mock.env_vars() }
        fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> { self.mock.env_var(name) }
        fn uname(&self) -> Result<UtsName, i32> { self.mock.uname() }
        fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> { self.mock.sethostname(name) }
        fn get_niceness(&self) -> Result<i32, i32> { self.mock.get_niceness() }
        fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> { self.mock.set_niceness(niceval) }
        fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 { self.mock.execvp(file, argv) }
        fn nproc(&self, all: bool) -> usize { self.mock.nproc(all) }
        fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.mock.readlink(path) }
        fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> { self.mock.lstat_kind(path) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.mock.getcwd() }
        fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> { self.mock.nanosleep(secs, nsecs) }
        fn sync_all(&mut self) { self.mock.sync_all() }
        fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)> { self.mock.sync_file(path, mode) }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.mock.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.mock.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.mock.get_umask() }
        fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.mock.mkfifo(path, mode) }
        fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> { self.mock.mknod(path, kind_and_mode, dev) }
        fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.mock.lchmod(path, mode) }
        fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> { self.mock.read_stdin(buf) }
        fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> { self.mock.stat(path, follow_symlinks) }
        fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> { self.mock.statfs_namelen(path) }
        fn getuid(&self) -> u32 { self.mock.getuid() }
        fn getgid(&self) -> u32 { self.mock.getgid() }
        fn getegid(&self) -> u32 { self.mock.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.mock.getgroups() }
        fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> { self.mock.getrandom(buf) }
        fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.mock.create_file_excl(path, mode) }
        fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.mock.mkdir(path, mode) }
        fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> { self.mock.rmdir(path) }
        fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> { self.mock.open_truncate_target(path, no_create) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.mock.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.mock.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> { self.mock.ftruncate_fd(fd, size) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            if let Some((path, buf)) = self.open_writes.remove(&fd) {
                self.mock.files.insert(path, buf);
            }
            Ok(())
        }
        fn execvp_with_env(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])]) -> i32 {
            self.mock.execvp_with_env(file, argv, env_overrides)
        }
        fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> { self.mock.kill_signal(pid, sig) }
        fn ignore_signal(&mut self, sig: i32) { self.mock.ignore_signal(sig) }
        fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> { self.mock.open_file_read(path) }
        fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
            if fd == 99 {
                let rem = self.tty_in.len().saturating_sub(self.tty_pos);
                let n = buf.len().min(rem);
                buf[..n].copy_from_slice(&self.tty_in[self.tty_pos..self.tty_pos + n]);
                self.tty_pos += n;
                return Ok(n);
            }
            self.mock.read_fd(fd, buf)
        }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> { self.mock.open_write_target(path, append) }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            if fd == 99 {
                self.tty_out.extend_from_slice(data);
                return Ok(());
            }
            if let Some((_, buf)) = self.open_writes.get_mut(&fd) {
                buf.extend_from_slice(data);
                Ok(())
            } else {
                Err(9)
            }
        }
        fn utimensat_path(
            &mut self,
            _fd: Option<i32>,
            path: Option<&[u8]>,
            times: Option<[(i64, i64); 2]>,
            no_deref: bool,
        ) -> Result<(), i32> {
            if let Some(p) = path {
                self.utimens_log.push((p.to_vec(), times, no_deref));
            }
            Ok(())
        }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.mock.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.mock.clock_boottime_timespec() }
        fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> { self.mock.chroot_dir(path) }
        fn chdir(&mut self, path: &[u8]) -> Result<(), i32> { self.mock.chdir(path) }
        fn setuid(&mut self, uid: u32) -> Result<(), i32> { self.mock.setuid(uid) }
        fn setgid(&mut self, gid: u32) -> Result<(), i32> { self.mock.setgid(gid) }
        fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> { self.mock.setgroups(gids) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.mock.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> { self.mock.lseek_set(fd, offset) }
        fn stdout_is_append(&self) -> bool { self.mock.stdout_is_append() }
        fn run_with_timeout(&mut self, command: &[u8], argv: &[&[u8]], timeout: Option<(u64, u32)>, kill_after: Option<(u64, u32)>, term_signal: i32, foreground: bool, verbose_term_msg: Option<&[u8]>, verbose_kill_msg: Option<&[u8]>) -> TimeoutOutcome {
            self.mock.run_with_timeout(command, argv, timeout, kill_after, term_signal, foreground, verbose_term_msg, verbose_kill_msg)
        }
        fn linkat_follow(&mut self, oldpath: &[u8], newpath: &[u8], follow_symlinks: bool) -> Result<(), i32> {
            self.mock.linkat_follow(oldpath, newpath, follow_symlinks)
        }
        fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> { self.mock.symlink(target, linkpath) }
        fn rename_noreplace(&mut self, oldpath: &[u8], newpath: &[u8], noreplace: bool) -> Result<(), i32> {
            self.mock.rename_noreplace(oldpath, newpath, noreplace)
        }
        fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> { self.mock.euidaccess(path, mode) }
        fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.mock.read_dir(path) }
        fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32> { self.mock.open_shred_write(path, force) }
        fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32> { self.mock.open_dir_readonly(path) }
        fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32> { self.mock.fsync_fd(fd, data_only) }
        fn statfs_info(&self, path: &[u8]) -> Result<StatFsInfo, i32> { self.mock.statfs_info(path) }
        fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.mock.chmod_path(path, mode) }
        fn open_dd_output(&mut self, path: &[u8], creat: bool, excl: bool, trunc: bool, append: bool) -> Result<i32, i32> {
            self.mock.open_dd_output(path, creat, excl, trunc, append)
        }
        fn run_filter_pipe(&mut self, shell_cmd: &[u8], file_env: &[u8], input: &[u8]) -> Result<i32, i32> {
            self.mock.run_filter_pipe(shell_cmd, file_env, input)
        }
        fn chown_path(&mut self, path: &[u8], uid: Option<u32>, gid: Option<u32>, deref: bool) -> Result<(), i32> {
            self.chown_log.push((path.to_vec(), uid, gid));
            if self.mock.symlinks.contains_key(path) {
                return Ok(());
            }
            self.mock.chown_path(path, uid, gid, deref)
        }
        fn open_nohup_out(&mut self, path: &[u8]) -> Result<i32, i32> { self.mock.open_nohup_out(path) }
        fn dup2_fd(&mut self, oldfd: i32, newfd: i32) -> Result<(), i32> { self.mock.dup2_fd(oldfd, newfd) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.mock.cpu_avx_support() }
        fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> { self.mock.rename_exchange(oldpath, newpath) }
        fn open_create_mode(&mut self, path: &[u8], mode: u32, trunc: bool, excl: bool) -> Result<i32, i32> {
            let _ = self.mock.open_create_mode(path, mode, trunc, excl)?;
            let fd = self.next_fd;
            self.next_fd += 1;
            let init = if trunc {
                Vec::new()
            } else {
                self.mock.files.get(path).cloned().unwrap_or_default()
            };
            self.open_writes.insert(fd, (path.to_vec(), init));
            Ok(fd)
        }
        fn execvp_env_full(&mut self, file: &[u8], argv: &[&[u8]], env_exact: &[(&[u8], &[u8])], default_sigs: &[i32], ignore_sigs: &[i32], block_sigs: &[i32]) -> i32 {
            self.mock.execvp_env_full(file, argv, env_exact, default_sigs, ignore_sigs, block_sigs)
        }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.mock.tcgetattr_fd(fd) }
        fn tcsetattr_fd(&mut self, fd: i32, drain: bool, state: &TermiosState) -> Result<(), i32> { self.mock.tcsetattr_fd(fd, drain, state) }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.mock.tiocgwinsz_fd(fd) }
        fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32> { self.mock.tiocswinsz_fd(fd, rows, cols) }
        fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> { self.mock.fadvise_fd(fd, offset, len, advice) }
        fn reboot_cad(&mut self, hard: bool) -> Result<(), i32> { self.mock.reboot_cad(hard) }
        fn setpgid_self(&mut self, foreground: bool) -> Result<(), (&'static [u8], i32)> { self.mock.setpgid_self(foreground) }
        fn setsid_exec(&mut self, force_fork: bool, wait_child: bool, ctty: bool, file: &[u8], argv: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> {
            self.mock.setsid_exec(force_fork, wait_child, ctty, file, argv)
        }
        fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
            if path == b"/dev/tty" && self.has_tty {
                return Ok(99);
            }
            self.mock.open_file_rdwr(path)
        }
        fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> { self.mock.pread_fd(fd, buf, offset) }
        fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> { self.mock.fchmod_fd(fd, mode) }
        fn pivot_root_paths(&mut self, new_root: &[u8], put_old: &[u8]) -> Result<(), i32> { self.mock.pivot_root_paths(new_root, put_old) }
        fn blkpg_part(&mut self, fd: i32, op: i32, pno: i32, start_bytes: i64, length_bytes: i64) -> Result<(), i32> { self.mock.blkpg_part(fd, op, pno, start_bytes, length_bytes) }
        fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32> { self.mock.fsfreeze_fd(fd, freeze) }
        fn getpriority_who(&self, which: i32, who: u32) -> Result<i32, i32> { self.mock.getpriority_who(which, who) }
        fn setpriority_who(&mut self, which: i32, who: u32, prio: i32) -> Result<(), i32> { self.mock.setpriority_who(which, who, prio) }
        fn ioprio_get(&self, which: i32, who: i32) -> Result<i32, i32> { self.mock.ioprio_get(which, who) }
        fn ioprio_set(&mut self, which: i32, who: i32, ioprio: i32) -> Result<(), i32> { self.mock.ioprio_set(which, who, ioprio) }
        fn copy_file_range_fd(&mut self, fd_in: i32, off_in: &mut i64, fd_out: i32, off_out: &mut i64, len: usize) -> Result<usize, i32> {
            self.mock.copy_file_range_fd(fd_in, off_in, fd_out, off_out, len)
        }
        fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32> { self.mock.mount_move(src, target) }
        fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32> { self.mock.umount_flags(target, flags) }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.mock.cleanup_old_root_if_initramfs(cfd) }
        fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 { self.mock.execv_direct(file, argv) }
        fn access_exec(&self, path: &[u8]) -> Result<(), i32> { self.mock.access_exec(path) }
        fn raw_ioctl(&mut self, fd: i32, set: bool, raw_minor: i32, block_major: u64, block_minor: u64) -> Result<(u64, u64), i32> {
            self.mock.raw_ioctl(fd, set, raw_minor, block_major, block_minor)
        }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.mock.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, begin: bool) -> Result<(), i32> { self.mock.floppy_format_beg_end(fd, begin) }
        fn floppy_format_track(&mut self, fd: i32, head: u32, track: u32) -> Result<(), i32> { self.mock.floppy_format_track(fd, head, track) }
        fn getpid(&self) -> i32 { self.mock.getpid() }
        fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32> { self.mock.sched_getaffinity_bytes(pid, mask) }
        fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32> { self.mock.sched_setaffinity_bytes(pid, mask) }
        fn sched_getattr_pid(&self, pid: i32) -> Result<SchedUclampAttr, i32> { self.mock.sched_getattr_pid(pid) }
        fn sched_setattr_pid(&mut self, pid: i32, attr: &SchedUclampAttr) -> Result<(), i32> { self.mock.sched_setattr_pid(pid, attr) }
        fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32> { self.mock.pidfd_open_pid(pid) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.mock.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, pidfd: i32, cmd: u64) -> Result<i32, i32> { self.mock.pidfd_ns_ioctl(pidfd, cmd) }
        fn timerfd_open_monotonic(&mut self, sec: i64, nsec: i64) -> Result<i32, (&'static [u8], i32)> { self.mock.timerfd_open_monotonic(sec, nsec) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.mock.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, epfd: i32, fd: i32, tag: u64) -> Result<(), i32> { self.mock.epoll_add_in(epfd, fd, tag) }
        fn epoll_del_fd(&mut self, epfd: i32, fd: i32) -> Result<(), i32> { self.mock.epoll_del_fd(epfd, fd) }
        fn epoll_wait_one(&mut self, epfd: i32) -> Result<u64, i32> { self.mock.epoll_wait_one(epfd) }
        fn sysv_shmget(&mut self, key: i32, size: usize, shmflg: i32) -> Result<i32, i32> { self.mock.sysv_shmget(key, size, shmflg) }
        fn sysv_msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i32> { self.mock.sysv_msgget(key, msgflg) }
        fn sysv_semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i32> { self.mock.sysv_semget(key, nsems, semflg) }
        fn posix_mq_create(&mut self, name: &[u8], mode: u32) -> Result<(), i32> { self.mock.posix_mq_create(name, mode) }
        fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32> { self.mock.swapoff_path(path) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.mock.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, size: i32) -> Result<i32, i32> { self.mock.fcntl_pipe_setsz(fd, size) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.mock.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32> { self.mock.open_blkdiscard_fd(path, force) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.mock.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, act: u8, start: u64, len: u64) -> Result<(), i32> { self.mock.blkdev_discard_range(fd, act, start, len) }
        fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> { self.mock.open_tunelp_fd(path) }
        fn ioctl_int_out(&self, fd: i32, req: u64, init: i32) -> Result<(i32, i32), i32> { self.mock.ioctl_int_out(fd, req, init) }
        fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32> { self.mock.ioctl_val(fd, req, val) }
        fn faccessat_nofollow(&self, path: &[u8]) -> Result<(), i32> { self.mock.faccessat_nofollow(path) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.mock.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, editor: &[u8], argv0: &[u8], file_arg: &[u8]) -> Result<i32, i32> { self.mock.run_editor_wait(editor, argv0, file_arg) }
        fn run_pty_replay(&mut self, shell: &[u8], command: Option<&[u8]>, echo: bool, steps: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> {
            self.mock.run_pty_replay(shell, command, echo, steps)
        }
        fn prctl_sched_core(&mut self, cmd: i32, pid: i32, scope: i32) -> Result<u64, i32> { self.mock.prctl_sched_core(cmd, pid, scope) }
        fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> { self.mock.open_wr_only_existing(path) }
        fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32> { self.mock.open_tty_wr_nonblock(path) }
        fn read_zcat_file(&mut self, path: &[u8]) -> Result<Vec<u8>, i32> { self.mock.read_zcat_file(path) }
        fn set_stdin_nonblock(&mut self, enable: bool, restore_flags: Option<i32>) -> Result<i32, i32> { self.mock.set_stdin_nonblock(enable, restore_flags) }
        fn blkpr_ioctl(&mut self, fd: i32, cmd_id: u8, key: u64, oldkey: u64, pr_type: u32, flags: u32) -> Result<i32, i32> {
            self.mock.blkpr_ioctl(fd, cmd_id, key, oldkey, pr_type, flags)
        }
        fn ldattach_run(&mut self, dev: &[u8], ldisc: i32, speed: i32, bits: u8, parity: u8, stop: u8, set_iflag: u32, clr_iflag: u32, intro: Option<&[u8]>, pause_secs: u32, gsm_mtu: u32, debug: bool, prog_name: &[u8]) -> Result<(), (u8, i32)> {
            self.mock.ldattach_run(dev, ldisc, speed, bits, parity, stop, set_iflag, clr_iflag, intro, pause_secs, gsm_mtu, debug, prog_name)
        }
        fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> { self.mock.open_ro_flags(path, nonblock) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, kind: u8, init_val: i64, noptr: bool) -> Result<u64, i32> {
            self.mock.blockdev_ioctl_typed(fd, ioc, kind, init_val, noptr)
        }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.mock.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> { self.mock.open_flock_file(path, mode_kind) }
        fn acquire_file_lock(&mut self, fd: i32, use_fcntl_ofd: bool, op: i32, nonblock: bool, start: i64, len: i64, timeout: Option<(i64, i64)>) -> Result<(), i32> {
            self.mock.acquire_file_lock(fd, use_fcntl_ofd, op, nonblock, start, len, timeout)
        }
        fn fork_exec_wait_flock(&mut self, close_fd: Option<i32>, cmd: &[u8], argv: &[&[u8]], program_name: &[u8]) -> Result<i32, i32> {
            self.mock.fork_exec_wait_flock(close_fd, cmd, argv, program_name)
        }
        fn page_size(&self) -> usize { self.mock.page_size() }
        fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> { self.mock.open_fallocate_file(path, create) }
        fn fallocate_fd(&mut self, fd: i32, mode: i32, offset: i64, len: i64, posix_mode: bool) -> Result<(), i32> {
            self.mock.fallocate_fd(fd, mode, offset, len, posix_mode)
        }
        fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> { self.mock.lseek_whence(fd, offset, whence) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.mock.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, file_size: u64, page_size: usize) -> Result<u64, (u8, i32)> {
            self.mock.mincore_resident_pages(fd, file_size, page_size)
        }
        fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> { self.mock.sched_get_prio_range(policy) }
        fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)> { self.mock.sched_getscheduler_pid(pid) }
        fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32> { self.mock.sched_setscheduler_pid(pid, policy, prio) }
        fn open_rfkill(&mut self, rdonly: bool, nonblock: bool) -> Result<i32, (u8, i32)> { self.mock.open_rfkill(rdonly, nonblock) }
        fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32> { self.mock.personality_syscall(persona) }
        fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32> { self.mock.open_blkzone_dev(path, write, excl) }
        fn blkzone_report_ioctl(&self, fd: i32, sector: u64, nr_zones: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.mock.blkzone_report_ioctl(fd, sector, nr_zones) }
        fn blkzone_range_ioctl(&mut self, fd: i32, op_cmd: u8, sector: u64, nr_sectors: u64) -> Result<(), i32> {
            self.mock.blkzone_range_ioctl(fd, op_cmd, sector, nr_sectors)
        }
        fn sysv_ipc_rmid(&mut self, kind: u8, id: i32) -> Result<(), i32> { self.mock.sysv_ipc_rmid(kind, id) }
        fn sysv_ipc_maxid(&self, kind: u8) -> Result<i32, i32> { self.mock.sysv_ipc_maxid(kind) }
        fn sysv_ipc_stat_id(&self, kind: u8, idx: i32) -> Result<(i32, i32), i32> { self.mock.sysv_ipc_stat_id(kind, idx) }
        fn posix_ipc_unlink(&mut self, kind: u8, name: &[u8]) -> Result<(), i32> { self.mock.posix_ipc_unlink(kind, name) }
        fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32> { self.mock.fitrim_ioctl(fd, start, len, minlen) }
        fn prlimit64_call(&mut self, pid: i32, resource: i32, new_lim: Option<(u64, u64)>) -> Result<(u64, u64), i32> {
            self.mock.prlimit64_call(pid, resource, new_lim)
        }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.mock.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.mock.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, enabled: bool, dt: &RtcDateTime) -> Result<(), i32> { self.mock.rtc_wkalm_set(fd, enabled, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, aie_on: bool) -> Result<(), i32> { self.mock.rtc_alarm_set(fd, dt, aie_on) }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.mock.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, timeout: i32) -> Result<i32, i32> { self.mock.wdctl_set_timeout(fd, timeout) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, pretimeout: i32) -> Result<i32, i32> { self.mock.wdctl_set_pretimeout(fd, pretimeout) }
        fn wdctl_set_options(&mut self, fd: i32, flags: i32) -> Result<(), i32> { self.mock.wdctl_set_options(fd, flags) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.mock.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32> { self.mock.kill_sigqueue(pid, sig, value) }
        fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32> { self.mock.pidfd_send_sig(pidfd, sig, value) }
        fn enosys_environ_addr(&self) -> u64 { self.mock.enosys_environ_addr() }
        fn enosys_exec(&mut self, bpf_insns: &[u8], file: &[u8], argv: &[&[u8]]) -> (u8, i32) { self.mock.enosys_exec(bpf_insns, file, argv) }
        fn sysv_ipc_ctl_buf(&self, kind: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32> { self.mock.sysv_ipc_ctl_buf(kind, id, cmd) }
        fn clock_gettime_id(&self, clock_id: i32) -> Result<(i64, i64), i32> { self.mock.clock_gettime_id(clock_id) }
        fn clock_getres_id(&self, clock_id: i32) -> Result<(i64, i64), i32> { self.mock.clock_getres_id(clock_id) }
        fn unix_stream_call_uuidd(&mut self, socket_path: &[u8], req: &[u8], max_reply: usize) -> Result<Vec<u8>, (&'static [u8], i32)> {
            self.mock.unix_stream_call_uuidd(socket_path, req, max_reply)
        }
        fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32> { self.mock.tioclinux_ioctl(fd, arg) }
        fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32> { self.mock.klogctl_call(syslog_type, level) }
        fn unix_socket_connect(&mut self, socket_path: &[u8], sock_mode: u8) -> Result<i32, i32> { self.mock.unix_socket_connect(socket_path, sock_mode) }
        fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32> { self.mock.setns_fd(fd, nstype) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.mock.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, file: &[u8], argv: &[&[u8]], env_exact: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> {
            self.mock.fork_exec_wait_ns(file, argv, env_exact)
        }
        fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32> { self.mock.prctl_op(option, arg2, arg3, arg4, arg5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.mock.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.mock.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.mock.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.mock.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.mock.setresgid_ids(r, e, s) }
        fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32> { self.mock.capget_v3(pid) }
        fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32> { self.mock.capset_v3(data) }
        fn mount_fs(&mut self, source: Option<&[u8]>, target: &[u8], fstype: Option<&[u8]>, flags: u64, data: Option<&[u8]>) -> Result<(), i32> {
            self.mock.mount_fs(source, target, fstype, flags, data)
        }
        fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32> { self.mock.klogctl_read_buf(syslog_type, buf) }
        fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32> { self.mock.swapon_path(path, swapflags) }
        fn unshare_flags(&mut self, flags: i32) -> Result<(), i32> { self.mock.unshare_flags(flags) }
        fn run_pty_script(&mut self, shell: &[u8], command: Option<&[u8]>, exec_argv: Option<&[&[u8]]>, echo: bool, out_fd: Option<i32>, max_bytes: Option<u64>, flush: bool) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.mock.run_pty_script(shell, command, exec_argv, echo, out_fd, max_bytes, flush)
        }
        fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> { self.mock.xattr_list(path, follow_symlinks) }
        fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32> { self.mock.xattr_get(path, name, follow_symlinks) }
        fn xattr_set(&mut self, path: &[u8], name: &[u8], value: &[u8], flags: i32, follow_symlinks: bool) -> Result<(), i32> {
            self.mock.xattr_set(path, name, value, flags, follow_symlinks)
        }
        fn xattr_remove(&mut self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<(), i32> { self.mock.xattr_remove(path, name, follow_symlinks) }
        fn netlink_dump_routes(&self, family: u8) -> Result<Vec<NetlinkRoute>, i32> { self.mock.netlink_dump_routes(family) }
        fn fork_exec_capture(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])], capture_stdout: bool, suppress_stderr: bool) -> Result<(i32, Vec<u8>), i32> {
            self.mock.fork_exec_capture(file, argv, env_overrides, capture_stdout, suppress_stderr)
        }
    }

    #[test]
    fn ustar_write_list_extract_roundtrip() {
        let mut sys = TestSys::new();
        sys.mock.dirs.push(b"src".to_vec());
        sys.mock.dirs.push(b"src/sub".to_vec());
        sys.mock.files.insert(b"src/hello.txt".to_vec(), b"hello world\n".to_vec());
        sys.mock.files.insert(b"src/sub/deep.bin".to_vec(), b"abc123".to_vec());
        sys.mock.symlinks.insert(b"src/link".to_vec(), b"hello.txt".to_vec());
        sys.mock.stats.insert(
            b"src/hello.txt".to_vec(),
            FileStat {
                dev: 1,
                ino: 10,
                nlink: 1,
                mode: 0o100755,
                uid: 1000,
                gid: 1000,
                size: 12,
                mtime_sec: 1_700_000_000,
                ..Default::default()
            },
        );

        let rc = run(b"pax", &[b"-w", b"-x", b"ustar", b"-f", b"out.tar", b"src"], &mut sys);
        assert_eq!(rc, 0);
        let archive = sys.mock.files.get(b"out.tar".as_slice()).unwrap().clone();
        assert_eq!(&archive[257..263], b"ustar\0");

        // List mode from stdin
        let mut list_sys = TestSys::new();
        list_sys.mock.stdin = archive.clone();
        assert_eq!(run(b"pax", &[b"-v"], &mut list_sys), 0);
        let listing = alloc::string::String::from_utf8(list_sys.mock.stdout.clone()).unwrap();
        assert!(listing.contains("src/hello.txt"));
        assert!(listing.contains("src/sub/deep.bin"));
        assert!(listing.contains("src/link -> hello.txt"));

        // Extract with -s prefix rewrite and -p p
        let mut ext_sys = TestSys::new();
        ext_sys.mock.stdin = archive;
        assert_eq!(
            run(b"pax", &[b"-r", b"-p", b"p", b"-s", b"/^src/dst/"], &mut ext_sys),
            0
        );
        assert_eq!(
            ext_sys.mock.files.get(b"dst/hello.txt".as_slice()).unwrap().as_slice(),
            b"hello world\n"
        );
        assert_eq!(
            ext_sys.mock.files.get(b"dst/sub/deep.bin".as_slice()).unwrap().as_slice(),
            b"abc123"
        );
        assert_eq!(
            ext_sys.mock.symlinks.get(b"dst/link".as_slice()).unwrap().as_slice(),
            b"hello.txt"
        );
        assert!(ext_sys.mock.chmod_calls.contains(&(b"dst/hello.txt".to_vec(), 0o755)));
    }

    #[test]
    fn ustar_prefix_split_and_overflow_rejection() {
        let mut sys = TestSys::new();
        let dir_part = vec![b'a'; 120];
        let file_part = vec![b'b'; 80];
        let mut path = dir_part.clone();
        path.push(b'/');
        path.extend_from_slice(&file_part);
        sys.mock.files.insert(path.clone(), b"ok".to_vec());

        assert_eq!(run(b"pax", &[b"-w", b"-x", b"ustar", &path], &mut sys), 0);
        let archive = sys.mock.stdout.clone();

        let mut ext_sys = TestSys::new();
        ext_sys.mock.stdin = archive;
        assert_eq!(run(b"pax", &[], &mut ext_sys), 0);
        let mut expected = path.clone();
        expected.push(b'\n');
        assert_eq!(ext_sys.mock.stdout, expected);

        // Path > 256 bytes cannot fit in ustar
        let mut too_long = vec![b'x'; 270];
        too_long[150] = b'/';
        let mut bad_sys = TestSys::new();
        bad_sys.mock.files.insert(too_long.clone(), b"nope".to_vec());
        assert_eq!(run(b"pax", &[b"-w", b"-x", b"ustar", &too_long], &mut bad_sys), 1);
    }

    #[test]
    fn pax_long_path_extended_headers_and_options_roundtrip() {
        let mut sys = TestSys::new();
        let mut long_path = vec![b'd'; 160];
        long_path.push(b'/');
        long_path.extend_from_slice(&vec![b'f'; 140]);
        let long_link = vec![b't'; 140];

        sys.mock.files.insert(long_path.clone(), b"pax payload".to_vec());
        sys.mock.stats.insert(
            long_path.clone(),
            FileStat {
                dev: 1,
                ino: 42,
                nlink: 1,
                mode: 0o100640,
                uid: 9_999_999,
                gid: 8_888_888,
                size: 11,
                atime_sec: 1_700_000_111,
                atime_nsec: 250_000_000,
                mtime_sec: 1_700_000_222,
                mtime_nsec: 500_000_000,
                ..Default::default()
            },
        );
        sys.mock.symlinks.insert(b"sym".to_vec(), long_link.clone());

        assert_eq!(
            run(
                b"pax",
                &[
                    b"-w",
                    b"-x",
                    b"pax",
                    b"-o",
                    b"times,comment=hello,tag:=perfile",
                    &long_path,
                    b"sym",
                ],
                &mut sys,
            ),
            0
        );
        let archive = sys.mock.stdout.clone();

        // List with -o delete=path drops the long path override? Test normal list first:
        let mut list_sys = TestSys::new();
        list_sys.mock.stdin = archive.clone();
        assert_eq!(run(b"pax", &[], &mut list_sys), 0);
        let listed = list_sys.mock.stdout;
        assert!(listed.windows(long_path.len()).any(|w| w == long_path.as_slice()));
        assert!(listed.windows(3).any(|w| w == b"sym"));

        // Extract round-trip
        let mut ext_sys = TestSys::new();
        ext_sys.mock.stdin = archive;
        assert_eq!(run(b"pax", &[b"-r", b"-p", b"e"], &mut ext_sys), 0);
        assert_eq!(
            ext_sys.mock.files.get(&long_path).unwrap().as_slice(),
            b"pax payload"
        );
        assert_eq!(
            ext_sys.mock.symlinks.get(b"sym".as_slice()).unwrap().as_slice(),
            long_link.as_slice()
        );
        assert!(
            ext_sys
                .chown_log
                .iter()
                .any(|(p, u, g)| p == &long_path && *u == Some(9_999_999) && *g == Some(8_888_888))
        );
        assert!(ext_sys.utimens_log.iter().any(|(p, t, _)| {
            p == &long_path && *t == Some([(1_700_000_111, 250_000_000), (1_700_000_222, 500_000_000)])
        }));
    }

    #[test]
    fn cpio_odc_and_newc_roundtrips() {
        let mut sys = TestSys::new();
        sys.mock.files.insert(b"alpha.txt".to_vec(), b"alpha data".to_vec());
        sys.mock.symlinks.insert(b"beta.lnk".to_vec(), b"alpha.txt".to_vec());

        assert_eq!(
            run(b"pax", &[b"-w", b"-x", b"cpio", b"alpha.txt", b"beta.lnk"], &mut sys),
            0
        );
        let archive = sys.mock.stdout.clone();
        assert!(archive.starts_with(b"070707"));

        let mut list_sys = TestSys::new();
        list_sys.mock.stdin = archive.clone();
        assert_eq!(run(b"pax", &[], &mut list_sys), 0);
        assert_eq!(list_sys.mock.stdout, b"alpha.txt\nbeta.lnk\n");

        let mut ext_sys = TestSys::new();
        ext_sys.mock.stdin = archive;
        assert_eq!(run(b"pax", &[b"-r"], &mut ext_sys), 0);
        assert_eq!(
            ext_sys.mock.files.get(b"alpha.txt".as_slice()).unwrap().as_slice(),
            b"alpha data"
        );
        assert_eq!(
            ext_sys.mock.symlinks.get(b"beta.lnk".as_slice()).unwrap().as_slice(),
            b"alpha.txt"
        );

        // Also verify reading 070701 newc SVR4 format
        let mut newc = Vec::new();
        let name = b"hi.txt\0";
        let data = b"newc!";
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            1u32, 0o100644u32, 0u32, 0u32, 1u32, 100u32, data.len(), 0u32, 0u32, 0u32, 0u32, name.len(), 0u32
        );
        newc.extend_from_slice(hdr.as_bytes());
        newc.extend_from_slice(name);
        while newc.len() % 4 != 0 {
            newc.push(0);
        }
        newc.extend_from_slice(data);
        while newc.len() % 4 != 0 {
            newc.push(0);
        }
        let tname = b"TRAILER!!!\0";
        let thdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, tname.len(), 0
        );
        newc.extend_from_slice(thdr.as_bytes());
        newc.extend_from_slice(tname);
        while newc.len() % 4 != 0 {
            newc.push(0);
        }

        let mut newc_sys = TestSys::new();
        newc_sys.mock.stdin = newc;
        assert_eq!(run(b"pax", &[b"-r"], &mut newc_sys), 0);
        assert_eq!(newc_sys.mock.files.get(b"hi.txt".as_slice()).unwrap().as_slice(), b"newc!");
    }

    fn make_gzip_stream(raw: &[u8]) -> Vec<u8> {
        let z = rustbox_core::zlib_cramfs::zlib_compress(raw);
        let deflate = &z[2..z.len() - 4];
        let mut crc: u32 = 0xffff_ffff;
        for &b in raw {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        crc = !crc;
        let mut out = Vec::with_capacity(10 + deflate.len() + 8);
        out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
        out.extend_from_slice(deflate);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn gzip_autodetect_and_regex_substitutions() {
        let mut sys = TestSys::new();
        sys.mock.files.insert(b"usr/bin/tool_12".to_vec(), b"bin".to_vec());
        sys.mock.files.insert(b"usr/lib/foo".to_vec(), b"lib".to_vec());

        assert_eq!(
            run(b"pax", &[b"-w", b"usr/bin/tool_12", b"usr/lib/foo"], &mut sys),
            0
        );
        let gz = make_gzip_stream(&sys.mock.stdout);

        let mut ext_sys = TestSys::new();
        ext_sys.mock.stdin = gz;
        assert_eq!(
            run(
                b"pax",
                &[
                    b"-r",
                    b"-s",
                    b"#_#-#g",
                    b"-s",
                    b"@^usr/\\([^/]*\\)/@local/\\1/@p",
                ],
                &mut ext_sys,
            ),
            0
        );
        // First matching -s stops further -s expressions: usr/bin/tool_12 -> usr/bin/tool-12
        assert_eq!(
            ext_sys.mock.files.get(b"usr/bin/tool-12".as_slice()).unwrap().as_slice(),
            b"bin"
        );
        // Second file had no '_' so second -s matched and printed to stderr:
        assert_eq!(
            ext_sys.mock.files.get(b"local/lib/foo".as_slice()).unwrap().as_slice(),
            b"lib"
        );
        assert_eq!(ext_sys.mock.stderr, b"usr/lib/foo >> local/lib/foo\n");

        // Also verify raw zlib stream auto-detection and list-time & backreference
        let zstream = rustbox_core::zlib_cramfs::zlib_compress(&sys.mock.stdout);
        let mut list_sys = TestSys::new();
        list_sys.mock.stdin = zstream;
        assert_eq!(
            run(b"pax", &[b"-s", b",tool_12,[&],"], &mut list_sys),
            0
        );
        assert_eq!(list_sys.mock.stdout, b"usr/bin/[tool_12]\nusr/lib/foo\n");
    }

    #[test]
    fn patterns_complement_nodir_firstmatch_and_overwrite_controls() {
        let mut sys = TestSys::new();
        sys.mock.dirs.push(b"a".to_vec());
        sys.mock.files.insert(b"a/1".to_vec(), b"one".to_vec());
        sys.mock.files.insert(b"a/2".to_vec(), b"two".to_vec());
        sys.mock.files.insert(b"b".to_vec(), b"bee".to_vec());
        assert_eq!(run(b"pax", &[b"-w", b"a", b"b"], &mut sys), 0);
        let archive = sys.mock.stdout.clone();

        // -n selects first match for "a/*" -> only "a/1"
        let mut n_sys = TestSys::new();
        n_sys.mock.stdin = archive.clone();
        assert_eq!(run(b"pax", &[b"-n", b"a/*"], &mut n_sys), 0);
        assert_eq!(n_sys.mock.stdout, b"a/1\n");

        // -c complements: exclude "a" subtree -> only "b"
        let mut c_sys = TestSys::new();
        c_sys.mock.stdin = archive.clone();
        assert_eq!(run(b"pax", &[b"-c", b"a"], &mut c_sys), 0);
        assert_eq!(c_sys.mock.stdout, b"b\n");

        // -d matches directory itself without descending
        let mut d_sys = TestSys::new();
        d_sys.mock.stdin = archive.clone();
        assert_eq!(run(b"pax", &[b"-d", b"a"], &mut d_sys), 0);
        assert_eq!(d_sys.mock.stdout, b"a\n");

        // -k prevents overwriting existing file; -u updates only if newer
        let mut k_sys = TestSys::new();
        k_sys.mock.stdin = archive.clone();
        k_sys.mock.files.insert(b"b".to_vec(), b"keepme".to_vec());
        assert_eq!(run(b"pax", &[b"-r", b"-k", b"b"], &mut k_sys), 0);
        assert_eq!(k_sys.mock.files.get(b"b".as_slice()).unwrap().as_slice(), b"keepme");

        let mut u_sys = TestSys::new();
        u_sys.mock.stdin = archive;
        u_sys.mock.files.insert(b"b".to_vec(), b"newer".to_vec());
        u_sys.mock.stats.insert(
            b"b".to_vec(),
            FileStat { mode: 0o100644, mtime_sec: 100, ..Default::default() },
        );
        assert_eq!(run(b"pax", &[b"-r", b"-u", b"b"], &mut u_sys), 0);
        assert_eq!(u_sys.mock.files.get(b"b".as_slice()).unwrap().as_slice(), b"newer");
    }

    #[test]
    fn write_stdin_append_blocksize_and_copy_mode() {
        let mut sys = TestSys::new();
        sys.mock.files.insert(b"f1".to_vec(), b"first".to_vec());
        sys.mock.files.insert(b"f2".to_vec(), b"second".to_vec());
        sys.mock.stdin = b"f1\n".to_vec();

        // Write from stdin list with -b 4096 to -f arch.tar
        assert_eq!(
            run(b"pax", &[b"-w", b"-b", b"4096", b"-f", b"arch.tar"], &mut sys),
            0
        );
        assert_eq!(sys.mock.files.get(b"arch.tar".as_slice()).unwrap().len() % 4096, 0);

        // Append f2 with -a
        assert_eq!(
            run(b"pax", &[b"-w", b"-a", b"-f", b"arch.tar", b"f2"], &mut sys),
            0
        );
        // Format mismatch with -a fails immediately
        assert_eq!(
            run(b"pax", &[b"-w", b"-a", b"-x", b"cpio", b"-f", b"arch.tar", b"f2"], &mut sys),
            1
        );

        let mut list_sys = TestSys::new();
        list_sys.mock.stdin = sys.mock.files.get(b"arch.tar".as_slice()).unwrap().clone();
        assert_eq!(run(b"pax", &[], &mut list_sys), 0);
        assert_eq!(list_sys.mock.stdout, b"f1\nf2\n");

        // Copy mode (-r -w -l)
        sys.mock.dirs.push(b"dest".to_vec());
        assert_eq!(run(b"pax", &[b"-r", b"-w", b"-l", b"f1", b"dest"], &mut sys), 0);
        assert!(sys.mock.links.contains(&(b"f1".to_vec(), b"dest/f1".to_vec())));
    }

    #[test]
    fn interactive_symlinks_same_dev_restore_atime_and_o_options() {
        let mut sys = TestSys::new();
        sys.mock.dirs.push(b"root".to_vec());
        sys.mock.dirs.push(b"root/mnt".to_vec());
        sys.mock.files.insert(b"root/keep.txt".to_vec(), b"keep".to_vec());
        sys.mock.files.insert(b"root/mnt/other.txt".to_vec(), b"other".to_vec());
        sys.mock.files.insert(b"target.txt".to_vec(), b"tgt".to_vec());
        sys.mock.symlinks.insert(b"cmdlink".to_vec(), b"target.txt".to_vec());
        sys.mock.stats.insert(
            b"root".to_vec(),
            FileStat { dev: 10, ino: 1, mode: 0o040755, ..Default::default() },
        );
        sys.mock.stats.insert(
            b"root/mnt".to_vec(),
            FileStat { dev: 20, ino: 2, mode: 0o040755, ..Default::default() },
        );
        sys.mock.stats.insert(
            b"root/keep.txt".to_vec(),
            FileStat {
                dev: 10,
                ino: 3,
                nlink: 1,
                mode: 0o100644,
                atime_sec: 111,
                mtime_sec: 222,
                ..Default::default()
            },
        );

        // -X skips root/mnt contents, -H follows cmdlink, -t restores atime on root/keep.txt
        assert_eq!(
            run(b"pax", &[b"-w", b"-X", b"-H", b"-t", b"root", b"cmdlink"], &mut sys),
            0
        );
        assert!(sys.utimens_log.iter().any(|(p, t, _)| {
            p == b"root/keep.txt" && *t == Some([(111, 0), (222, 0)])
        }));

        let archive = sys.mock.stdout.clone();
        let mut list_sys = TestSys::new();
        list_sys.mock.stdin = archive.clone();
        assert_eq!(
            run(b"pax", &[b"-o", b"listopt=%(name)s|%(size)u"], &mut list_sys),
            0
        );
        let listed = alloc::string::String::from_utf8(list_sys.mock.stdout).unwrap();
        assert!(listed.contains("root/keep.txt|4"));
        assert!(!listed.contains("root/mnt/other.txt"));
        assert!(listed.contains("cmdlink|3"));

        // Interactive -i extract: keep root via ".", rename root/keep.txt, skip root/mnt & cmdlink
        let mut tty_sys = TestSys::new();
        tty_sys.has_tty = true;
        tty_sys.tty_in = b".\nrenamed.txt\n\n\n".to_vec();
        tty_sys.mock.stdin = archive.clone();
        assert_eq!(run(b"pax", &[b"-r", b"-i"], &mut tty_sys), 0);
        assert!(tty_sys.mock.files.contains_key(b"renamed.txt".as_slice()));
        assert!(!tty_sys.mock.files.contains_key(b"cmdlink".as_slice()));

        // EOF on /dev/tty exits non-zero
        let mut eof_sys = TestSys::new();
        eof_sys.has_tty = true;
        eof_sys.mock.stdin = archive;
        assert_eq!(run(b"pax", &[b"-r", b"-i"], &mut eof_sys), 1);
    }
}
