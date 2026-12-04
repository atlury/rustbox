// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_extra_operand, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::base_name;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::size::{SizeError, parse_unsigned_with_suffix_gnu};
use rustbox_sys::{DD_O_APPEND, DD_O_NONBLOCK, FileStat, Sys};

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const ADDITIONAL_SUFFIX_VAL: i32 = 256;
const FILTER_VAL: i32 = 257;
const NUMERIC_SUFFIXES_VAL: i32 = 258;
const HEX_SUFFIXES_VAL: i32 = 259;
const VERBOSE_VAL: i32 = 260;
const IO_BLKSIZE_VAL: i32 = 261;

const EPERM_OR_EPIPE: i32 = 32;
const EMFILE_ERR: i32 = 24;
const ENFILE_ERR: i32 = 23;
const EEXIST_ERR: i32 = 17;
const EINTR_ERR: i32 = 4;
const ENAMETOOLONG_ERR: i32 = 36;
const DEFAULT_IO_BLKSIZE: usize = 128 * 1024;
const MAX_POS_I64: u64 = i64::MAX as u64;

const SPECS: [OptSpec<'static>; 26] = [
    OptSpec { long: "suffix-length", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
    OptSpec { long: "additional-suffix", short: None, arg_kind: OptArgKind::Required, val: ADDITIONAL_SUFFIX_VAL },
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "line-bytes", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "numeric-suffixes", short: None, arg_kind: OptArgKind::Optional, val: NUMERIC_SUFFIXES_VAL },
    OptSpec { long: "", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "hex-suffixes", short: None, arg_kind: OptArgKind::Optional, val: HEX_SUFFIXES_VAL },
    OptSpec { long: "elide-empty-files", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "filter", short: None, arg_kind: OptArgKind::Required, val: FILTER_VAL },
    OptSpec { long: "lines", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "number", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "separator", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "unbuffered", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "-io-blksize", short: None, arg_kind: OptArgKind::Required, val: IO_BLKSIZE_VAL },
    OptSpec { long: "verbose", short: None, arg_kind: OptArgKind::None, val: VERBOSE_VAL },
    OptSpec { long: "", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 },
    OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::None, val: b'2' as i32 },
    OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    OptSpec { long: "", short: Some(b'4'), arg_kind: OptArgKind::None, val: b'4' as i32 },
    OptSpec { long: "", short: Some(b'5'), arg_kind: OptArgKind::None, val: b'5' as i32 },
    OptSpec { long: "", short: Some(b'6'), arg_kind: OptArgKind::None, val: b'6' as i32 },
    OptSpec { long: "", short: Some(b'7'), arg_kind: OptArgKind::None, val: b'7' as i32 },
    OptSpec { long: "", short: Some(b'8'), arg_kind: OptArgKind::None, val: b'8' as i32 },
    OptSpec { long: "", short: Some(b'9'), arg_kind: OptArgKind::None, val: b'9' as i32 },
];

#[derive(Clone, Copy)]
enum SplitMode {
    Lines(u64),
    Bytes(u64),
    LineBytes(u64),
    ChunkBytes(u64, Option<u64>),
    ChunkLines(u64, Option<u64>),
    ChunkRound(u64, Option<u64>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SplitWay {
    Undef,
    Digits,
    Other,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE [PREFIX]]\n",
            "Output pieces of FILE to PREFIXaa, PREFIXab, ...;\n",
            "default size is 1000 lines, and default PREFIX is 'x'.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --suffix-length=N\n",
            "         generate suffixes of length N (default 2)\n",
            "      --additional-suffix=SUFFIX\n",
            "         append an additional SUFFIX to file names\n",
            "  -b, --bytes=SIZE\n",
            "         put SIZE bytes per output file\n",
            "  -C, --line-bytes=SIZE\n",
            "         put at most SIZE bytes of records per output file\n",
            "  -d\n",
            "         use numeric suffixes starting at 0, not alphabetic\n",
            "      --numeric-suffixes[=FROM]\n",
            "         same as -d, but allow setting the start value\n",
            "  -x\n",
            "         use hex suffixes starting at 0, not alphabetic\n",
            "      --hex-suffixes[=FROM]\n",
            "         same as -x, but allow setting the start value\n",
            "  -e, --elide-empty-files\n",
            "         do not generate empty output files with '-n'\n",
            "      --filter=COMMAND\n",
            "         write to shell COMMAND; file name is $FILE\n",
            "  -l, --lines=NUMBER\n",
            "         put NUMBER lines/records per output file\n",
            "  -n, --number=CHUNKS\n",
            "         generate CHUNKS output files; see explanation below\n",
            "  -t, --separator=SEP\n",
            "         use SEP instead of newline as the record separator;\n",
            "         '\\0' (zero) specifies the NUL character\n",
            "  -u, --unbuffered\n",
            "         immediately copy input to output with '-n r/...'\n",
            "      --verbose\n",
            "         print a diagnostic just before each output file is opened\n",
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
            "CHUNKS may be:\n",
            "  N       split into N files based on size of input\n",
            "  K/N     output Kth of N to standard output\n",
            "  l/N     split into N files without splitting lines/records\n",
            "  l/K/N   output Kth of N to standard output without splitting lines/records\n",
            "  r/N     like 'l' but use round robin distribution\n",
            "  r/K/N   likewise but only output Kth of N to standard output\n\n",
            "-n (except -nr) will buffer to $TMPDIR, defaulting to /tmp,\n",
            "if the input size cannot easily be determined.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "split");
    out
}

fn parse_pos_intmax_clamped(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0u64;
    for &b in raw {
        let d = u64::from(b - b'0');
        v = v
            .checked_mul(10)
            .and_then(|x| x.checked_add(d))
            .map(|x| x.min(MAX_POS_I64))
            .unwrap_or(MAX_POS_I64);
    }
    if v == 0 { None } else { Some(v) }
}

fn parse_pos_u64_clamped(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0u64;
    for &b in raw {
        let d = u64::from(b - b'0');
        v = v
            .checked_mul(10)
            .and_then(|x| x.checked_add(d))
            .unwrap_or(u64::MAX);
    }
    if v == 0 { None } else { Some(v) }
}

fn parse_n_units_size(raw: &[u8]) -> Option<u64> {
    match parse_unsigned_with_suffix_gnu(raw, b"bEGKkMmPQRTYZ", true, true) {
        Ok(0) | Err(SizeError::Invalid) => None,
        Ok(v) => Some(v.min(MAX_POS_I64 as u128) as u64),
        Err(SizeError::Overflow) => Some(MAX_POS_I64),
    }
}

fn parse_chunk_spec(raw: &[u8], program_name: &[u8], locale: LocaleKind, sys: &mut dyn Sys) -> Result<SplitMode, i32> {
    let mut s = raw;
    while s.first().is_some_and(|b| b.is_ascii_whitespace()) {
        s = &s[1..];
    }
    let (kind, rest) = if let Some(after) = s.strip_prefix(b"l/") {
        (1u8, after)
    } else if let Some(after) = s.strip_prefix(b"r/") {
        (2u8, after)
    } else {
        (0u8, s)
    };
    let (k_opt, n) = if let Some(slash) = rest.iter().position(|&b| b == b'/') {
        let k_part = &rest[..slash];
        let n_part = &rest[slash + 1..];
        let Some(k) = parse_pos_intmax_clamped(k_part) else {
            let mut msg = Vec::from(&b"invalid number of chunks: "[..]);
            msg.extend_from_slice(&quote_locale(rest, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        };
        let Some(n) = parse_pos_intmax_clamped(n_part) else {
            let mut msg = Vec::from(&b"invalid number of chunks: "[..]);
            msg.extend_from_slice(&quote_locale(n_part, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        };
        if k > n {
            let mut msg = Vec::from(&b"invalid chunk number: "[..]);
            msg.extend_from_slice(&quote_locale(k_part, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        }
        (Some(k), n)
    } else {
        let Some(n) = parse_pos_intmax_clamped(rest) else {
            let mut msg = Vec::from(&b"invalid number of chunks: "[..]);
            msg.extend_from_slice(&quote_locale(rest, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        };
        (None, n)
    };
    Ok(match kind {
        0 => SplitMode::ChunkBytes(n, k_opt),
        1 => SplitMode::ChunkLines(n, k_opt),
        _ => SplitMode::ChunkRound(n, k_opt),
    })
}

struct SuffixGen {
    alphabet: &'static [u8],
    outbase: Vec<u8>,
    add_suffix: Vec<u8>,
    suffix_len: usize,
    auto_len: bool,
    sufindex: Vec<usize>,
    initialized: bool,
    start_str: Option<Vec<u8>>,
}

impl SuffixGen {
    fn next_name(
        &mut self,
        program_name: &[u8],
        locale: LocaleKind,
        sys: &mut dyn Sys,
    ) -> Result<Vec<u8>, i32> {
        if !self.initialized {
            self.initialized = true;
            if let Some(dir) = parent_dir(&self.outbase) {
                if let Ok(name_max) = sys.statfs_namelen(&dir) {
                    let base_len = base_name(&self.outbase).len()
                        .saturating_add(self.suffix_len)
                        .saturating_add(self.add_suffix.len());
                    if base_len > name_max {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                Some(ENAMETOOLONG_ERR),
                                &quote_locale(&self.outbase, locale),
                            ),
                        );
                        return Err(1);
                    }
                }
            }
            if self.sufindex.try_reserve_exact(self.suffix_len).is_err() {
                emit_stderr(sys, &format_error(program_name, None, b"memory exhausted"));
                return Err(1);
            }
            self.sufindex.resize(self.suffix_len, 0);
            if let Some(ref s) = self.start_str {
                let offset = self.suffix_len - s.len();
                for (j, &ch) in s.iter().enumerate() {
                    let pos = self.alphabet.iter().position(|&b| b == ch).unwrap_or(0);
                    self.sufindex[offset + j] = pos;
                }
            }
        } else {
            let mut pos = self.suffix_len;
            let mut widened = false;
            while pos > 0 {
                pos -= 1;
                self.sufindex[pos] += 1;
                if self.auto_len && pos == 0 && self.sufindex[0] + 1 == self.alphabet.len() {
                    self.outbase.push(self.alphabet[self.sufindex[0]]);
                    self.suffix_len += 1;
                    self.sufindex = vec![0; self.suffix_len];
                    widened = true;
                    break;
                }
                if self.sufindex[pos] < self.alphabet.len() {
                    break;
                }
                if pos == 0 {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"output file suffixes exhausted"),
                    );
                    return Err(1);
                }
                self.sufindex[pos] = 0;
            }
            if self.suffix_len == 0 && !widened {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"output file suffixes exhausted"),
                );
                return Err(1);
            }
        }

        let total_len = self
            .outbase
            .len()
            .checked_add(self.suffix_len)
            .and_then(|v| v.checked_add(self.add_suffix.len()))
            .ok_or_else(|| {
                emit_stderr(sys, &format_error(program_name, None, b"memory exhausted"));
                1
            })?;
        let mut out = Vec::new();
        if out.try_reserve_exact(total_len).is_err() {
            emit_stderr(sys, &format_error(program_name, None, b"memory exhausted"));
            return Err(1);
        }
        out.extend_from_slice(&self.outbase);
        for &idx in &self.sufindex {
            out.push(self.alphabet[idx]);
        }
        out.extend_from_slice(&self.add_suffix);
        Ok(out)
    }
}

fn parent_dir(path: &[u8]) -> Option<Vec<u8>> {
    if let Some(slash) = path.iter().rposition(|&b| b == b'/') {
        if slash == 0 {
            Some(b"/".to_vec())
        } else {
            Some(path[..slash].to_vec())
        }
    } else {
        Some(b".".to_vec())
    }
}

struct OutState<'a> {
    sgen: SuffixGen,
    filter_cmd: Option<&'a [u8]>,
    default_sigpipe: bool,
    verbose: bool,
    elide_empty: bool,
    in_stat: FileStat,
    has_in_stat: bool,
    out_fd: Option<i32>,
    filter_pid: Option<i32>,
    out_name: Vec<u8>,
    program_name: &'a [u8],
    locale: LocaleKind,
}

impl<'a> OutState<'a> {
    fn create_output(&mut self, name: &[u8], allow_emfile: bool, sys: &mut dyn Sys) -> Result<(i32, Option<i32>), i32> {
        if let Some(cmd) = self.filter_cmd {
            let (fd, pid) = sys
                .spawn_filter_pipe(cmd, name, self.default_sigpipe)
                .map_err(|errno| {
                    if allow_emfile && (errno == EMFILE_ERR || errno == ENFILE_ERR) {
                        return -errno;
                    }
                    emit_stderr(
                        sys,
                        &format_error(self.program_name, Some(errno), b"failed to run filter command"),
                    );
                    1
                })?;
            if self.verbose {
                let mut msg = Vec::from(&b"executing with FILE="[..]);
                msg.extend_from_slice(&quote_locale(name, self.locale));
                msg.push(b'\n');
                write_stdout_checked(sys, self.program_name, &msg, 1)?;
            }
            Ok((fd, Some(pid)))
        } else {
            let fd = match sys.open_create_mode(name, 0o666, false, true) {
                Ok(fd) => fd,
                Err(EEXIST_ERR) => {
                    let fd = sys.open_create_mode(name, 0o666, false, false).map_err(|e| {
                        if allow_emfile && (e == EMFILE_ERR || e == ENFILE_ERR) {
                            return -e;
                        }
                        emit_stderr(
                            sys,
                            &format_error(self.program_name, Some(e), &quote_shell_escape(name, self.locale)),
                        );
                        1
                    })?;
                    let out_st = match sys.fstat_fd(fd) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = sys.close_fd(fd);
                            let mut msg = Vec::from(&b"failed to stat "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(name, self.locale));
                            emit_stderr(sys, &format_error(self.program_name, Some(e), &msg));
                            return Err(1);
                        }
                    };
                    if self.has_in_stat
                        && out_st.dev == self.in_stat.dev
                        && out_st.ino == self.in_stat.ino
                    {
                        let _ = sys.close_fd(fd);
                        let mut msg = quote_shell_escape_always(name, self.locale);
                        msg.extend_from_slice(b" would overwrite input; aborting");
                        emit_stderr(sys, &format_error(self.program_name, None, &msg));
                        return Err(1);
                    }
                    if (out_st.mode & 0o170000) == 0o100000 {
                        if let Err(e) = sys.ftruncate_fd(fd, 0) {
                            let _ = sys.close_fd(fd);
                            let mut msg = quote_shell_escape(name, self.locale);
                            msg.extend_from_slice(b": error truncating");
                            emit_stderr(sys, &format_error(self.program_name, Some(e), &msg));
                            return Err(1);
                        }
                    }
                    fd
                }
                Err(e) => {
                    if allow_emfile && (e == EMFILE_ERR || e == ENFILE_ERR) {
                        return Err(-e);
                    }
                    emit_stderr(
                        sys,
                        &format_error(self.program_name, Some(e), &quote_shell_escape(name, self.locale)),
                    );
                    return Err(1);
                }
            };
            if self.verbose {
                let mut msg = Vec::from(&b"creating file "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(name, self.locale));
                msg.push(b'\n');
                write_stdout_checked(sys, self.program_name, &msg, 1)?;
            }
            Ok((fd, None))
        }
    }

    fn close_fd_and_pid(
        &mut self,
        fd: Option<i32>,
        pid: Option<i32>,
        name: &[u8],
        sys: &mut dyn Sys,
    ) -> Result<(), i32> {
        if let Some(f) = fd {
            let _ = sys.close_fd(f);
        }
        if let Some(p) = pid {
            match sys.wait_filter_child(p) {
                Ok((false, 0)) => {}
                Ok((true, sig)) => {
                    if sig != 13 {
                        let cmd = self.filter_cmd.unwrap_or(b"");
                        let mut msg = Vec::from(&b"with FILE="[..]);
                        msg.extend_from_slice(&quote_locale(name, self.locale));
                        msg.extend_from_slice(format!(", signal {sig} from command: ").as_bytes());
                        msg.extend_from_slice(cmd);
                        emit_stderr(sys, &format_error(self.program_name, None, &msg));
                        return Err(sig + 128);
                    }
                }
                Ok((false, ex)) => {
                    let cmd = self.filter_cmd.unwrap_or(b"");
                    let mut msg = Vec::from(&b"with FILE="[..]);
                    msg.extend_from_slice(&quote_locale(name, self.locale));
                    msg.extend_from_slice(format!(", exit {ex} from command: ").as_bytes());
                    msg.extend_from_slice(cmd);
                    emit_stderr(sys, &format_error(self.program_name, None, &msg));
                    return Err(ex);
                }
                Err(e) => {
                    emit_stderr(
                        sys,
                        &format_error(self.program_name, Some(e), b"waiting for child process"),
                    );
                    return Err(1);
                }
            }
        }
        Ok(())
    }

    fn close_current(&mut self, sys: &mut dyn Sys) -> Result<(), i32> {
        let fd = self.out_fd.take();
        let pid = self.filter_pid.take();
        let name = core::mem::take(&mut self.out_name);
        self.close_fd_and_pid(fd, pid, &name, sys)
    }

    fn write_ignorable(
        fd: i32,
        mut data: &[u8],
        filter_mode: bool,
        name: &[u8],
        program_name: &[u8],
        locale: LocaleKind,
        sys: &mut dyn Sys,
    ) -> Result<bool, i32> {
        while !data.is_empty() {
            match sys.write_fd_partial(fd, data) {
                Ok(0) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(5), &quote_shell_escape(name, locale)),
                    );
                    return Err(1);
                }
                Ok(n) => data = &data[n..],
                Err(EINTR_ERR) => continue,
                Err(e) if filter_mode && e == EPERM_OR_EPIPE => return Ok(false),
                Err(e) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(e), &quote_shell_escape(name, locale)),
                    );
                    return Err(1);
                }
            }
        }
        Ok(true)
    }

    fn cwrite(&mut self, new_file: bool, data: &[u8], sys: &mut dyn Sys) -> Result<bool, i32> {
        if new_file {
            if data.is_empty() && self.elide_empty {
                return Ok(true);
            }
            self.close_current(sys)?;
            let name = self.sgen.next_name(self.program_name, self.locale, sys)?;
            let (fd, pid) = self.create_output(&name, false, sys)?;
            self.out_fd = Some(fd);
            self.filter_pid = pid;
            self.out_name = name;
        }
        if data.is_empty() {
            return Ok(true);
        }
        let fd = self.out_fd.unwrap();
        Self::write_ignorable(
            fd,
            data,
            self.filter_cmd.is_some(),
            &self.out_name,
            self.program_name,
            self.locale,
            sys,
        )
    }
}

fn read_chunk_in(
    in_fd: i32,
    buf: &mut [u8],
    in_file: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<usize, i32> {
    sys.read_fd(in_fd, buf).map_err(|e| {
        emit_stderr(
            sys,
            &format_error(program_name, Some(e), &quote_shell_escape(in_file, locale)),
        );
        1
    })
}

fn write_stdout_ignorable(
    data: &[u8],
    filter_mode: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    if data.is_empty() {
        return Ok(());
    }
    let _ = OutState::write_ignorable(1, data, filter_mode, b"-", program_name, locale, sys)?;
    Ok(())
}

fn bytes_split(
    n_bytes: u64,
    rem_bytes: u64,
    max_files: u64,
    in_fd: i32,
    in_file: &[u8],
    buf: &mut [u8],
    mut initial_read: Option<(usize, usize)>,
    mem_data: Option<&[u8]>,
    state: &mut OutState<'_>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let mut new_file_flag = true;
    let mut filter_ok = true;
    let mut opened = 0u64;
    let mut to_write = n_bytes.saturating_add(u64::from(0 < rem_bytes));
    let mut eof = to_write == 0;
    let mut mem_off = 0usize;

    while !eof {
        let mut n_read: usize;
        let cur_buf: &[u8];
        if let Some(full) = mem_data {
            let take = full.len().saturating_sub(mem_off).min(buf.len());
            n_read = take;
            buf[..take].copy_from_slice(&full[mem_off..mem_off + take]);
            mem_off += take;
            eof = mem_off >= full.len();
            cur_buf = &buf[..n_read];
        } else if let Some((init_len, file_total)) = initial_read.take() {
            n_read = init_len;
            eof = n_read < file_total.min(buf.len());
            cur_buf = &buf[..n_read];
        } else {
            if !filter_ok && to_write <= i64::MAX as u64 {
                if let Ok(cur) = sys.lseek_cur(in_fd) {
                    if let Some(target) = cur.checked_add(to_write as i64) {
                        if sys.lseek_set(in_fd, target).is_ok() {
                            to_write = n_bytes.saturating_add(u64::from(opened + 1 < rem_bytes));
                            new_file_flag = true;
                        }
                    }
                }
            }
            n_read = read_chunk_in(in_fd, buf, in_file, state.program_name, state.locale, sys)?;
            eof = n_read == 0;
            cur_buf = &buf[..n_read];
        }

        let mut off = 0usize;
        while to_write > 0 && to_write <= n_read as u64 {
            let chunk_len = to_write as usize;
            if filter_ok || new_file_flag {
                filter_ok = state.cwrite(new_file_flag, &cur_buf[off..off + chunk_len], sys)?;
            }
            opened += u64::from(new_file_flag);
            new_file_flag = max_files == 0 || opened < max_files;
            if !filter_ok && !new_file_flag {
                n_read = 0;
                eof = true;
                break;
            }
            off += chunk_len;
            n_read -= chunk_len;
            to_write = n_bytes.saturating_add(u64::from(opened < rem_bytes));
        }
        if n_read > 0 {
            if filter_ok || new_file_flag {
                filter_ok = state.cwrite(new_file_flag, &cur_buf[off..off + n_read], sys)?;
            }
            opened += u64::from(new_file_flag);
            new_file_flag = false;
            if !filter_ok && max_files > 0 && opened == max_files {
                break;
            }
            to_write -= n_read as u64;
        }
    }

    while opened < max_files {
        opened += 1;
        state.cwrite(true, &[], sys)?;
    }
    Ok(())
}

fn lines_split(
    n_lines: u64,
    sep: u8,
    in_fd: i32,
    in_file: &[u8],
    buf: &mut [u8],
    state: &mut OutState<'_>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let mut new_file_flag = true;
    let mut n = 0u64;
    loop {
        let n_read = read_chunk_in(in_fd, buf, in_file, state.program_name, state.locale, sys)?;
        if n_read == 0 {
            break;
        }
        let chunk = &buf[..n_read];
        let mut bp_out = 0usize;
        let mut cur = 0usize;
        while cur < n_read {
            if let Some(rel) = chunk[cur..].iter().position(|&b| b == sep) {
                let bp = cur + rel + 1;
                n += 1;
                if n >= n_lines {
                    state.cwrite(new_file_flag, &chunk[bp_out..bp], sys)?;
                    bp_out = bp;
                    new_file_flag = true;
                    n = 0;
                }
                cur = bp;
            } else {
                break;
            }
        }
        if bp_out < n_read {
            state.cwrite(new_file_flag, &chunk[bp_out..n_read], sys)?;
            new_file_flag = false;
        }
    }
    Ok(())
}

fn line_bytes_split(
    n_bytes: u64,
    sep: u8,
    in_fd: i32,
    in_file: &[u8],
    buf: &mut [u8],
    state: &mut OutState<'_>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let mut n_out = 0u64;
    let mut hold: Vec<u8> = Vec::new();
    let mut split_line = false;

    loop {
        let n_read = read_chunk_in(in_fd, buf, in_file, state.program_name, state.locale, sys)?;
        if n_read == 0 {
            break;
        }
        let mut n_left = n_read;
        let mut sob = 0usize;
        while n_left > 0 {
            let mut split_rest = 0usize;
            let mut has_eoc = false;
            let avail_room = n_bytes.saturating_sub(n_out).saturating_sub(hold.len() as u64);
            let eol: Option<usize> = if avail_room <= n_left as u64 {
                split_rest = avail_room as usize;
                has_eoc = true;
                buf[sob..sob + split_rest].iter().rposition(|&b| b == sep)
            } else {
                buf[sob..sob + n_left].iter().rposition(|&b| b == sep)
            };

            if !hold.is_empty() && !(eol.is_none() && n_out > 0) {
                state.cwrite(n_out == 0, &hold, sys)?;
                n_out += hold.len() as u64;
                hold.clear();
            }

            if let Some(rel_eol) = eol {
                split_line = true;
                let n_write = rel_eol + 1;
                state.cwrite(n_out == 0, &buf[sob..sob + n_write], sys)?;
                n_out += n_write as u64;
                n_left -= n_write;
                sob += n_write;
                if has_eoc {
                    split_rest -= n_write;
                }
            }

            if n_left > 0 && !split_line {
                let n_write = if has_eoc { split_rest } else { n_left };
                state.cwrite(n_out == 0, &buf[sob..sob + n_write], sys)?;
                n_out += n_write as u64;
                n_left -= n_write;
                sob += n_write;
                if has_eoc {
                    split_rest -= n_write;
                }
            }

            if (has_eoc && split_rest > 0) || (!has_eoc && n_left > 0) {
                let n_buf = if has_eoc { split_rest } else { n_left };
                hold.extend_from_slice(&buf[sob..sob + n_buf]);
                n_left -= n_buf;
                sob += n_buf;
            }

            if has_eoc {
                n_out = 0;
                split_line = false;
            }
        }
    }

    if !hold.is_empty() {
        state.cwrite(n_out == 0, &hold, sys)?;
    }
    Ok(())
}

enum InputSizeSource {
    Fd {
        fd: i32,
        close_extra_fd: bool,
        initial_len: usize,
        total_size: u64,
    },
    Buffered(Vec<u8>),
}

fn determine_input_size(
    in_fd: i32,
    in_st: &FileStat,
    buf: &mut [u8],
    in_file: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<InputSizeSource, i32> {
    let mut size = 0usize;
    while size < buf.len() {
        let n = read_chunk_in(in_fd, &mut buf[size..], in_file, program_name, locale, sys)?;
        if n == 0 {
            return Ok(InputSizeSource::Fd {
                fd: in_fd,
                close_extra_fd: false,
                initial_len: size,
                total_size: size as u64,
            });
        }
        size += n;
    }

    let usable_reg = (in_st.mode & 0o170000) == 0o100000;
    let cur_res = sys.lseek_cur(in_fd);
    let end_res = if cur_res.is_ok() { sys.lseek_end(in_fd) } else { Err(29) };
    if let (Ok(cur), Ok(end)) = (cur_res, end_res) {
        if !(usable_reg && in_st.size < size as i64) && cur >= size as i64 && end >= cur {
            let total = (size as i64).checked_add(end - cur).ok_or_else(|| {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(75), &quote_shell_escape(in_file, locale)),
                );
                1
            })?;
            if cur < end && sys.lseek_set(in_fd, cur).is_err() {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(29), &quote_shell_escape(in_file, locale)),
                );
                return Err(1);
            }
            return Ok(InputSizeSource::Fd {
                fd: in_fd,
                close_extra_fd: false,
                initial_len: size,
                total_size: total as u64,
            });
        }
    }

    let tmpdir = sys
        .env_var(b"TMPDIR")
        .filter(|v| {
            !v.is_empty()
                && sys
                    .stat(v, true)
                    .is_ok_and(|st| (st.mode & 0o170000) == 0o040000)
        })
        .unwrap_or_else(|| b"/tmp".to_vec());
    match sys.create_sort_temp_file(&tmpdir) {
        Ok((tmp_fd, tmp_path)) => {
            let _ = sys.unlink(&tmp_path);
            let mut copy_buf = vec![0u8; buf.len().min(65536)];
            let mut copied = 0u64;
            let emit_det_err = |sys: &mut dyn Sys, errno: i32| {
                let mut msg = quote_shell_escape(in_file, locale);
                msg.extend_from_slice(b": cannot determine file size");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            };
            loop {
                match sys.read_fd(in_fd, &mut copy_buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(e) = sys.write_fd(tmp_fd, &copy_buf[..n]) {
                            let _ = sys.close_fd(tmp_fd);
                            emit_det_err(sys, e);
                            return Err(1);
                        }
                        match copied.checked_add(n as u64) {
                            Some(next) if i64::try_from((size as u64).saturating_add(next)).is_ok() => {
                                copied = next;
                            }
                            _ => {
                                let _ = sys.close_fd(tmp_fd);
                                emit_det_err(sys, 75);
                                return Err(1);
                            }
                        }
                    }
                    Err(e) => {
                        let _ = sys.close_fd(tmp_fd);
                        emit_det_err(sys, e);
                        return Err(1);
                    }
                }
            }
            if let Err(e) = sys.lseek_set(tmp_fd, 0) {
                let _ = sys.close_fd(tmp_fd);
                emit_det_err(sys, e);
                return Err(1);
            }
            Ok(InputSizeSource::Fd {
                fd: tmp_fd,
                close_extra_fd: true,
                initial_len: size,
                total_size: size as u64 + copied,
            })
        }
        Err(38) => {
            let mut all = Vec::new();
            all.extend_from_slice(&buf[..size]);
            loop {
                let n = read_chunk_in(in_fd, buf, in_file, program_name, locale, sys)?;
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
            }
            Ok(InputSizeSource::Buffered(all))
        }
        Err(errno) => {
            let mut msg = quote_shell_escape(in_file, locale);
            msg.extend_from_slice(b": cannot determine file size");
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            Err(1)
        }
    }
}

fn bytes_chunk_extract(
    k: u64,
    n: u64,
    in_file: &[u8],
    buf: &mut [u8],
    src: &InputSizeSource,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let (src_fd, file_size, mut initial_read, mem) = match src {
        InputSizeSource::Fd { fd, initial_len, total_size, .. } => {
            (*fd, *total_size, *initial_len as i64, None)
        }
        InputSizeSource::Buffered(v) => (-1, v.len() as u64, -1, Some(v.as_slice())),
    };
    let unit = file_size / n;
    let rem = file_size % n;
    let mut start = (k - 1).saturating_mul(unit).saturating_add((k - 1).min(rem));
    let end = if k == n {
        file_size
    } else {
        k.saturating_mul(unit).saturating_add(k.min(rem))
    };

    if let Some(data) = mem {
        let s = (start as usize).min(data.len());
        let e = (end as usize).min(data.len());
        write_stdout_ignorable(&data[s..e], false, program_name, locale, sys)?;
        return Ok(());
    }

    if (start as i64) < initial_read {
        let s = start as usize;
        let keep = initial_read as usize - s;
        buf.copy_within(s..initial_read as usize, 0);
        initial_read = keep as i64;
    } else {
        if initial_read >= 0 && (initial_read as u64) < start {
            let delta = (start - initial_read as u64) as i64;
            if let Err(e) = sys.lseek_cur(src_fd).and_then(|cur| sys.lseek_set(src_fd, cur + delta)) {
                emit_stderr(sys, &format_error(program_name, Some(e), &quote_locale(in_file, locale)));
                return Err(1);
            }
        }
        initial_read = -1;
    }

    while start < end {
        let n_read = if initial_read >= 0 {
            let v = initial_read as usize;
            initial_read = -1;
            v
        } else {
            read_chunk_in(src_fd, buf, in_file, program_name, locale, sys)?
        };
        if n_read == 0 {
            break;
        }
        let take = n_read.min((end - start) as usize);
        write_stdout_ignorable(&buf[..take], false, program_name, locale, sys)?;
        start += take as u64;
    }
    Ok(())
}

fn lines_chunk_split(
    k: u64,
    n: u64,
    sep: u8,
    in_file: &[u8],
    buf: &mut [u8],
    src: &InputSizeSource,
    state: &mut OutState<'_>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let (src_fd, file_size, mut initial_read, mem) = match src {
        InputSizeSource::Fd { fd, initial_len, total_size, .. } => {
            (*fd, *total_size, *initial_len as i64, None)
        }
        InputSizeSource::Buffered(v) => (-1, v.len() as u64, -1, Some(v.as_slice())),
    };
    let rem_bytes = file_size % n;
    let chunk_size = file_size / n;
    let mut chunk_no = 1u64;
    let mut chunk_end = chunk_size + u64::from(0 < rem_bytes);
    let mut n_written = 0u64;
    let mut new_file_flag = true;
    let mut chunk_truncated = false;
    let mut mem_off = 0usize;

    if mem.is_none() && k > 1 && file_size > 0 {
        let start = (k - 1).saturating_mul(chunk_size).saturating_add((k - 1).min(rem_bytes)) - 1;
        if (start as i64) < initial_read {
            let s = start as usize;
            let keep = initial_read as usize - s;
            buf.copy_within(s..initial_read as usize, 0);
            initial_read = keep as i64;
        } else {
            if initial_read >= 0 && (initial_read as u64) < start {
                let delta = (start - initial_read as u64) as i64;
                if let Err(e) = sys.lseek_cur(src_fd).and_then(|cur| sys.lseek_set(src_fd, cur + delta)) {
                    emit_stderr(sys, &format_error(state.program_name, Some(e), &quote_locale(in_file, state.locale)));
                    return Err(1);
                }
            }
            initial_read = -1;
        }
        n_written = start;
        chunk_no = k - 1;
        chunk_end = start + 1;
    }

    while n_written < file_size {
        let mut n_read = if let Some(full) = mem {
            let want = buf.len().min((file_size - n_written) as usize);
            let take = full.len().saturating_sub(mem_off).min(want);
            buf[..take].copy_from_slice(&full[mem_off..mem_off + take]);
            mem_off += take;
            take
        } else if initial_read >= 0 {
            let v = initial_read as usize;
            initial_read = -1;
            v
        } else {
            let want = buf.len().min((file_size - n_written) as usize);
            read_chunk_in(src_fd, &mut buf[..want], in_file, state.program_name, state.locale, sys)?
        };
        if n_read == 0 {
            break;
        }
        chunk_truncated = false;
        let eob = n_read;
        let mut bp = 0usize;
        while bp != eob {
            let skip = n_read.min(chunk_end.saturating_sub(1).saturating_sub(n_written) as usize);
            let (bp_out, next) = match buf[bp + skip..eob].iter().position(|&b| b == sep) {
                Some(rel) => (bp + skip + rel + 1, true),
                None => (eob, false),
            };
            let to_write = bp_out - bp;
            if k == chunk_no {
                write_stdout_ignorable(&buf[bp..bp_out], false, state.program_name, state.locale, sys)?;
            } else if k == 0 {
                state.cwrite(new_file_flag, &buf[bp..bp_out], sys)?;
            }
            n_written += to_write as u64;
            bp = bp_out;
            n_read -= to_write;
            new_file_flag = next;

            while next || chunk_end <= n_written {
                if !next && bp == eob {
                    chunk_truncated = true;
                    break;
                }
                if k == chunk_no {
                    return Ok(());
                }
                chunk_end += chunk_size + u64::from(chunk_no < rem_bytes);
                chunk_no += 1;
                if chunk_end <= n_written {
                    if k == 0 {
                        state.cwrite(true, &[], sys)?;
                    }
                } else {
                    break;
                }
            }
        }
    }

    if chunk_truncated {
        chunk_no += 1;
    }
    if k == 0 {
        while chunk_no <= n {
            state.cwrite(true, &[], sys)?;
            chunk_no += 1;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RrOfd {
    New,
    Open(i32),
    Append,
}

struct RrFile {
    name: Vec<u8>,
    ofd: RrOfd,
    pid: Option<i32>,
}

fn rr_open(
    files: &mut [RrFile],
    i_check: usize,
    state: &mut OutState<'_>,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let mut file_limit = false;
    if files[i_check].ofd == RrOfd::New || files[i_check].ofd == RrOfd::Append {
        let nfiles = files.len();
        let mut i_reopen = if i_check > 0 { i_check - 1 } else { nfiles - 1 };
        loop {
            let res = match files[i_check].ofd {
                RrOfd::New => {
                    let name = files[i_check].name.clone();
                    state.create_output(&name, true, sys)
                }
                RrOfd::Append => {
                    sys.open_dd_output_flags(
                        &files[i_check].name,
                        DD_O_APPEND | DD_O_NONBLOCK,
                        false,
                    )
                    .map(|fd| (fd, None))
                    .map_err(|e| {
                        if e == EMFILE_ERR || e == ENFILE_ERR {
                            -e
                        } else {
                            emit_stderr(
                                sys,
                                &format_error(
                                    state.program_name,
                                    Some(e),
                                    &quote_locale(&files[i_check].name, state.locale),
                                ),
                            );
                            1
                        }
                    })
                }
                RrOfd::Open(_) => unreachable!(),
            };
            match res {
                Ok((fd, pid)) => {
                    files[i_check].ofd = RrOfd::Open(fd);
                    files[i_check].pid = pid;
                    break;
                }
                Err(neg) if neg == -EMFILE_ERR || neg == -ENFILE_ERR => {
                    file_limit = true;
                    while !matches!(files[i_reopen].ofd, RrOfd::Open(_)) {
                        i_reopen = if i_reopen > 0 { i_reopen - 1 } else { nfiles - 1 };
                        if i_reopen == i_check {
                            emit_stderr(
                                sys,
                                &format_error(
                                    state.program_name,
                                    Some(-neg),
                                    &quote_locale(&files[i_check].name, state.locale),
                                ),
                            );
                            return Err(1);
                        }
                    }
                    if let RrOfd::Open(rfd) = files[i_reopen].ofd {
                        let _ = sys.close_fd(rfd);
                    }
                    files[i_reopen].ofd = RrOfd::Append;
                }
                Err(code) => {
                    if let RrOfd::New = files[i_check].ofd {
                        return Err(code);
                    }
                    return Err(code);
                }
            }
        }
    }
    Ok(file_limit)
}

fn lines_rr(
    k: Option<u64>,
    n: u64,
    sep: u8,
    in_fd: i32,
    in_file: &[u8],
    buf: &mut [u8],
    state: &mut OutState<'_>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let mut wrapped = false;
    let mut wrote = false;
    let mut file_limit = false;
    let mut i_file = 0usize;
    let mut line_no = 1u64;
    let mut files: Vec<RrFile> = Vec::new();
    let n_us = if k.is_none() {
        let max_files = (isize::MAX as usize) / core::mem::size_of::<RrFile>();
        let Ok(cnt) = usize::try_from(n) else {
            emit_stderr(sys, &format_error(state.program_name, None, b"memory exhausted"));
            return Err(1);
        };
        if cnt > max_files || files.try_reserve_exact(cnt).is_err() {
            emit_stderr(sys, &format_error(state.program_name, None, b"memory exhausted"));
            return Err(1);
        }
        for _ in 0..cnt {
            let name = state.sgen.next_name(state.program_name, state.locale, sys)?;
            files.push(RrFile {
                name,
                ofd: RrOfd::New,
                pid: None,
            });
        }
        cnt
    } else {
        0
    };

    'outer: loop {
        let n_read = read_chunk_in(in_fd, buf, in_file, state.program_name, state.locale, sys)?;
        if n_read == 0 {
            break;
        }
        let mut bp = 0usize;
        let eob = n_read;
        while bp != eob {
            let (bp_out, next) = match buf[bp..eob].iter().position(|&b| b == sep) {
                Some(rel) => (bp + rel + 1, true),
                None => (eob, false),
            };
            let chunk = &buf[bp..bp_out];
            if let Some(kval) = k {
                if line_no == kval {
                    write_stdout_ignorable(chunk, false, state.program_name, state.locale, sys)?;
                }
                if next {
                    line_no = if line_no == n { 1 } else { line_no + 1 };
                }
            } else {
                file_limit |= rr_open(&mut files, i_file, state, sys)?;
                let RrOfd::Open(fd) = files[i_file].ofd else {
                    unreachable!();
                };
                if OutState::write_ignorable(
                    fd,
                    chunk,
                    state.filter_cmd.is_some(),
                    &files[i_file].name,
                    state.program_name,
                    state.locale,
                    sys,
                )? {
                    wrote = true;
                }
                if file_limit && state.filter_cmd.is_none() {
                    let _ = sys.close_fd(fd);
                    files[i_file].ofd = RrOfd::Append;
                }
                if next {
                    i_file += 1;
                    if i_file == n_us {
                        wrapped = true;
                        if !wrote {
                            break 'outer;
                        }
                        wrote = false;
                        i_file = 0;
                    }
                }
            }
            bp = bp_out;
        }
    }

    if k.is_none() {
        let ceiling = if wrapped { n_us } else { i_file };
        for idx in 0..n_us {
            if idx >= ceiling && !state.elide_empty {
                let _ = rr_open(&mut files, idx, state, sys)?;
            }
            if let RrOfd::Open(fd) = files[idx].ofd {
                let name = core::mem::take(&mut files[idx].name);
                let pid = files[idx].pid.take();
                state.close_fd_and_pid(Some(fd), pid, &name, sys)?;
            }
            files[idx].ofd = RrOfd::Append;
        }
    }
    Ok(())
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

    let mut mode_set = false;
    let mut mode = SplitMode::Lines(1000);
    let mut alphabet: &'static [u8] = b"abcdefghijklmnopqrstuvwxyz";
    let mut user_suffix_len: Option<usize> = None;
    let mut start_str: Option<Vec<u8>> = None;
    let mut add_suffix: &[u8] = b"";
    let mut filter_cmd: Option<&[u8]> = None;
    let mut elide_empty = false;
    let mut verbose = false;
    let mut sep_opt: Option<u8> = None;
    let mut io_blksize = DEFAULT_IO_BLKSIZE;

    let mut split_way = SplitWay::Undef;
    let mut digit_val: u64 = 0;
    let mut digit_group_pos = 0usize;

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
                    "split",
                    &[
                        Author { ascii: "Torbjorn Granlund", utf8: "Torbjörn Granlund" },
                        Author { ascii: "Richard M. Stallman", utf8: "Richard M. Stallman" },
                    ],
                    locale,
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if (b'0' as i32..=b'9' as i32).contains(&x) => {
                    if split_way == SplitWay::Undef {
                        split_way = SplitWay::Digits;
                    } else if split_way != SplitWay::Digits {
                        let mut err = format_error(program_name, None, b"cannot split in more than one way");
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    let d = u64::from((x - b'0' as i32) as u8);
                    digit_val = digit_val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(d))
                        .map(|v| v.min(MAX_POS_I64))
                        .unwrap_or(MAX_POS_I64);
                    digit_group_pos += 1;
                    let _ = digit_group_pos;
                }
                x if x == b'a' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(n) = (if raw == b"0" {
                        Some(0usize)
                    } else {
                        parse_pos_u64_clamped(raw).and_then(|v| usize::try_from(v).ok())
                    }) else {
                        let mut msg = Vec::from(&b"invalid suffix length: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        let mut err = format_error(program_name, None, &msg);
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    };
                    if n > isize::MAX as usize {
                        let mut msg = Vec::from(&b"invalid suffix length: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        let mut err = format_error(program_name, None, &msg);
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    user_suffix_len = Some(n);
                }
                ADDITIONAL_SUFFIX_VAL => {
                    let s = arg.unwrap_or_default();
                    if s.contains(&b'/') {
                        let mut msg = Vec::from(&b"invalid suffix "[..]);
                        msg.extend_from_slice(&quote_locale(s, locale));
                        msg.extend_from_slice(b", contains directory separator");
                        let mut err = format_error(program_name, None, &msg);
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    add_suffix = s;
                }
                x if x == b'b' as i32 || x == b'C' as i32 => {
                    if split_way != SplitWay::Undef || mode_set {
                        let mut err = format_error(program_name, None, b"cannot split in more than one way");
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    split_way = SplitWay::Other;
                    mode_set = true;
                    let raw = arg.unwrap_or_default();
                    let Some(v) = parse_n_units_size(raw) else {
                        let label = if val == b'b' as i32 {
                            &b"invalid number of bytes: "[..]
                        } else {
                            &b"invalid number of lines: "[..]
                        };
                        let mut msg = Vec::from(label);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    mode = if val == b'b' as i32 {
                        SplitMode::Bytes(v)
                    } else {
                        SplitMode::LineBytes(v)
                    };
                }
                x if x == b'l' as i32 => {
                    if split_way != SplitWay::Undef || mode_set {
                        let mut err = format_error(program_name, None, b"cannot split in more than one way");
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    split_way = SplitWay::Other;
                    mode_set = true;
                    let raw = arg.unwrap_or_default();
                    let Some(n) = parse_pos_intmax_clamped(raw) else {
                        let mut msg = Vec::from(&b"invalid number of lines: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    mode = SplitMode::Lines(n);
                }
                x if x == b'n' as i32 => {
                    if split_way != SplitWay::Undef || mode_set {
                        let mut err = format_error(program_name, None, b"cannot split in more than one way");
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    split_way = SplitWay::Other;
                    mode_set = true;
                    let raw = arg.unwrap_or_default();
                    match parse_chunk_spec(raw, program_name, locale, sys) {
                        Ok(cm) => mode = cm,
                        Err(code) => return code,
                    }
                }
                x if x == b'd' as i32 || val == NUMERIC_SUFFIXES_VAL || x == b'x' as i32 || val == HEX_SUFFIXES_VAL => {
                    let is_hex = val == b'x' as i32 || val == HEX_SUFFIXES_VAL;
                    alphabet = if is_hex {
                        b"0123456789abcdef"
                    } else {
                        b"0123456789"
                    };
                    if let Some(raw) = arg {
                        if raw.is_empty() || !raw.iter().all(|b| alphabet.contains(b)) {
                            let mut msg = quote_locale(raw, locale);
                            msg.extend_from_slice(if is_hex {
                                b": invalid start value for hexadecimal suffix"
                            } else {
                                b": invalid start value for numerical suffix"
                            });
                            let mut err = format_error(program_name, None, &msg);
                            append_try_help(&mut err, program_name);
                            emit_stderr(sys, &err);
                            return 1;
                        }
                        let mut s = raw;
                        while s.len() > 1 && s[0] == b'0' {
                            s = &s[1..];
                        }
                        start_str = Some(s.to_vec());
                    }
                }
                x if x == b'e' as i32 => elide_empty = true,
                FILTER_VAL => filter_cmd = arg,
                x if x == b't' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if raw.is_empty() {
                        emit_stderr(sys, &format_error(program_name, None, b"empty record separator"));
                        return 1;
                    }
                    let new_sep = if raw == b"\\0" {
                        0u8
                    } else if raw.len() == 1 {
                        raw[0]
                    } else {
                        let mut msg = Vec::from(&b"multi-character separator "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    if let Some(prev) = sep_opt {
                        if prev != new_sep {
                            emit_stderr(
                                sys,
                                &format_error(program_name, None, b"multiple separator characters specified"),
                            );
                            return 1;
                        }
                    }
                    sep_opt = Some(new_sep);
                }
                x if x == b'u' as i32 => {}
                IO_BLKSIZE_VAL => {
                    let raw = arg.unwrap_or_default();
                    match parse_unsigned_with_suffix_gnu(raw, b"bEGKkMmPQRTYZ", true, false) {
                        Ok(v) if v > 0 && v < (isize::MAX as u128) => {
                            io_blksize = v as usize;
                        }
                        _ => {
                            let mut msg = Vec::from(&b"invalid IO block size: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                VERBOSE_VAL => verbose = true,
                _ => {}
            },
        }
    }

    if let SplitMode::ChunkBytes(_, k) | SplitMode::ChunkLines(_, k) | SplitMode::ChunkRound(_, k) = mode {
        if k.is_some() && filter_cmd.is_some() {
            let mut err = format_error(
                program_name,
                None,
                b"--filter does not process a chunk extracted to standard output",
            );
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return 1;
        }
    }

    if split_way == SplitWay::Digits {
        if digit_val == 0 {
            let mut msg = Vec::from(&b"invalid number of lines: "[..]);
            msg.extend_from_slice(&quote_locale(b"0", locale));
            let mut err = format_error(program_name, None, &msg);
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return 1;
        }
        mode = SplitMode::Lines(digit_val);
    }

    let sep = sep_opt.unwrap_or(b'\n');

    let mut needed = 0usize;
    let mut auto_len = start_str.is_none();
    if let SplitMode::ChunkBytes(n, _) | SplitMode::ChunkLines(n, _) | SplitMode::ChunkRound(n, _) = mode {
        let mut n_units_end = n - 1;
        if let Some(ref s) = start_str {
            if let Some(n_start) = parse_pos_intmax_clamped(s).or_else(|| if s == b"0" { Some(0) } else { None }) {
                if n_start < n {
                    n_units_end = n_units_end.saturating_add(n_start);
                }
            }
        }
        let base = alphabet.len() as u64;
        loop {
            needed += 1;
            n_units_end /= base;
            if n_units_end == 0 {
                break;
            }
        }
        auto_len = false;
    }

    let suffix_len = if let Some(ulen) = user_suffix_len {
        if ulen < needed {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    format!("the suffix length needs to be at least {needed}").as_bytes(),
                ),
            );
            return 1;
        }
        auto_len = false;
        ulen
    } else {
        needed.max(2)
    };

    if let Some(ref s) = start_str {
        if s.len() > suffix_len {
            let mut err = format_error(
                program_name,
                None,
                b"numerical suffix start value is too large for the suffix length",
            );
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return 1;
        }
    }

    let in_file = parsed.operands.first().copied().unwrap_or(b"-");
    let prefix = parsed.operands.get(1).copied().unwrap_or(b"x");
    if parsed.operands.len() > 2 {
        emit_stderr(sys, &format_extra_operand(program_name, parsed.operands[2], locale));
        return 1;
    }

    let (in_fd, close_in) = if in_file == b"-" {
        (0i32, false)
    } else {
        match sys.open_file_read(in_file) {
            Ok(fd) => (fd, true),
            Err(e) => {
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(in_file, locale));
                msg.extend_from_slice(b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return 1;
            }
        }
    };
    let _ = sys.fadvise_fd(in_fd, 0, 0, 2); // POSIX_FADV_SEQUENTIAL

    let (in_stat, has_in_stat) = match sys.fstat_fd(in_fd) {
        Ok(st) => (st, true),
        Err(38) => (FileStat::default(), false),
        Err(e) => {
            if close_in {
                let _ = sys.close_fd(in_fd);
            }
            emit_stderr(sys, &format_error(program_name, Some(e), &quote_locale(in_file, locale)));
            return 1;
        }
    };

    let default_sigpipe = if filter_cmd.is_some() {
        sys.ignore_sigpipe_checked()
    } else {
        false
    };

    let mut io_buf = Vec::new();
    if io_buf.try_reserve_exact(io_blksize).is_err() {
        if close_in {
            let _ = sys.close_fd(in_fd);
        }
        emit_stderr(sys, &format_error(program_name, None, b"memory exhausted"));
        return 1;
    }
    io_buf.resize(io_blksize, 0);

    let mut state = OutState {
        sgen: SuffixGen {
            alphabet,
            outbase: prefix.to_vec(),
            add_suffix: add_suffix.to_vec(),
            suffix_len,
            auto_len,
            sufindex: Vec::new(),
            initialized: false,
            start_str,
        },
        filter_cmd,
        default_sigpipe,
        verbose,
        elide_empty,
        in_stat,
        has_in_stat,
        out_fd: None,
        filter_pid: None,
        out_name: Vec::new(),
        program_name,
        locale,
    };

    let res = match mode {
        SplitMode::Lines(nlines) => lines_split(nlines, sep, in_fd, in_file, &mut io_buf, &mut state, sys),
        SplitMode::Bytes(sz) => bytes_split(sz, 0, 0, in_fd, in_file, &mut io_buf, None, None, &mut state, sys),
        SplitMode::LineBytes(sz) => line_bytes_split(sz, sep, in_fd, in_file, &mut io_buf, &mut state, sys),
        SplitMode::ChunkBytes(n, k) => match determine_input_size(in_fd, &in_stat, &mut io_buf, in_file, program_name, locale, sys) {
            Ok(src) => {
                let res = if let Some(kval) = k {
                    bytes_chunk_extract(kval, n, in_file, &mut io_buf, &src, program_name, locale, sys)
                } else {
                    match &src {
                        InputSizeSource::Fd { fd, initial_len, total_size, .. } => bytes_split(
                            total_size / n,
                            total_size % n,
                            n,
                            *fd,
                            in_file,
                            &mut io_buf,
                            Some((*initial_len, *total_size as usize)),
                            None,
                            &mut state,
                            sys,
                        ),
                        InputSizeSource::Buffered(v) => {
                            let total = v.len() as u64;
                            bytes_split(total / n, total % n, n, in_fd, in_file, &mut io_buf, None, Some(v), &mut state, sys)
                        }
                    }
                };
                if let InputSizeSource::Fd { fd, close_extra_fd: true, .. } = src {
                    let _ = sys.close_fd(fd);
                }
                res
            }
            Err(code) => Err(code),
        },
        SplitMode::ChunkLines(n, k) => match determine_input_size(in_fd, &in_stat, &mut io_buf, in_file, program_name, locale, sys) {
            Ok(src) => {
                let res = lines_chunk_split(k.unwrap_or(0), n, sep, in_file, &mut io_buf, &src, &mut state, sys);
                if let InputSizeSource::Fd { fd, close_extra_fd: true, .. } = src {
                    let _ = sys.close_fd(fd);
                }
                res
            }
            Err(code) => Err(code),
        },
        SplitMode::ChunkRound(n, k) => lines_rr(k, n, sep, in_fd, in_file, &mut io_buf, &mut state, sys),
    };

    if close_in {
        if let Err(e) = sys.close_fd(in_fd) {
            emit_stderr(sys, &format_error(program_name, Some(e), &quote_locale(in_file, locale)));
            return 1;
        }
    }
    if let Err(code) = res {
        return code;
    }
    if let Err(code) = state.close_current(sys) {
        return code;
    }
    0
}
