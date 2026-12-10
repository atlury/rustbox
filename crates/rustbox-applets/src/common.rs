// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{append_try_help, format_error};
use rustbox_core::getopt::{GetoptMode, OptSpec, ParsedArgs, parse_getopt_long};
use rustbox_core::locale::{LocaleKind, detect_locale};
use rustbox_core::mode::{MODE_RW_UGO, S_IRWXUGO, mode_adjust, mode_compile};
use rustbox_core::quote::{QuotingStyle, parse_quoting_style};
use rustbox_core::quote::quote_locale;
use rustbox_core::signal::operand2sig;
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::{FileKind, Sys};

/// Read through EOF or the first excess byte. The caller owns the descriptor.
pub fn read_fd_bounded(sys: &mut dyn Sys, fd: i32, max_bytes: usize) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        let remaining = max_bytes - out.len();
        let request = chunk.len().min(remaining.saturating_add(1));
        let buf = &mut chunk[..request];
        match sys.read_fd(fd, buf) {
            Ok(0) => break Ok(out),
            Ok(n) if n > request => break Err(5),
            Ok(n) if n > remaining => break Err(27),
            Ok(n) => {
                out.try_reserve(n).map_err(|_| 12)?;
                out.extend_from_slice(&buf[..n]);
            }
            Err(4) => continue,
            Err(e) => break Err(e),
        }
    }
}

pub fn current_locale(sys: &dyn Sys) -> LocaleKind {
    let lc_all = sys.env_var(b"LC_ALL");
    let lc_ctype = sys.env_var(b"LC_CTYPE");
    let lang = sys.env_var(b"LANG");
    detect_locale(
        lc_all.as_deref(),
        lc_ctype.as_deref(),
        lang.as_deref(),
    )
}

pub fn is_posixly_correct(sys: &dyn Sys) -> bool {
    sys.env_var(b"POSIXLY_CORRECT").is_some()
}

pub fn resolve_quoting_style(
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
    use_nuls: bool,
    force_quote_check: bool,
) -> Option<QuotingStyle> {
    if use_nuls {
        return None;
    }
    if !force_quote_check && !sys.is_tty(1) {
        return None;
    }
    let env_qs = match sys.env_var(b"QUOTING_STYLE") {
        Some(val) => match parse_quoting_style(&val) {
            Some(qs) => Some(qs),
            None => {
                let mut msg = Vec::from(&b"ignoring invalid value of environment variable QUOTING_STYLE: "[..]);
                msg.extend_from_slice(&quote_locale(&val, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                None
            }
        },
        None => None,
    };
    let style = env_qs.unwrap_or(QuotingStyle::ShellEscape);
    if style == QuotingStyle::Literal {
        None
    } else {
        Some(style)
    }
}

pub fn write_stdout_checked(
    sys: &mut dyn Sys,
    program_name: &[u8],
    data: &[u8],
    err_exit: i32,
) -> Result<(), i32> {
    if let Err(errno) = sys.write_stdout(data) {
        let msg = format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return Err(err_exit);
    }
    if let Err(errno) = sys.flush_stdout() {
        let msg = format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return Err(err_exit);
    }
    Ok(())
}

pub fn emit_stdout_exit(sys: &mut dyn Sys, program_name: &[u8], data: &[u8], err_exit: i32) -> i32 {
    match write_stdout_checked(sys, program_name, data, err_exit) {
        Ok(()) => 0,
        Err(code) => code,
    }
}

pub fn emit_out(sys: &mut dyn Sys, program_name: &[u8], data: &[u8]) -> i32 {
    emit_stdout_exit(sys, program_name, data, 1)
}

/// Read all bytes from standard input until EOF or first read error (returning bytes read so far).
pub fn read_stdin_lossy(sys: &mut dyn Sys) -> Vec<u8> {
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

pub fn parse_cli<'a>(
    program_name: &[u8],
    args: &[&'a [u8]],
    specs: &[OptSpec<'_>],
    mode: GetoptMode,
    locale: LocaleKind,
    err_exit: i32,
    sys: &mut dyn Sys,
) -> Result<ParsedArgs<'a>, i32> {
    match parse_getopt_long(
        program_name,
        args,
        specs,
        mode,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => Ok(p),
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            Err(err_exit)
        }
    }
}

pub fn finish_stdout(sys: &mut dyn Sys, program_name: &[u8], ok_code: i32, err_exit: i32) -> i32 {
    if let Err(errno) = sys.flush_stdout() {
        let msg = format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return err_exit;
    }
    ok_code
}

pub fn emit_stderr(sys: &mut dyn Sys, bytes: &[u8]) {
    let _ = sys.write_stderr(bytes);
}

pub fn append_line(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(bytes);
    buf.push(b'\n');
}

/// Polymorphic byte-chunk helper powering `push_bytes!`.
pub trait BytePiece {
    fn push_to(self, out: &mut Vec<u8>);
}

pub trait PushBytesExt {
    fn push_piece<P: BytePiece>(&mut self, piece: P);
}

impl PushBytesExt for Vec<u8> {
    #[inline]
    fn push_piece<P: BytePiece>(&mut self, piece: P) {
        piece.push_to(self);
    }
}

impl BytePiece for u8 {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.push(self);
    }
}

impl BytePiece for &[u8] {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl BytePiece for &&[u8] {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl<const N: usize> BytePiece for &[u8; N] {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl<const N: usize> BytePiece for &&[u8; N] {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.extend_from_slice(*self);
    }
}

impl BytePiece for &Vec<u8> {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl BytePiece for &&Vec<u8> {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl BytePiece for &str {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

impl BytePiece for &alloc::string::String {
    #[inline]
    fn push_to(self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

pub const MODE_AND_CONTEXT_SPECS: [OptSpec<'static>; 3] = [
    OptSpec::req("mode", b'm'),
    OptSpec::long_opt("context", b'Z' as i32),
    OptSpec::short_flag(b'Z'),
];

pub const MODE_AND_CONTEXT_HELP: &[u8] = concat!(
    "Mandatory arguments to long options are mandatory for short options too.\n",
    "  -m, --mode=MODE\n",
    "         set file permission bits to MODE, not a=rw - umask\n",
    "  -Z\n",
    "         set the SELinux security context to default type\n",
    "      --context[=CTX]\n",
    "         like -Z, or if CTX is specified then set the\n",
    "         SELinux or SMACK security context to CTX\n",
)
.as_bytes();

/// No-SELinux builds warn when an explicit `--context=CTX` value is given.
pub fn warn_ignoring_context(program_name: &[u8], arg: Option<&[u8]>, sys: &mut dyn Sys) {
    if arg.is_some() {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"warning: ignoring --context; it requires an SELinux/SMACK-enabled kernel",
            ),
        );
    }
}

/// Compile and resolve `-m MODE` against `MODE_RW_UGO` and the process umask.
pub fn resolve_creation_mode(
    program_name: &[u8],
    specified_mode: Option<&[u8]>,
    sys: &mut dyn Sys,
) -> Result<u32, i32> {
    let Some(mode_str) = specified_mode else {
        return Ok(MODE_RW_UGO);
    };
    let Some(changes) = mode_compile(mode_str) else {
        emit_stderr(sys, &format_error(program_name, None, b"invalid mode"));
        return Err(1);
    };
    let umask_val = sys.get_umask();
    let newmode = mode_adjust(MODE_RW_UGO, false, umask_val, &changes);
    if (newmode & !S_IRWXUGO) != 0 {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"mode must specify only file permission bits",
            ),
        );
        return Err(1);
    }
    Ok(newmode)
}

/// Read all bytes from standard input until EOF.
pub fn read_all_stdin(sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = sys.read_stdin(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Read all bytes from `path`, or from standard input when `path == b"-"`.
pub fn read_input_or_stdin(path: &[u8], sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    if path == b"-" {
        read_all_stdin(sys)
    } else {
        sys.read_file(path)
    }
}

/// Streaming byte source for a path or standard input (`"-"`).
pub struct InputReader {
    fd: Option<i32>,
}

impl InputReader {
    pub fn open(path: &[u8], sys: &mut dyn Sys) -> Result<Self, i32> {
        if path == b"-" {
            Ok(Self { fd: None })
        } else {
            Ok(Self {
                fd: Some(sys.open_file_read(path)?),
            })
        }
    }

    pub fn read_chunk(&mut self, buf: &mut [u8], sys: &mut dyn Sys) -> Result<usize, i32> {
        match self.fd {
            None => sys.read_stdin(buf),
            Some(fd) => sys.read_fd(fd, buf),
        }
    }

    pub fn close(self, sys: &mut dyn Sys) {
        if let Some(fd) = self.fd {
            let _ = sys.close_fd(fd);
        }
    }
}

/// Return how many trailing bytes in `buf` form an incomplete multibyte character.
pub fn incomplete_mb_tail(buf: &[u8], locale: LocaleKind) -> usize {
    if buf.is_empty() || matches!(locale, LocaleKind::Posix | LocaleKind::Iso88591) {
        return 0;
    }
    match locale {
        LocaleKind::Utf8 => {
            if buf[buf.len() - 1] < 0x80 {
                return 0;
            }
            let max_k = buf.len().min(3);
            for k in 1..=max_k {
                let b = buf[buf.len() - k];
                if (b & 0xC0) != 0x80 {
                    if !buf[buf.len() - k + 1..].iter().all(|&c| (c & 0xC0) == 0x80) {
                        return 0;
                    }
                    let needed = match b {
                        0xC2..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        0xF0..=0xF4 => 4,
                        _ => return 0,
                    };
                    return if k < needed { k } else { 0 };
                }
            }
            0
        }
        LocaleKind::Posix | LocaleKind::Iso88591 => 0,
    }
}

/// Chunked record reader yielding delimiter-separated records without eager whole-file reads.
pub struct LineStream {
    reader: InputReader,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl LineStream {
    pub fn open(path: &[u8], sys: &mut dyn Sys) -> Result<Self, i32> {
        Ok(Self {
            reader: InputReader::open(path, sys)?,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        })
    }

    pub fn has_buffered_record(&self, delim: u8) -> bool {
        self.buf[self.pos..].contains(&delim) || (self.eof && self.pos < self.buf.len())
    }

    /// Reads the next record separated by `delim` into `out_rec`.
    /// Returns `Ok(Some(true))` if terminated by `delim`, `Ok(Some(false))` at EOF without
    /// trailing `delim`, or `Ok(None)` at EOF.
    pub fn next_record(
        &mut self,
        delim: u8,
        out_rec: &mut Vec<u8>,
        sys: &mut dyn Sys,
    ) -> Result<Option<bool>, i32> {
        out_rec.clear();
        loop {
            if let Some(rel) = self.buf[self.pos..].iter().position(|&b| b == delim) {
                out_rec.extend_from_slice(&self.buf[self.pos..self.pos + rel]);
                self.pos += rel + 1;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                } else if self.pos >= 8192 {
                    self.buf.drain(..self.pos);
                    self.pos = 0;
                }
                return Ok(Some(true));
            }
            if self.eof {
                if self.pos < self.buf.len() {
                    out_rec.extend_from_slice(&self.buf[self.pos..]);
                    self.buf.clear();
                    self.pos = 0;
                    return Ok(Some(false));
                }
                return Ok(None);
            }
            if self.pos > 0 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let mut chunk = [0u8; 8192];
            let n = self.reader.read_chunk(&mut chunk, sys)?;
            if n == 0 {
                self.eof = true;
            } else {
                self.buf.extend_from_slice(&chunk[..n]);
            }
        }
    }

    pub fn close(self, sys: &mut dyn Sys) {
        self.reader.close(sys);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CanMode {
    Existing,
    AllButLast,
    Missing,
}

pub fn pop_path_component(path: &mut Vec<u8>) {
    if path.len() <= 1 {
        return;
    }
    while path.len() > 1 && path[path.len() - 1] != b'/' {
        path.pop();
    }
    if path.len() > 1 && path[path.len() - 1] == b'/' {
        path.pop();
    }
}

pub fn push_path_component(path: &mut Vec<u8>, comp: &[u8]) {
    if path.len() > 1 || path.last() != Some(&b'/') {
        path.push(b'/');
    }
    path.extend_from_slice(comp);
}

fn suffix_requires_dir_check(mut end: &[u8]) -> bool {
    while let Some(&b) = end.first() {
        if b != b'/' {
            break;
        }
        end = &end[1..];
        if end.is_empty() {
            return true;
        }
        if end[0] == b'.' {
            let after_dot = &end[1..];
            if after_dot.is_empty() || after_dot[0] == b'/' {
                return true;
            }
            if after_dot[0] == b'.' && (after_dot.len() == 1 || after_dot[1] == b'/') {
                return true;
            }
            return false;
        }
        return false;
    }
    false
}

/// Shared gnulib-compatible `canonicalize_filename_mode` used by `readlink` and `realpath`.
pub fn canonicalize_path(
    fname: &[u8],
    mode: CanMode,
    nolinks: bool,
    sys: &dyn Sys,
) -> Result<Vec<u8>, i32> {
    if fname.is_empty() {
        return Err(2);
    }
    let mut rname: Vec<u8> = if fname[0] == b'/' {
        b"/".to_vec()
    } else {
        let cwd = sys.getcwd()?;
        if cwd.is_empty() { b"/".to_vec() } else { cwd }
    };

    let mut queue: Vec<u8> = fname.to_vec();
    let mut pos = 0usize;
    let mut num_links = 0usize;

    while pos < queue.len() {
        while pos < queue.len() && queue[pos] == b'/' {
            pos += 1;
        }
        if pos >= queue.len() {
            break;
        }
        let end = queue[pos..]
            .iter()
            .position(|&b| b == b'/')
            .map(|rel| pos + rel)
            .unwrap_or(queue.len());
        let comp = &queue[pos..end];
        let mut next_pos = end;
        while next_pos < queue.len() && queue[next_pos] == b'/' {
            next_pos += 1;
        }
        let has_more = next_pos < queue.len();
        let req_dir = suffix_requires_dir_check(&queue[end..]);
        pos = end;

        if comp == b"." {
            continue;
        }
        if comp == b".." {
            pop_path_component(&mut rname);
            continue;
        }

        push_path_component(&mut rname, comp);

        if nolinks {
            if mode == CanMode::Missing {
                continue;
            }
            if req_dir {
                match sys.stat(&rname, true) {
                    Ok(st) if (st.mode & 0o170000) == 0o040000 => {}
                    Ok(_) => return Err(20),
                    Err(e) => return Err(e),
                }
            } else if !has_more {
                if let Err(e) = sys.lstat_kind(&rname) {
                    if !(e == 2 && mode == CanMode::AllButLast) {
                        return Err(e);
                    }
                }
            }
            continue;
        }

        match sys.lstat_kind(&rname) {
            Ok(FileKind::Symlink) => {
                num_links += 1;
                if num_links > 40 {
                    if mode == CanMode::Missing {
                        continue;
                    }
                    return Err(40);
                }
                let target = match sys.readlink(&rname) {
                    Ok(t) => t,
                    Err(_) if mode == CanMode::Missing => continue,
                    Err(e) => return Err(e),
                };
                if target.is_empty() {
                    if mode == CanMode::Missing {
                        continue;
                    }
                    return Err(2);
                }
                if target[0] == b'/' {
                    rname = b"/".to_vec();
                } else {
                    pop_path_component(&mut rname);
                }
                let mut rebuilt = target;
                rebuilt.extend_from_slice(&queue[pos..]);
                queue = rebuilt;
                pos = 0;
            }
            Ok(FileKind::Dir) => {}
            Ok(FileKind::Other) => {
                if mode != CanMode::Missing && req_dir {
                    return Err(20);
                }
            }
            Err(e) => {
                if mode == CanMode::Missing {
                    // CAN_MISSING ignores ENOENT/ENOTDIR/etc. and continues normalizing
                } else if mode == CanMode::AllButLast && e == 2 && !has_more {
                    // CAN_ALL_BUT_LAST tolerates a missing final component
                } else {
                    return Err(e);
                }
            }
        }
    }

    Ok(rname)
}

pub fn parse_sig_or_err(
    program_name: &[u8],
    spec: &[u8],
    locale: LocaleKind,
    include_try_help: bool,
    sys: &mut dyn Sys,
) -> Option<i32> {
    match operand2sig(spec) {
        Some(n) => Some(n),
        None => {
            let mut msg = quote_locale(spec, locale);
            msg.extend_from_slice(b": invalid signal");
            let mut full = format_error(program_name, None, &msg);
            if include_try_help {
                append_try_help(&mut full, program_name);
            }
            emit_stderr(sys, &full);
            None
        }
    }
}

pub fn push_left_padded(out: &mut Vec<u8>, s: &[u8], width: usize) {
    out.extend_from_slice(s);
    for _ in s.len()..width {
        out.push(b' ');
    }
}

pub fn is_hard_lc_time(sys: &dyn Sys) -> bool {
    let val = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_TIME").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()));
    let Some(loc) = val else {
        return false;
    };
    loc != b"C" && loc != b"POSIX"
}

pub fn format_utmp_time(tv_sec: i64, hard_time: bool) -> Vec<u8> {
    let (y, m, d, hh, mm, _) = unix_to_ymd_hms_utc(tv_sec);
    if hard_time {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}").into_bytes()
    } else {
        let mon = MONTH_ABBR[(m as usize).saturating_sub(1).min(11)];
        let mon_str = core::str::from_utf8(mon).unwrap_or("Jan");
        format!("{mon_str} {d:2} {hh:02}:{mm:02}").into_bytes()
    }
}

pub fn read_yesno(sys: &mut dyn Sys) -> bool {
    let mut byte = [0u8; 1];
    let mut first = None;
    loop {
        match sys.read_stdin(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if first.is_none() {
                    first = Some(byte[0]);
                }
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    matches!(first, Some(b'y' | b'Y'))
}

fn locale_numeric_raw(sys: &dyn Sys) -> Option<Vec<u8>> {
    sys.env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_NUMERIC").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()))
}

pub fn locale_decimal_point(sys: &dyn Sys) -> u8 {
    match locale_numeric_raw(sys) {
        Some(v) if v.starts_with(b"fr_") || v.starts_with(b"tr_") || v.starts_with(b"sv_") => b',',
        _ => b'.',
    }
}

pub fn locale_thousands_sep_ignored(sys: &dyn Sys) -> bool {
    let Some(raw) = locale_numeric_raw(sys) else {
        return false;
    };
    if !(raw.starts_with(b"fr_") || raw.starts_with(b"sv_")) {
        return false;
    }
    raw.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf-8"))
        || raw.windows(4).any(|w| w.eq_ignore_ascii_case(b"utf8"))
}

pub fn locale_thousands_sep(sys: &dyn Sys) -> Option<u8> {
    let raw = locale_numeric_raw(sys)?;
    if raw == b"C" || raw == b"POSIX" || raw.starts_with(b"C.") {
        return None;
    }
    if raw.starts_with(b"tr_") {
        return Some(b'.');
    }
    if raw.starts_with(b"fr_") || raw.starts_with(b"sv_") {
        // Multi-byte UTF-8 NBSP separator is ignored by GNU sort (thousands_sep = NON_CHAR).
        if raw.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf-8"))
            || raw.windows(4).any(|w| w.eq_ignore_ascii_case(b"utf8"))
        {
            return None;
        }
        return Some(0xa0);
    }
    if raw.starts_with(b"en_") || raw.starts_with(b"ja_") {
        return Some(b',');
    }
    None
}

pub const BACKUP_SUFFIX_NOTE: &[u8] = concat!(
    "\nThe backup suffix is '~', unless set with --suffix or SIMPLE_BACKUP_SUFFIX.\n",
    "The version control method may be selected via the --backup option or through\n",
    "the VERSION_CONTROL environment variable.  Here are the values:\n\n",
    "  none, off       never make backups (even if --backup is given)\n",
    "  numbered, t     make numbered backups\n",
    "  existing, nil   numbered if numbered backups exist, simple otherwise\n",
    "  simple, never   always make simple backups\n",
)
.as_bytes();

pub const UPDATE_PARAMETERS_NOTE: &[u8] = concat!(
    "\nUPDATE controls which existing files in the destination are replaced.\n",
    "'all' is the default operation when an --update option is not specified,\n",
    "and results in all existing files in the destination being replaced.\n",
    "'none' is like the --no-clobber option, in that no files in the\n",
    "destination are replaced, and skipped files do not induce a failure.\n",
    "'none-fail' also ensures no files are replaced in the destination,\n",
    "but any skipped files are diagnosed and induce a failure.\n",
    "'older' is the default operation when --update is specified, and results\n",
    "in files being replaced if they're older than the corresponding source file.\n",
)
.as_bytes();

#[derive(Clone, Debug, Default)]
pub struct DeviceUseState {
    pub mounted: bool,
    pub mounted_ro: bool,
    pub mounted_root: bool,
    pub swap_active: bool,
    pub partition_in_use: bool,
    pub mountpoint: Option<Vec<u8>>,
}

impl DeviceUseState {
    pub fn is_in_use(&self) -> bool {
        self.mounted || self.swap_active || self.partition_in_use
    }
}

fn is_partition_path_of(src: &[u8], dev: &[u8]) -> bool {
    let Some(rest) = src.strip_prefix(dev) else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    if rest.iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    rest.starts_with(b"p") && rest.len() > 1 && rest[1..].iter().all(|b| b.is_ascii_digit())
}

/// Inspects live `/proc/self/mountinfo` (fallback `/proc/mounts`) and `/proc/swaps`
/// to determine whether `target` (or any partition of `target`) is currently mounted
/// or active swap. Matches both path identity and device `rdev` / file `(dev, ino)`.
pub fn check_device_use(sys: &dyn Sys, target: &[u8]) -> DeviceUseState {
    let mut state = DeviceUseState::default();
    let target_stat = sys.stat(target, true).ok();
    let target_is_blk = target_stat.is_some_and(|s| (s.mode & 0o170000) == 0o060000);
    let target_rdev = target_stat.map(|s| s.rdev).unwrap_or(0);
    let target_dev_ino = target_stat.map(|s| (s.dev, s.ino));

    let same_target = |src: &[u8]| -> bool {
        if src == target {
            return true;
        }
        if let Ok(sst) = sys.stat(src, true) {
            if target_is_blk && (sst.mode & 0o170000) == 0o060000 && target_rdev != 0 && sst.rdev == target_rdev {
                return true;
            }
            if !target_is_blk && target_dev_ino == Some((sst.dev, sst.ino)) {
                return true;
            }
        }
        false
    };

    if let Ok(raw) = sys.read_file(b"/proc/self/mountinfo") {
        for line in raw.split(|&b| b == b'\n') {
            let cols: Vec<&[u8]> = line
                .split(|&b| b == b' ' || b == b'\t' || b == b'\r')
                .filter(|c| !c.is_empty())
                .collect();
            if cols.len() < 7 {
                continue;
            }
            let mnt = rustbox_core::util_linux::decode_fstab_octal(cols[4]);
            let opts = cols[5];
            let Some(sep) = cols.iter().position(|&c| c == b"-") else {
                continue;
            };
            if sep + 2 >= cols.len() {
                continue;
            }
            let src = rustbox_core::util_linux::decode_fstab_octal(cols[sep + 2]);
            let ro = opts.split(|&b| b == b',').any(|o| o == b"ro");
            if same_target(&src) {
                state.mounted = true;
                if ro {
                    state.mounted_ro = true;
                }
                if mnt.as_slice() == b"/" {
                    state.mounted_root = true;
                }
                if state.mountpoint.is_none() {
                    state.mountpoint = Some(mnt);
                }
            } else if is_partition_path_of(&src, target) {
                state.partition_in_use = true;
            }
        }
    } else if let Ok(raw) = sys.read_file(b"/proc/mounts") {
        for line in raw.split(|&b| b == b'\n') {
            let cols: Vec<&[u8]> = line
                .split(|&b| b == b' ' || b == b'\t' || b == b'\r')
                .filter(|c| !c.is_empty())
                .collect();
            if cols.len() < 4 {
                continue;
            }
            let src = rustbox_core::util_linux::decode_fstab_octal(cols[0]);
            let mnt = rustbox_core::util_linux::decode_fstab_octal(cols[1]);
            let opts = cols[3];
            let ro = opts.split(|&b| b == b',').any(|o| o == b"ro");
            if same_target(&src) {
                state.mounted = true;
                if ro {
                    state.mounted_ro = true;
                }
                if mnt.as_slice() == b"/" {
                    state.mounted_root = true;
                }
                if state.mountpoint.is_none() {
                    state.mountpoint = Some(mnt);
                }
            } else if is_partition_path_of(&src, target) {
                state.partition_in_use = true;
            }
        }
    }

    if let Ok(swaps) = sys.read_file(b"/proc/swaps") {
        for (idx, line) in swaps.split(|&b| b == b'\n').enumerate() {
            if idx == 0 {
                continue;
            }
            let Some(src_raw) = line
                .split(|&b| b == b' ' || b == b'\t' || b == b'\r')
                .find(|c| !c.is_empty())
            else {
                continue;
            };
            let src = rustbox_core::util_linux::decode_fstab_octal(src_raw);
            if same_target(&src) {
                state.swap_active = true;
            } else if is_partition_path_of(&src, target) {
                state.partition_in_use = true;
            }
        }
    }

    state
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceLockMode {
    No,
    Blocking,
    NonBlock,
}

pub fn parse_device_lock_mode(arg: Option<&[u8]>) -> Result<DeviceLockMode, ()> {
    match arg {
        None | Some(b"yes") | Some(b"1") => Ok(DeviceLockMode::Blocking),
        Some(b"nonblock") => Ok(DeviceLockMode::NonBlock),
        Some(b"no") | Some(b"0") => Ok(DeviceLockMode::No),
        Some(_) => Err(()),
    }
}

pub fn apply_device_lock(sys: &mut dyn Sys, fd: i32, mode: DeviceLockMode) -> Result<(), i32> {
    match mode {
        DeviceLockMode::No => Ok(()),
        DeviceLockMode::Blocking => sys.flock_exclusive(fd),
        DeviceLockMode::NonBlock => sys.flock_exclusive_nb(fd),
    }
}

/// Fill the complete buffer from the system entropy source or report its failure.
pub fn fill_random_checked(sys: &mut dyn Sys, buf: &mut [u8]) -> Result<(), i32> {
    if buf.is_empty() { Ok(()) } else { sys.getrandom(buf) }
}

/// Look up a user entry in `/etc/passwd` by numeric UID.
#[cfg(feature = "fam-namespaces-admin")]
pub(crate) fn lookup_passwd_uid_entry(
    sys: &dyn Sys,
    uid: u32,
) -> Option<(Vec<u8>, u32, Vec<u8>, Vec<u8>)> {
    let raw = sys.read_file(b"/etc/passwd").ok()?;
    for raw_line in raw.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let fields: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if fields.len() >= 7 {
            let entry_uid = core::str::from_utf8(fields[2]).ok()?.parse::<u32>().ok();
            if entry_uid == Some(uid) {
                let gid = core::str::from_utf8(fields[3]).ok()?.parse::<u32>().ok()?;
                let home = if fields[5].is_empty() {
                    b"/".to_vec()
                } else {
                    fields[5].to_vec()
                };
                let shell = if fields[6].is_empty() {
                    b"/bin/sh".to_vec()
                } else {
                    fields[6].to_vec()
                };
                return Some((fields[0].to_vec(), gid, home, shell));
            }
        }
    }
    None
}

/// Collect primary + supplementary group IDs for `username` from `/etc/group`.
#[cfg(feature = "fam-namespaces-admin")]
pub(crate) fn collect_user_supp_gids(
    sys: &dyn Sys,
    username: &[u8],
    primary_gid: u32,
) -> Result<Vec<u32>, ()> {
    let mut gids = alloc::vec![primary_gid];
    match sys.read_file(b"/etc/group") {
        Ok(raw) => {
            for raw_line in raw.split(|&b| b == b'\n') {
                let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                if line.is_empty() || line.starts_with(b"#") {
                    continue;
                }
                let fields: Vec<&[u8]> = line.split(|&b| b == b':').collect();
                if fields.len() >= 4 {
                    if let Some(gid) = core::str::from_utf8(fields[2])
                        .ok()
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        if fields[3]
                            .split(|&b| b == b',')
                            .any(|m| !m.is_empty() && m == username)
                            && !gids.contains(&gid)
                        {
                            gids.push(gid);
                        }
                    }
                }
            }
            Ok(gids)
        }
        Err(2) => Ok(gids),
        Err(_) => Err(()),
    }
}

/// Positional exact-or-EOF read on `fd` (`pread_fd` with `lseek_set + read_fd` fallback on `ENOSYS`).
pub fn pread_exact_fd(sys: &mut dyn Sys, fd: i32, off: u64, dst: &mut [u8]) -> usize {
    let mut got = 0usize;
    while got < dst.len() {
        let cur_off = (off + got as u64) as i64;
        match sys.pread_fd(fd, &mut dst[got..], cur_off) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(38) => {
                if sys.lseek_set(fd, cur_off).is_err() {
                    break;
                }
                while got < dst.len() {
                    match sys.read_fd(fd, &mut dst[got..]) {
                        Ok(0) | Err(_) => return got,
                        Ok(n) => got += n,
                    }
                }
                break;
            }
            Err(_) => break,
        }
    }
    got
}

/// Positional full write on `fd`.
pub fn pwrite_all_fd(sys: &mut dyn Sys, fd: i32, off: u64, data: &[u8]) -> Result<(), i32> {
    let mut sent = 0usize;
    while sent < data.len() {
        let n = sys.pwrite_fd(fd, &data[sent..], (off + sent as u64) as i64)?;
        if n == 0 {
            return Err(5);
        }
        sent += n;
    }
    Ok(())
}

/// Flush block device or regular disk image (`EINVAL`/`ENOSYS` tolerated for non-fsyncable fds).
pub fn fsync_blk_or_img(sys: &mut dyn Sys, fd: i32) -> Result<(), i32> {
    match sys.fsync_fd(fd, false) {
        Ok(()) | Err(22) | Err(38) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Trigger `BLKRRPART` (`0x125f`) + `sync_all` when `fd` refers to a block device.
pub fn reread_pt_if_blkdev(sys: &mut dyn Sys, fd: i32, skip: bool) {
    if skip {
        return;
    }
    if let Ok(st) = sys.fstat_fd(fd) {
        if (st.mode & 0o170000) == 0o060000 {
            let _ = sys.ioctl_val(fd, 0x125f, 0);
            sys.sync_all();
        }
    }
}

/// Probe and zero filesystem superblocks (and optionally partition table headers, including
/// backup GPT headers) inside `[base_off, base_off + range_len)`. Returns `(abs_off, kind)` pairs.
pub fn wipe_range_signatures(
    sys: &mut dyn Sys,
    fd: i32,
    base_off: u64,
    range_len: u64,
    sector_size: u64,
    include_pt: bool,
) -> Result<Vec<(u64, Vec<u8>)>, i32> {
    use rustbox_core::blkid_probe::{probe_partition_table, probe_superblocks};
    use rustbox_core::disklabel::GPT_HEADER_SIG;

    if range_len == 0 {
        return Ok(Vec::new());
    }
    let mut to_wipe: Vec<(u64, usize, Vec<u8>)> = Vec::new();
    {
        let mut read_at = |off: u64, buf: &mut [u8]| -> usize {
            if off >= range_len {
                return 0;
            }
            let max_n = (range_len - off).min(buf.len() as u64) as usize;
            pread_exact_fd(sys, fd, base_off.saturating_add(off), &mut buf[..max_n])
        };
        for sb in probe_superblocks(range_len, &[], &mut read_at) {
            if !sb.magic_bytes.is_empty()
                && sb.magic_offset.saturating_add(sb.magic_bytes.len() as u64) <= range_len
            {
                to_wipe.push((
                    base_off.saturating_add(sb.magic_offset),
                    sb.magic_bytes.len(),
                    sb.fs_type.to_vec(),
                ));
            }
        }
        if include_pt {
            let ssz = sector_size.max(512);
            let mut hidden: Vec<(u64, u64)> = Vec::new();
            for _ in 0..8 {
                let Some(pt) = probe_partition_table(range_len, ssz, &hidden, None, |off, buf| {
                    read_at(off, buf)
                }) else {
                    break;
                };
                if pt.magic_bytes.is_empty() {
                    break;
                }
                hidden.push((pt.magic_offset, pt.magic_bytes.len() as u64));
                if pt.magic_offset.saturating_add(pt.magic_bytes.len() as u64) <= range_len {
                    to_wipe.push((
                        base_off.saturating_add(pt.magic_offset),
                        pt.magic_bytes.len(),
                        pt.scheme.to_vec(),
                    ));
                }
                if pt.scheme == b"gpt" && range_len >= ssz.saturating_mul(2) {
                    let bak_rel = (range_len / ssz - 1).saturating_mul(ssz);
                    let mut sig = [0u8; 8];
                    if read_at(bak_rel, &mut sig) == 8 && &sig == GPT_HEADER_SIG {
                        to_wipe.push((base_off.saturating_add(bak_rel), 8, b"gpt".to_vec()));
                    }
                }
            }
        }
    }
    let mut wiped = Vec::with_capacity(to_wipe.len());
    for (abs_off, len, kind) in to_wipe {
        let zeros = alloc::vec![0u8; len];
        pwrite_all_fd(sys, fd, abs_off, &zeros)?;
        wiped.push((abs_off, kind));
    }
    Ok(wiped)
}

/// True when `a` and `b` are byte-identical paths or resolve to the same `(dev, ino)` (`ino != 0`).
pub fn same_file_path(sys: &dyn Sys, a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(sa), Ok(sb)) = (sys.stat(a, true), sys.stat(b, true)) {
        if sa.ino != 0 && sa.dev == sb.dev && sa.ino == sb.ino {
            return true;
        }
    }
    false
}

/// Strip the first matching `(suffix, replacement)` from `path` (e.g. `(".tbz2", ".tar")`).
/// When `require_nonempty_stem` is true, refuses to strip a suffix that makes the basename empty.
pub fn strip_mapped_suffix(
    path: &[u8],
    mappings: &[(&[u8], &[u8])],
    require_nonempty_stem: bool,
) -> Option<Vec<u8>> {
    for &(suf, rep) in mappings {
        if require_nonempty_stem {
            if path.len() <= suf.len()
                || path[path.len() - suf.len() - 1] == b'/'
                || !path.ends_with(suf)
            {
                continue;
            }
        } else if !path.ends_with(suf) {
            continue;
        }
        let stem = &path[..path.len() - suf.len()];
        let mut out = Vec::with_capacity(stem.len() + rep.len());
        out.extend_from_slice(stem);
        out.extend_from_slice(rep);
        return Some(out);
    }
    None
}

/// Atomically write `data` to `dest` via a CSPRNG-named private `0600` sibling temporary file
/// + `fchmod_fd` + `rename_noreplace` (`!force` uses atomic `link` fallback instead of `stat`+`rename`).
pub fn write_atomic_output_file(
    sys: &mut dyn Sys,
    dest: &[u8],
    data: &[u8],
    mode: u32,
    force: bool,
) -> Result<(), &'static str> {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    if let Ok(st) = sys.stat(dest, false) {
        if !force {
            return Err("destination file exists");
        }
        let kind = st.mode & 0o170000;
        if kind == 0o040000 {
            return Err("destination is a directory");
        }
        if kind == 0o120000 {
            return Err("refusing to overwrite symbolic link");
        }
        if kind == 0o060000 || kind == 0o140000 {
            return Err("refusing to overwrite special device or socket");
        }
        if matches!(kind, 0o020000 | 0o010000) {
            let (parent, leaf) = crate::safe_fs::split_parent_and_leaf(dest)
                .map_err(|_| "invalid destination path")?;
            let dirfd = if parent == b"." {
                rustbox_sys::AT_FDCWD
            } else {
                sys.open_dir_at(rustbox_sys::AT_FDCWD, parent, true)
                    .map_err(|_| "cannot open destination directory")?
            };
            let fd_res =
                sys.openat_flags(dirfd, leaf, 1, rustbox_sys::DD_O_NOFOLLOW, 0, true, false);
            if dirfd != rustbox_sys::AT_FDCWD {
                let _ = sys.close_fd(dirfd);
            }
            let fd = fd_res.map_err(|_| "cannot open character or FIFO sink")?;
            let ok_kind = sys
                .fstat_fd(fd)
                .map(|s| matches!(s.mode & 0o170000, 0o020000 | 0o010000))
                .unwrap_or(false);
            if !ok_kind {
                let _ = sys.close_fd(fd);
                return Err("destination type changed unexpectedly");
            }
            let mut off = 0usize;
            while off < data.len() {
                match sys.write_fd_partial(fd, &data[off..]) {
                    Ok(0) | Err(_) => {
                        let _ = sys.close_fd(fd);
                        return Err("write error");
                    }
                    Ok(n) => off += n,
                }
            }
            if sys.close_fd(fd).is_err() {
                return Err("close error");
            }
            return Ok(());
        }
    }
    let slash_pos = dest.iter().rposition(|&b| b == b'/');
    let dir_prefix = slash_pos.map_or(&b""[..], |idx| &dest[..=idx]);
    let mut opened: Option<(Vec<u8>, i32)> = None;
    for _ in 0..64 {
        let mut rnd = [0u8; 8];
        if fill_random_checked(sys, &mut rnd).is_err() {
            return Err("cannot create temporary output");
        }
        let mut tmp = Vec::with_capacity(dir_prefix.len() + 24);
        tmp.extend_from_slice(dir_prefix);
        tmp.extend_from_slice(b".rb.tmp.");
        for &b in &rnd {
            tmp.push(HEX[(b >> 4) as usize]);
            tmp.push(HEX[(b & 0x0f) as usize]);
        }
        match sys.open_create_mode(&tmp, 0o600, true, true) {
            Ok(fd) => {
                opened = Some((tmp, fd));
                break;
            }
            Err(17) => continue,
            Err(_) => return Err("cannot create temporary output"),
        }
    }
    let (tmp_path, fd) = opened.ok_or("cannot create temporary output")?;

    let mut off = 0usize;
    while off < data.len() {
        match sys.write_fd_partial(fd, &data[off..]) {
            Ok(0) | Err(_) => {
                let _ = sys.close_fd(fd);
                let _ = sys.unlink(&tmp_path);
                return Err("write error");
            }
            Ok(n) => off += n,
        }
    }

    if let Err(e) = sys.fchmod_fd(fd, mode & 0o0777) {
        if e != 38 {
            let _ = sys.close_fd(fd);
            let _ = sys.unlink(&tmp_path);
            return Err("cannot set permissions");
        }
    }

    if sys.close_fd(fd).is_err() {
        let _ = sys.unlink(&tmp_path);
        return Err("close error");
    }

    if let Err(e) = sys.rename_noreplace(&tmp_path, dest, !force) {
        if e == 22 || e == 38 {
            if !force {
                let linked = sys.linkat_follow(&tmp_path, dest, false);
                let _ = sys.unlink(&tmp_path);
                return match linked {
                    Ok(()) => Ok(()),
                    Err(17) => Err("destination file exists"),
                    Err(_) => Err("cannot rename temporary output"),
                };
            }
            if sys.rename_noreplace(&tmp_path, dest, false).is_ok() {
                return Ok(());
            }
        }
        let _ = sys.unlink(&tmp_path);
        return Err("cannot rename temporary output");
    }
    Ok(())
}

fn push_subst_prog(out: &mut Vec<u8>, tpl: &[u8], prog: &[u8]) {
    const TAG: &[u8] = b"@PROG@";
    let mut i = 0usize;
    while i < tpl.len() {
        if i + TAG.len() <= tpl.len() && &tpl[i..i + TAG.len()] == TAG {
            out.extend_from_slice(prog);
            i += TAG.len();
        } else {
            out.push(tpl[i]);
            i += 1;
        }
    }
}

/// Build canonical GNU Coreutils `--help` text (`Usage: <prog><body[@PROG@]> + --help/--version + <tail[@PROG@]> + ancillary_info`).
pub fn gnu_help(program_name: &[u8], body: &[u8], tail: &[u8], applet: &str) -> Vec<u8> {
    use rustbox_core::diag::{
        HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    };
    let mut out = Vec::with_capacity(body.len() + tail.len() + 256);
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    push_subst_prog(&mut out, body, program_name);
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    push_subst_prog(&mut out, tail, program_name);
    append_ancillary_info(&mut out, applet);
    out
}

/// Coalesce a primary option (`-t VAL` / `-w VAL`) or legacy digit option (`-0`..`-9` + optional rest).
pub fn coalesce_digit_opt_arg<'a>(
    val: i32,
    primary_opt: u8,
    arg: Option<&'a [u8]>,
    scratch: &'a mut Vec<u8>,
) -> &'a [u8] {
    if val == i32::from(primary_opt) {
        arg.unwrap_or_default()
    } else {
        scratch.clear();
        scratch.push(val as u8);
        if let Some(rest) = arg {
            scratch.extend_from_slice(rest);
        }
        scratch.as_slice()
    }
}

/// Stream files (or `"-"` when `operands.is_empty()`) through a multibyte-carry chunk processor.
/// Calls `process(Some((buf, limit)), out, sys)` for ready chunks and `process(None, out, sys)` at each file's EOF.
pub fn stream_mb_files<P>(
    program_name: &[u8],
    operands: &[&[u8]],
    locale: LocaleKind,
    quote_colon: bool,
    sys: &mut dyn Sys,
    mut process: P,
) -> Result<bool, i32>
where
    P: FnMut(Option<(&[u8], usize)>, &mut Vec<u8>, &mut dyn Sys) -> Result<usize, i32>,
{
    use rustbox_core::quote::{quote_shell_escape, quote_shell_escape_colon};
    let default_stdin = [b"-".as_slice()];
    let files = if operands.is_empty() {
        &default_stdin[..]
    } else {
        operands
    };
    let quote_path = |p: &[u8]| {
        if quote_colon {
            quote_shell_escape_colon(p, locale)
        } else {
            quote_shell_escape(p, locale)
        }
    };
    let mut out = Vec::with_capacity(8192);
    let mut buf = [0u8; 16388];
    let mut ok = true;
    for &file in files {
        let mut reader = match InputReader::open(file, sys) {
            Ok(r) => r,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &quote_path(file)));
                ok = false;
                continue;
            }
        };
        let mut carry = 0usize;
        let mut eof = false;
        while !eof || carry > 0 {
            let tail_hold = if eof {
                0
            } else {
                incomplete_mb_tail(&buf[..carry], locale)
            };
            if !eof && carry == tail_hold {
                match reader.read_chunk(&mut buf[carry..], sys) {
                    Ok(0) => eof = true,
                    Ok(n) => carry += n,
                    Err(errno) => {
                        emit_stderr(
                            sys,
                            &format_error(program_name, Some(errno), &quote_path(file)),
                        );
                        ok = false;
                        break;
                    }
                }
            }
            let tail_hold = if eof {
                0
            } else {
                incomplete_mb_tail(&buf[..carry], locale)
            };
            let limit = carry - tail_hold;
            let pos = match process(Some((&buf[..limit], limit)), &mut out, sys) {
                Ok(p) => p,
                Err(code) => {
                    reader.close(sys);
                    return Err(code);
                }
            };
            let rem = carry - pos;
            if rem > 0 {
                buf.copy_within(pos..carry, 0);
            }
            carry = rem;
            if !out.is_empty() {
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    reader.close(sys);
                    return Err(code);
                }
                out.clear();
            }
        }
        reader.close(sys);
        process(None, &mut out, sys)?;
        if !out.is_empty() {
            write_stdout_checked(sys, program_name, &out, 1)?;
            out.clear();
        }
    }
    Ok(ok)
}

pub(crate) fn sort_dir_entries(entries: &mut [(Vec<u8>, u8)]) {
    rustbox_core::sort_records_by(entries, |a, b| a.0.cmp(&b.0));
}

/// Expand directory operands recursively (sorted lexicographically) when `-r` is active.
#[cfg(feature = "fam-archives")]
pub fn collect_compressor_paths(
    sys: &mut dyn Sys,
    raw_inputs: &[Vec<u8>],
    recursive: bool,
    force: bool,
) -> Vec<Vec<u8>> {
    fn walk(
        sys: &mut dyn Sys,
        path: &[u8],
        force: bool,
        visited: &mut alloc::collections::BTreeSet<(u64, u64)>,
        out: &mut Vec<Vec<u8>>,
        depth: usize,
    ) {
        if depth > 128 {
            return;
        }
        if sys.lstat_kind(path) == Ok(rustbox_sys::FileKind::Symlink) {
            // Never recurse into symlinked directories even under `-f`; only allow a leaf
            // non-directory symlink when `force` is explicitly set.
            if force {
                let target_is_dir = sys
                    .stat(path, true)
                    .is_ok_and(|st| (st.mode & 0o170000) == 0o040000);
                if !target_is_dir {
                    out.push(path.to_vec());
                }
            }
            return;
        }
        let is_dir = sys.lstat_kind(path) == Ok(rustbox_sys::FileKind::Dir);
        if is_dir {
            if let Ok(st) = sys.stat(path, false) {
                if (st.dev != 0 || st.ino != 0) && !visited.insert((st.dev, st.ino)) {
                    return;
                }
            }
            if let Ok(mut entries) = sys.read_dir(path) {
                sort_dir_entries(&mut entries);
                for (name, _) in entries {
                    if name == b"." || name == b".." {
                        continue;
                    }
                    let mut child = path.to_vec();
                    if !child.ends_with(b"/") {
                        child.push(b'/');
                    }
                    child.extend_from_slice(&name);
                    walk(sys, &child, force, visited, out, depth + 1);
                }
            }
        } else {
            out.push(path.to_vec());
        }
    }

    if !recursive {
        return raw_inputs.to_vec();
    }
    let mut out = Vec::new();
    let mut visited = alloc::collections::BTreeSet::new();
    for p in raw_inputs {
        if p == b"-" {
            out.push(p.clone());
        } else {
            walk(sys, p, force, &mut visited, &mut out, 0);
        }
    }
    out
}

/// Shared output writer for `gzip`, `bzip2`, `xz`, `zstd`, and `lz4`:
/// writes to stdout when `is_stdin || to_stdout`, or atomically writes `dst_path`,
/// preserves regular-file permissions and timestamps, and removes `src_path` unless `keep`.
#[cfg(feature = "fam-archives")]
pub fn finish_compressor_output(
    sys: &mut dyn Sys,
    program_name: &[u8],
    src_path: &[u8],
    dst_path: Option<&[u8]>,
    payload: &[u8],
    is_stdin: bool,
    to_stdout: bool,
    keep: bool,
    force: bool,
    quiet: bool,
    verbose: bool,
) -> Result<(), i32> {
    if is_stdin || to_stdout {
        return write_stdout_checked(sys, program_name, payload, 1);
    }
    let Some(dst) = dst_path else {
        return Ok(());
    };
    if same_file_path(sys, src_path, dst) {
        if !quiet {
            emit_stderr(
                sys,
                &format_error(program_name, None, b"input and output refer to the same file"),
            );
        }
        return Err(1);
    }
    let src_stat = sys.stat(src_path, false).ok();
    let src_mode = src_stat
        .as_ref()
        .filter(|st| (st.mode & 0o170000) != 0o120000)
        .map_or(0o644, |st| st.mode & 0o777);
    if let Err(err_msg) = write_atomic_output_file(sys, dst, payload, src_mode, force) {
        let errno = if err_msg == "destination file exists" { 17 } else { 5 };
        if !quiet {
            emit_stderr(sys, &format_error(program_name, Some(errno), dst));
        }
        return Err(1);
    }
    if let Some(st) = src_stat {
        let _ = sys.utimensat_path(
            None,
            Some(dst),
            Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]),
            true,
        );
    }
    if verbose && !quiet {
        let mut msg = Vec::from(b"  ".as_slice());
        msg.extend_from_slice(src_path);
        msg.extend_from_slice(b" -> ");
        msg.extend_from_slice(dst);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
    }
    if !keep && !is_stdin {
        let _ = sys.unlink(src_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn incomplete_mb_tail_handles_utf8_splits_precisely() {
        assert_eq!(incomplete_mb_tail("Aé".as_bytes(), LocaleKind::Utf8), 0);
        assert_eq!(incomplete_mb_tail(&[b'A', 0xc3], LocaleKind::Utf8), 1);
        assert_eq!(incomplete_mb_tail(&[b'A', 0xe2, 0x82], LocaleKind::Utf8), 2);
        assert_eq!(incomplete_mb_tail(&[b'A', 0xf0, 0x9f, 0x98], LocaleKind::Utf8), 3);
        assert_eq!(incomplete_mb_tail(&[b'A', 0xc3], LocaleKind::Posix), 0);
    }

    #[test]
    fn write_atomic_output_file_never_calls_chmod_path_and_refuses_clobber() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/work".to_vec());
        sys.files.insert(b"/work/existing.out".to_vec(), b"keep".to_vec());
        sys.chmod_calls.clear();

        // `!force` MUST fail when target exists and leave existing file intact
        assert_eq!(
            write_atomic_output_file(&mut sys, b"/work/existing.out", b"new", 0o640, false),
            Err("destination file exists")
        );
        assert_eq!(sys.files.get(b"/work/existing.out".as_slice()).unwrap(), b"keep");

        // Fresh creation succeeds and never invokes symlink-following `chmod_path`
        sys.chmod_calls.clear();
        assert_eq!(
            write_atomic_output_file(&mut sys, b"/work/fresh.out", b"ok_bytes", 0o640, false),
            Ok(())
        );
        assert_eq!(sys.files.get(b"/work/fresh.out".as_slice()).unwrap(), b"ok_bytes");
        assert!(
            !sys.chmod_calls.iter().any(|(p, _)| p == b"/work/fresh.out"),
            "must never call path-based chmod on destination"
        );
    }

    #[test]
    fn apply_device_lock_nonblock_fails_closed_on_enosys_or_busy() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/dev/sda".to_vec(), Vec::new());
        let fd = sys.open_file_read(b"/dev/sda").unwrap();
        sys.flock_err = Some(38); // ENOSYS
        assert!(apply_device_lock(&mut sys, fd, DeviceLockMode::NonBlock).is_err());
        sys.flock_err = Some(11); // EAGAIN
        assert!(apply_device_lock(&mut sys, fd, DeviceLockMode::NonBlock).is_err());
        sys.flock_err = None;
        assert_eq!(apply_device_lock(&mut sys, fd, DeviceLockMode::NonBlock), Ok(()));
        let _ = sys.close_fd(fd);
    }
}
