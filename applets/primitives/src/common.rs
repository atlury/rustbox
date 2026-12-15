// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_core::getopt::{GetoptMode, OptSpec, ParsedArgs, parse_getopt_long};
use rustbox_core::locale::{LocaleKind, detect_locale};
use rustbox_core::quote::{QuotingStyle, parse_quoting_style, quote_locale};
use rustbox_sys::primitives::Sys;
pub fn current_locale(sys: &Sys) -> LocaleKind {
    let lc_all = sys.env_var(b"LC_ALL");
    let lc_ctype = sys.env_var(b"LC_CTYPE");
    let lang = sys.env_var(b"LANG");
    detect_locale(lc_all.as_deref(), lc_ctype.as_deref(), lang.as_deref())
}

pub fn is_posixly_correct(sys: &Sys) -> bool {
    sys.env_var(b"POSIXLY_CORRECT").is_some()
}

pub fn write_stdout_checked(
    sys: &mut Sys,
    program_name: &[u8],
    data: &[u8],
    err_exit: i32,
) -> Result<(), i32> {
    if let Err(errno) = sys.write_stdout(data) {
        let msg = format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return Err(err_exit);
    }
    Ok(())
}

pub fn emit_stdout_exit(sys: &mut Sys, program_name: &[u8], data: &[u8], err_exit: i32) -> i32 {
    match write_stdout_checked(sys, program_name, data, err_exit) {
        Ok(()) => 0,
        Err(code) => code,
    }
}

pub fn parse_cli<'a>(
    program_name: &[u8],
    args: &[&'a [u8]],
    specs: &[OptSpec<'_>],
    mode: GetoptMode,
    locale: LocaleKind,
    err_exit: i32,
    sys: &mut Sys,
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

pub fn emit_stderr(sys: &mut Sys, bytes: &[u8]) {
    let _ = sys.write_stderr(bytes);
}

pub fn emit_err(sys: &mut Sys, prog: &[u8], errno: Option<i32>, msg: &[u8]) -> i32 {
    emit_stderr(sys, &format_error(prog, errno, msg));
    1
}

pub fn err_try_help(sys: &mut Sys, prog: &[u8], msg: &[u8]) -> i32 {
    let mut out = format_error(prog, None, msg);
    rustbox_core::diag::append_try_help(&mut out, prog);
    emit_stderr(sys, &out);
    1
}

pub fn match_opt<T: Copy + PartialEq>(
    raw: &[u8],
    flag: &[u8],
    entries: &[(&[u8], T)],
    prog: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
) -> Result<T, i32> {
    rustbox_core::argmatch::argmatch(raw, entries).map_err(|err| {
        emit_stderr(
            sys,
            &rustbox_core::argmatch::format_argmatch_error(prog, flag, raw, entries, err, locale),
        );
        1
    })
}

pub struct StdoutBuf<'a, 'b> {
    pub sys: &'b mut Sys,
    pub program_name: &'a [u8],
    buf: Vec<u8>,
}

impl<'a, 'b> StdoutBuf<'a, 'b> {
    pub fn new(sys: &'b mut Sys, program_name: &'a [u8]) -> Self {
        Self { sys, program_name, buf: Vec::with_capacity(8192) }
    }

    pub fn flush(&mut self) -> Result<(), i32> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let res = write_stdout_checked(self.sys, self.program_name, &self.buf, 1);
        self.buf.clear();
        res
    }

    pub fn push(&mut self, b: u8) -> Result<(), i32> {
        if self.buf.len() >= 8192 {
            self.flush()?;
        }
        self.buf.push(b);
        Ok(())
    }

    pub fn extend(&mut self, data: &[u8]) -> Result<(), i32> {
        let mut off = 0usize;
        while off < data.len() {
            let space = 8192usize.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush()?;
                continue;
            }
            let take = (data.len() - off).min(space);
            self.buf.extend_from_slice(&data[off..off + take]);
            off += take;
            if self.buf.len() >= 8192 {
                self.flush()?;
            }
        }
        Ok(())
    }

    pub fn repeat(&mut self, b: u8, mut count: usize) -> Result<(), i32> {
        let chunk = [b; 4096];
        while count > 0 {
            let take = count.min(chunk.len());
            self.extend(&chunk[..take])?;
            count -= take;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<(), i32> {
        self.flush()
    }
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
fn locale_numeric_raw(sys: &Sys) -> Option<Vec<u8>> {
    sys.env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_NUMERIC").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()))
}

pub fn locale_decimal_point(sys: &Sys) -> u8 {
    match locale_numeric_raw(sys) {
        Some(v) if v.starts_with(b"fr_") || v.starts_with(b"tr_") || v.starts_with(b"sv_") => b',',
        _ => b'.',
    }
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
pub fn resolve_quoting_style(
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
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
                let mut msg = Vec::from(
                    &b"ignoring invalid value of environment variable QUOTING_STYLE: "[..],
                );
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
pub fn stream_mb_files<P>(
    program_name: &[u8],
    operands: &[&[u8]],
    locale: LocaleKind,
    quote_colon: bool,
    sys: &mut Sys,
    mut process: P,
) -> Result<bool, i32>
where
    P: FnMut(Option<(&[u8], usize)>, &mut Vec<u8>, &mut Sys) -> Result<usize, i32>,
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
    let inputs = rustbox_sys::stream::confine(files).map_err(|e| {
        emit_stderr(sys, &format_error(program_name, None, e.as_bytes()));
        1
    })?;
    for (&file, input) in files.iter().zip(inputs) {
        let reader = match crate::filter_input(&input) {
            Ok(r) => r,
            Err(error) => {
                let mut message = quote_path(file);
                message.extend_from_slice(b": ");
                message.extend_from_slice(error.as_bytes());
                emit_stderr(sys, &format_error(program_name, None, &message));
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
                match reader.read(&mut buf[carry..]).map_err(|_| 5) {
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
                    return Err(code);
                }
                out.clear();
            }
        }

        process(None, &mut out, sys)?;
        if !out.is_empty() {
            write_stdout_checked(sys, program_name, &out, 1)?;
            out.clear();
        }
    }
    Ok(ok)
}

pub fn emit_out(sys: &mut Sys, prog: &[u8], data: &[u8]) -> i32 {
    emit_stdout_exit(sys, prog, data, 1)
}
pub fn sort_dir_entries(entries: &mut [(Vec<u8>, u8)]) {
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0))
}
pub fn read_yesno(sys: &mut Sys) -> bool {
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
            Err(_) => return false,
        }
    }
    matches!(first, Some(b'y' | b'Y'))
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

pub fn emit_path_errno(sys: &mut Sys, prog: &[u8], path: &[u8], errno: i32) {
    let mut msg = Vec::new();
    push_bytes!(msg, prog, b": ", path, b": ");
    rustbox_core::diag::append_strerror(&mut msg, errno);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
}

pub fn inherited_locale() -> LocaleKind {
    detect_locale(
        Sys::inherited_env(b"LC_ALL").as_deref(),
        Sys::inherited_env(b"LC_CTYPE").as_deref(),
        Sys::inherited_env(b"LANG").as_deref(),
    )
}

pub fn inherited_tz() -> rustbox_core::tz_datetime::TzRule {
    use rustbox_core::tz_datetime::{TzRule, load_tz_rule};
    if let Some(spec) = Sys::inherited_env(b"TZ") {
        load_tz_rule(&spec, &mut |p| Sys::zone_file(p).ok())
    } else if let Ok(b) = Sys::named_read(b"/etc/localtime") {
        TzRule::from_env_or_zoneinfo(b"localtime", Some(&b))
    } else {
        TzRule::utc()
    }
}

/// Gather the pinned descendants in byte order and report inaccessible subtrees.
pub fn attr_walk(
    sys: &mut Sys,
    prog: &[u8],
    path: &[u8],
    recursive: bool,
    follow: bool,
    device: Option<u64>,
    out: &mut Vec<Vec<u8>>,
) -> bool {
    let mut ancestors = Vec::new();
    attr_walk_inner(sys, prog, path, recursive, follow, device, out, &mut ancestors)
}

#[allow(clippy::too_many_arguments)]
fn attr_walk_inner(
    sys: &mut Sys,
    prog: &[u8],
    path: &[u8],
    recursive: bool,
    follow: bool,
    device: Option<u64>,
    out: &mut Vec<Vec<u8>>,
    ancestors: &mut Vec<(u64, u64)>,
) -> bool {
    let st = match sys.attr_stat(path, follow) {
        Ok(st) => st,
        Err(e) => {
            emit_path_errno(sys, prog, path, e);
            return false;
        }
    };
    if device.is_some_and(|d| d != st.st_dev) {
        return true;
    }
    let is_dir = st.st_mode & 0o170000 == 0o040000;
    if is_dir && ancestors.contains(&(st.st_dev, st.st_ino)) {
        emit_path_errno(sys, prog, path, 40);
        return false;
    }
    out.push(path.to_vec());
    if !recursive || !is_dir {
        return true;
    }
    let mut entries = match sys.read_dir(path) {
        Ok(entries) => entries,
        Err(e) => {
            emit_path_errno(sys, prog, path, e);
            return false;
        }
    };
    sort_dir_entries(&mut entries);
    ancestors.push((st.st_dev, st.st_ino));
    let mut complete = true;
    for (leaf, _) in entries {
        let mut child = path.to_vec();
        if !child.ends_with(b"/") {
            child.push(b'/');
        }
        child.extend_from_slice(&leaf);
        complete &= attr_walk_inner(sys, prog, &child, true, follow, device, out, ancestors);
    }
    ancestors.pop();
    complete
}

pub fn parse_sig_or_err(
    program_name: &[u8],
    spec: &[u8],
    locale: LocaleKind,
    include_try_help: bool,
    sys: &mut Sys,
) -> Option<i32> {
    match rustbox_core::signal::operand2sig(spec) {
        Some(n) => Some(n),
        None => {
            let mut msg = quote_locale(spec, locale);
            msg.extend_from_slice(b": invalid signal");
            let mut full = format_error(program_name, None, &msg);
            if include_try_help {
                rustbox_core::diag::append_try_help(&mut full, program_name);
            }
            emit_stderr(sys, &full);
            None
        }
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
pub fn warn_ignoring_context(program_name: &[u8], arg: Option<&[u8]>, sys: &mut Sys) {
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
    sys: &mut Sys,
) -> Result<u32, i32> {
    use rustbox_core::mode::{MODE_RW_UGO, S_IRWXUGO, mode_adjust, mode_compile};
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
