// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::size::parse_unsigned_with_suffix;
use rustbox_sys::{
    DD_O_NONBLOCK, FileKind, FileStat, IN_ATTRIB, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_MODIFY,
    IN_MOVE_SELF, IN_MOVED_TO, IN_Q_OVERFLOW, Sys,
};

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

const S_IFMT: u32 = 0o170000;
const S_IFIFO: u32 = 0o010000;
const S_IFCHR: u32 = 0o020000;
const S_IFREG: u32 = 0o100000;
const S_IFSOCK: u32 = 0o140000;

const EAGAIN: i32 = 11;
const ENOMEM: i32 = 12;
const ENOENT: i32 = 2;
const EPERM: i32 = 1;
const EISDIR: i32 = 21;
const ENOSPC: i32 = 28;
const ENOSYS: i32 = 38;
const SIGPIPE: i32 = 13;

const RETRY_VAL: i32 = 256;
const MAX_UNCHANGED_VAL: i32 = 257;
const PID_VAL: i32 = 258;
const DEBUG_VAL: i32 = 259;
const DISABLE_INOTIFY_VAL: i32 = 260;
const PRESUME_INPUT_PIPE_VAL: i32 = 261;

const SPECS: [OptSpec<'static>; 27] = [
    OptSpec { long: "bytes", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "follow", short: None, arg_kind: OptArgKind::Optional, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "lines", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "retry", short: None, arg_kind: OptArgKind::None, val: RETRY_VAL },
    OptSpec { long: "sleep-interval", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "max-unchanged-stats", short: None, arg_kind: OptArgKind::Required, val: MAX_UNCHANGED_VAL },
    OptSpec { long: "pid", short: None, arg_kind: OptArgKind::Required, val: PID_VAL },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "-disable-inotify", short: None, arg_kind: OptArgKind::None, val: DISABLE_INOTIFY_VAL },
    OptSpec { long: "-presume-input-pipe", short: None, arg_kind: OptArgKind::None, val: PRESUME_INPUT_PIPE_VAL },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum FollowMode {
    None,
    Descriptor,
    Name,
}

const FOLLOW_ENTRIES: [(&[u8], FollowMode); 2] = [
    (b"descriptor", FollowMode::Descriptor),
    (b"name", FollowMode::Name),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderMode {
    Multiple,
    Always,
    Never,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Print the last 10 lines of each FILE to standard output.\n",
            "With more than one FILE, precede each with a header giving the file name.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -c, --bytes=[+]NUM       output the last NUM bytes; or use -c +NUM to\n",
            "                             output starting with byte NUM of each file\n",
            "      --debug              indicate which --follow implementation is used\n",
            "  -f, --follow[={name|descriptor}]\n",
            "                           output appended data as the file grows;\n",
            "                             an absent option argument means 'descriptor'\n",
            "  -F                       same as --follow=name --retry\n",
            "  -n, --lines=[+]NUM       output the last NUM lines, instead of the last 10;\n",
            "                             or use -n +NUM to output lines starting with line NUM\n",
            "      --max-unchanged-stats=N\n",
            "                           with --follow=name, reopen a FILE which has not\n",
            "                             changed size after N (default 5) iterations\n",
            "                             to see if it has been unlinked or renamed\n",
            "                             (this is the usual case of rotated log files);\n",
            "                             with inotify, this option is rarely useful\n",
            "      --pid=PID            with -f, terminate after process ID, PID dies;\n",
            "                             can be repeated to watch multiple processes\n",
            "  -q, --quiet, --silent    never output headers giving file names\n",
            "      --retry              keep trying to open a file if it is inaccessible\n",
            "  -s, --sleep-interval=N   with -f, sleep for approximately N seconds\n",
            "                             (default 1.0) between iterations;\n",
            "                             with inotify and --pid=P, check process P at\n",
            "                             least once every N seconds\n",
            "  -v, --verbose            always output headers giving file names\n",
            "  -z, --zero-terminated    line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nNUM may have a multiplier suffix:\n",
            "b 512, kB 1000, K 1024, MB 1000*1000, M 1024*1024,\n",
            "GB 1000*1000*1000, G 1024*1024*1024, and so on for T, P, E, Z, Y, R, Q.\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n\n",
            "With --follow (-f), tail defaults to following the file descriptor, which\n",
            "means that even if a tail'd file is renamed, tail will continue to track\n",
            "its end.  This default behavior is not desirable when you really want to\n",
            "track the actual name of the file, not the file descriptor (e.g., log\n",
            "rotation).  Use --follow=name in that case.  That causes tail to track the\n",
            "named file in a way that accommodates renaming, removal and creation.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "tail");
    out
}

fn is_reg(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFREG
}

fn is_fifo(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFIFO
}

fn is_tailable_mode(mode: u32) -> bool {
    matches!(mode & S_IFMT, S_IFREG | S_IFIFO | S_IFSOCK | S_IFCHR)
}

fn is_local_fs_type(fs_type: u64) -> bool {
    // Negative check for known remote FS magics, matching GNU coreutils local vs remote split.
    !matches!(
        fs_type,
        0x6969       // NFS
        | 0xff534d42 // CIFS
        | 0x517b     // SMB
        | 0xfe534d42 // SMB2
        | 0x5346414f // AFS
        | 0x73757245 // CODA
        | 0x65735546 // FUSE
        | 0x01161970 // GFS2
        | 0x7461636f // OCFS2
        | 0x0bd00bd0 // LUSTRE
        | 0x786f4256 // VBOXSF
        | 0x01021997 // V9FS
        | 0x00c36400 // CEPH
    )
}

fn parse_pos2_ver(sys: &dyn Sys) -> i32 {
    if let Some(v) = sys.env_var(b"_POSIX2_VERSION") {
        if let Ok(s) = core::str::from_utf8(&v) {
            if let Ok(n) = s.trim().parse::<i32>() {
                return n;
            }
        }
    }
    200809
}

struct ObsoleteOpt {
    n_units: u64,
    from_start: bool,
    count_lines: bool,
    forever: bool,
}

fn parse_obsolete_option(args: &[&[u8]], sys: &dyn Sys) -> Option<ObsoleteOpt> {
    let valid_arity = args.len() == 1
        || (args.len() == 2 && !(args[1].len() >= 2 && args[1][0] == b'-'))
        || ((args.len() == 2 || args.len() == 3) && args[1] == b"--");
    if !valid_arity || args.is_empty() {
        return None;
    }

    let posix_ver = parse_pos2_ver(sys);
    let obsolete_usage = posix_ver < 200112;
    let traditional_usage = obsolete_usage || posix_ver >= 200809;

    let raw = args[0];
    let (from_start, mut idx) = match raw.first().copied() {
        Some(b'+') => {
            if !traditional_usage {
                return None;
            }
            (true, 1usize)
        }
        Some(b'-') => {
            if !obsolete_usage && (raw.len() <= 1 || (raw[1] == b'c' && raw.len() <= 2)) {
                return None;
            }
            if !obsolete_usage && !raw[1].is_ascii_digit() && raw[1] != b'l' && raw[1] != b'b' {
                return None;
            }
            (false, 1usize)
        }
        _ => return None,
    };

    let mut n = 10u64;
    if idx < raw.len() && raw[idx].is_ascii_digit() {
        n = 0;
        while idx < raw.len() && raw[idx].is_ascii_digit() {
            n = n
                .saturating_mul(10)
                .saturating_add(u64::from(raw[idx] - b'0'));
            idx += 1;
        }
    }

    let mut count_lines = true;
    match raw.get(idx).copied() {
        Some(b'b') => {
            n = n.saturating_mul(512);
            count_lines = false;
            idx += 1;
        }
        Some(b'c') => {
            count_lines = false;
            idx += 1;
        }
        Some(b'l') => {
            idx += 1;
        }
        _ => {}
    }

    let mut forever = false;
    if raw.get(idx) == Some(&b'f') {
        forever = true;
        idx += 1;
    }

    if idx != raw.len() {
        return None;
    }

    Some(ObsoleteOpt {
        n_units: n,
        from_start,
        count_lines,
        forever,
    })
}

fn parse_tail_count(raw: &[u8]) -> Result<(u64, bool, &[u8]), &[u8]> {
    let (from_start, rest) = if let Some(s) = raw.strip_prefix(b"+") {
        (true, s)
    } else if let Some(s) = raw.strip_prefix(b"-") {
        (false, s)
    } else {
        (false, raw)
    };
    if rest.is_empty() || !rest[0].is_ascii_digit() {
        return Err(rest);
    }
    if rest.ends_with(b"0") && rest.len() >= 2 && rest[rest.len() - 2].is_ascii_alphabetic() {
        return Ok((0, from_start, rest));
    }
    if rest.ends_with(b"0") && rest.iter().all(u8::is_ascii_digit) {
        let v: u128 = core::str::from_utf8(rest).ok().and_then(|s| s.parse().ok()).unwrap_or(u128::MAX);
        return Ok((v.min(u128::from(u64::MAX)) as u64, from_start, rest));
    }
    match parse_unsigned_with_suffix(rest, b"bBkKmMgGtTpPeEzZyYrRqQ", false) {
        Ok(v) => Ok((v.min(u128::from(u64::MAX)) as u64, from_start, rest)),
        Err(_) => {
            // Saturated overflow in tail clamps to COUNT_MAX unless suffix is invalid
            if let Some(pos) = rest.iter().position(|b| !b.is_ascii_digit()) {
                let suff = &rest[pos..];
                let valid_suff = matches!(
                    suff,
                    b"b" | b"B"
                        | b"k"
                        | b"K"
                        | b"kB"
                        | b"KB"
                        | b"KiB"
                        | b"m"
                        | b"M"
                        | b"MB"
                        | b"MiB"
                        | b"g"
                        | b"G"
                        | b"GB"
                        | b"GiB"
                        | b"t"
                        | b"T"
                        | b"TB"
                        | b"TiB"
                        | b"p"
                        | b"P"
                        | b"PB"
                        | b"PiB"
                        | b"e"
                        | b"E"
                        | b"EB"
                        | b"EiB"
                        | b"z"
                        | b"Z"
                        | b"ZB"
                        | b"ZiB"
                        | b"y"
                        | b"Y"
                        | b"YB"
                        | b"YiB"
                        | b"r"
                        | b"R"
                        | b"RB"
                        | b"RiB"
                        | b"q"
                        | b"Q"
                        | b"QB"
                        | b"QiB"
                        | b"0"
                );
                if valid_suff {
                    return Ok((u64::MAX, from_start, rest));
                }
                Err(rest)
            } else {
                Ok((u64::MAX, from_start, rest))
            }
        }
    }
}

fn parse_sleep_interval(raw: &[u8]) -> Option<f64> {
    let s = core::str::from_utf8(raw).ok()?.trim();
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    let val = s.parse::<f64>().ok()?;
    if val < 0.0 || val.is_nan() {
        return None;
    }
    Some(val)
}

fn secs_to_timespec(secs: f64) -> (u64, u32) {
    if secs <= 0.0 || !secs.is_finite() {
        return (0, 0);
    }
    let whole = secs as u64;
    let frac = ((secs - (whole as f64)) * 1_000_000_000.0) as u32;
    (whole, frac.min(999_999_999))
}

struct FileSpec {
    name: Vec<u8>,
    prettyname: Vec<u8>,
    fd: i32,
    read_pos: i64,
    dev: u64,
    ino: u64,
    mode: u32,
    mtime_sec: i64,
    mtime_nsec: i64,
    errnum: i32,
    ignore: bool,
    tailable: bool,
    blocking: bool,
    remote: bool,
    n_unchanged_stats: u64,
    wd: i32,
    parent_wd: i32,
    basename_start: usize,
}

impl FileSpec {
    fn new(name: Vec<u8>) -> Self {
        let prettyname = if name == b"-" {
            b"standard input".to_vec()
        } else {
            name.clone()
        };
        Self {
            name,
            prettyname,
            fd: -1,
            read_pos: 0,
            dev: 0,
            ino: 0,
            mode: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            errnum: 0,
            ignore: false,
            tailable: false,
            blocking: false,
            remote: false,
            n_unchanged_stats: 0,
            wd: -1,
            parent_wd: -1,
            basename_start: 0,
        }
    }

    fn record_open(&mut self, fd: i32, read_pos: i64, st: &FileStat, blocking: bool) {
        self.fd = fd;
        self.read_pos = read_pos;
        self.dev = st.dev;
        self.ino = st.ino;
        self.mode = st.mode;
        self.mtime_sec = st.mtime_sec;
        self.mtime_nsec = st.mtime_nsec;
        self.blocking = blocking;
        self.n_unchanged_stats = 0;
    }
}

struct OutputState {
    first_file: bool,
    stdout_broken: bool,
    print_headers: bool,
    locale: LocaleKind,
    capture: Option<Vec<u8>>,
}

impl OutputState {
    fn write_stdout(&mut self, data: &[u8], program_name: &[u8], sys: &mut dyn Sys) -> bool {
        if data.is_empty() {
            return true;
        }
        if let Some(ref mut cap) = self.capture {
            cap.extend_from_slice(data);
            return true;
        }
        self.write_raw_stdout(data, program_name, sys)
    }

    fn write_raw_stdout(&mut self, data: &[u8], program_name: &[u8], sys: &mut dyn Sys) -> bool {
        if data.is_empty() {
            return true;
        }
        if let Err(errno) = sys.write_stdout(data) {
            let mut m = Vec::from(&b"error writing "[..]);
            m.extend_from_slice(&quote_shell_escape_always(b"standard output", self.locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &m));
            self.stdout_broken = true;
            return false;
        }
        true
    }

    fn write_header(&mut self, prettyname: &[u8], program_name: &[u8], sys: &mut dyn Sys) -> bool {
        let mut hdr = Vec::new();
        if !self.first_file {
            hdr.push(b'\n');
        }
        hdr.extend_from_slice(b"==> ");
        hdr.extend_from_slice(&quote_shell_escape(prettyname, self.locale));
        hdr.extend_from_slice(b" <==\n");
        self.first_file = false;
        self.write_raw_stdout(&hdr, program_name, sys)
    }
}

fn reverse_lines(data: &[u8], delim: u8) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut spans = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == delim {
            spans.push((start, i + 1));
            start = i + 1;
        }
    }
    if start < data.len() {
        spans.push((start, data.len()));
    }
    let mut out = Vec::with_capacity(data.len());
    for &(s, e) in spans.iter().rev() {
        out.extend_from_slice(&data[s..e]);
    }
    out
}

#[inline]
fn read_tail_fd(fd: i32, buf: &mut [u8], sys: &mut dyn Sys) -> Result<usize, i32> {
    if fd == 0 {
        sys.read_stdin(buf)
    } else {
        sys.read_fd(fd, buf)
    }
}

fn dump_remainder(
    want_header: bool,
    prettyname: &[u8],
    fd: i32,
    limit: Option<u64>,
    single_buf: bool,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<u64, i32> {
    let mut header_pending = want_header;
    let mut n_read = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        let max_req = match limit {
            Some(lim) => {
                let rem = lim.saturating_sub(n_read);
                if rem == 0 {
                    break;
                }
                (rem as usize).min(buf.len())
            }
            None => buf.len(),
        };
        match read_tail_fd(fd, &mut buf[..max_req], sys) {
            Ok(0) => break,
            Ok(n) => {
                if header_pending {
                    if !out.write_header(prettyname, program_name, sys) {
                        return Err(5);
                    }
                    header_pending = false;
                }
                if !out.write_stdout(&buf[..n], program_name, sys) {
                    return Err(5);
                }
                n_read += n as u64;
                if single_buf {
                    break;
                }
            }
            Err(EAGAIN) => break,
            Err(e) => {
                let mut m = Vec::from(&b"error reading "[..]);
                m.extend_from_slice(&quote_shell_escape_always(prettyname, out.locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                return Err(e);
            }
        }
    }
    Ok(n_read)
}

fn pipe_bytes(
    prettyname: &[u8],
    fd: i32,
    n_bytes: u64,
    start_pos: i64,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<Option<i64>, i32> {
    let mut ring: Vec<u8> = Vec::new();
    let cap = (n_bytes as usize).min(4 * 1024 * 1024);
    let mut total_bytes = 0u64;
    let mut chunk = [0u8; 8192];
    loop {
        match read_tail_fd(fd, &mut chunk, sys) {
            Ok(0) => break,
            Ok(n) => {
                total_bytes += n as u64;
                if n_bytes == 0 {
                    continue;
                }
                if n_bytes as usize <= cap {
                    let keep = n_bytes as usize;
                    if n >= keep {
                        ring.clear();
                        ring.extend_from_slice(&chunk[n - keep..n]);
                    } else {
                        let excess = (ring.len() + n).saturating_sub(keep);
                        if excess > 0 {
                            ring.drain(..excess);
                        }
                        ring.extend_from_slice(&chunk[..n]);
                    }
                } else {
                    ring.extend_from_slice(&chunk[..n]);
                    if ring.len() > n_bytes as usize {
                        let excess = ring.len() - (n_bytes as usize);
                        ring.drain(..excess);
                    }
                }
            }
            Err(EAGAIN) => break,
            Err(e) => {
                let mut m = Vec::from(&b"error reading "[..]);
                m.extend_from_slice(&quote_shell_escape_always(prettyname, out.locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                return Err(e);
            }
        }
    }
    if !out.write_stdout(&ring, program_name, sys) {
        return Err(EAGAIN);
    }
    Ok(if start_pos >= 0 {
        Some(start_pos.saturating_add(total_bytes as i64))
    } else {
        None
    })
}

fn pipe_lines(
    prettyname: &[u8],
    fd: i32,
    n_lines: u64,
    delim: u8,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<Option<i64>, i32> {
    let mut line_starts: Vec<usize> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match read_tail_fd(fd, &mut chunk, sys) {
            Ok(0) => break,
            Ok(n) => {
                if n_lines == 0 {
                    continue;
                }
                let base = buf.len();
                buf.extend_from_slice(&chunk[..n]);
                for (i, &b) in chunk[..n].iter().enumerate() {
                    if b == delim {
                        line_starts.push(base + i + 1);
                    }
                }
                if line_starts.len() as u64 > n_lines + 1 {
                    let drop_lines = line_starts.len() - (n_lines as usize) - 1;
                    let cut = line_starts[drop_lines - 1];
                    if cut > 0 {
                        buf.drain(..cut);
                        for p in &mut line_starts {
                            *p -= cut;
                        }
                        line_starts.drain(..drop_lines);
                    }
                }
            }
            Err(EAGAIN) => break,
            Err(e) => {
                let mut m = Vec::from(&b"error reading "[..]);
                m.extend_from_slice(&quote_shell_escape_always(prettyname, out.locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                return Err(e);
            }
        }
    }
    if n_lines == 0 || buf.is_empty() {
        return Ok(None);
    }
    let lines_cnt = if buf.last() == Some(&delim) {
        line_starts.len()
    } else {
        line_starts.len() + 1
    };
    let start_off = if (lines_cnt as u64) <= n_lines {
        0
    } else {
        let skip = lines_cnt - (n_lines as usize);
        line_starts[skip - 1]
    };
    if !out.write_stdout(&buf[start_off..], program_name, sys) {
        return Err(EAGAIN);
    }
    Ok(None)
}

fn file_lines(
    prettyname: &[u8],
    fd: i32,
    n_lines: u64,
    delim: u8,
    start_pos: i64,
    end_pos: i64,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<Option<i64>, i32> {
    if n_lines == 0 {
        return Ok(Some(end_pos));
    }
    let mut pos = end_pos;
    let mut rem_lines = n_lines;
    let mut buf = [0u8; 8192];

    let mut read_len = ((pos - start_pos) % (buf.len() as i64)) as usize;
    if read_len == 0 && pos > start_pos {
        read_len = buf.len();
    }
    pos -= read_len as i64;
    sys.lseek_set(fd, pos)?;
    let n = sys.read_fd(fd, &mut buf[..read_len])?;
    let mut actual_n = n;
    if actual_n > 0 && buf[actual_n - 1] != delim {
        rem_lines -= 1;
    }

    loop {
        let mut scan = actual_n;
        while scan > 0 {
            if let Some(rel) = buf[..scan].iter().rposition(|&b| b == delim) {
                if rem_lines == 0 {
                    let after_nl = rel + 1;
                    if after_nl < actual_n && !out.write_stdout(&buf[after_nl..actual_n], program_name, sys) {
                        return Err(EAGAIN);
                    }
                    let tail_start = pos + actual_n as i64;
                    if tail_start < end_pos {
                        let _ = sys.lseek_set(fd, tail_start)?;
                        dump_remainder(
                            false,
                            prettyname,
                            fd,
                            Some((end_pos - tail_start) as u64),
                            false,
                            out,
                            program_name,
                            sys,
                        )?;
                    }
                    return Ok(Some(end_pos));
                }
                rem_lines -= 1;
                scan = rel;
            } else {
                break;
            }
        }
        if pos == start_pos {
            let _ = sys.lseek_set(fd, start_pos)?;
            dump_remainder(
                false,
                prettyname,
                fd,
                Some((end_pos - start_pos) as u64),
                false,
                out,
                program_name,
                sys,
            )?;
            return Ok(Some(end_pos));
        }
        let step = ((pos - start_pos) as usize).min(buf.len());
        pos -= step as i64;
        sys.lseek_set(fd, pos)?;
        actual_n = sys.read_fd(fd, &mut buf[..step])?;
    }
}

fn start_bytes(
    prettyname: &[u8],
    fd: i32,
    mut n_bytes: u64,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let mut buf = [0u8; 8192];
    while n_bytes > 0 {
        match read_tail_fd(fd, &mut buf, sys) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                if (n as u64) <= n_bytes {
                    n_bytes -= n as u64;
                } else {
                    if !out.write_stdout(&buf[n_bytes as usize..n], program_name, sys) {
                        return Err(EAGAIN);
                    }
                    return Ok(false);
                }
            }
            Err(e) => {
                let mut m = Vec::from(&b"error reading "[..]);
                m.extend_from_slice(&quote_shell_escape_always(prettyname, out.locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                return Err(e);
            }
        }
    }
    Ok(false)
}

fn start_lines(
    prettyname: &[u8],
    fd: i32,
    mut n_lines: u64,
    delim: u8,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    if n_lines == 0 {
        return Ok(false);
    }
    let mut buf = [0u8; 8192];
    loop {
        match read_tail_fd(fd, &mut buf, sys) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                let slice = &buf[..n];
                let mut p = 0usize;
                while let Some(rel) = slice[p..].iter().position(|&b| b == delim) {
                    p += rel + 1;
                    n_lines -= 1;
                    if n_lines == 0 {
                        if p < n && !out.write_stdout(&slice[p..n], program_name, sys) {
                            return Err(EAGAIN);
                        }
                        return Ok(false);
                    }
                }
            }
            Err(e) => {
                let mut m = Vec::from(&b"error reading "[..]);
                m.extend_from_slice(&quote_shell_escape_always(prettyname, out.locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                return Err(e);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn tail_bytes(
    prettyname: &[u8],
    fd: i32,
    st: &FileStat,
    n_bytes: u64,
    from_start: bool,
    presume_input_pipe: bool,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<Option<i64>, i32> {
    let mut current_pos = if presume_input_pipe {
        -1i64
    } else if from_start {
        sys.lseek_set(fd, (n_bytes as u64).min(i64::MAX as u64) as i64)
            .unwrap_or(-1)
    } else {
        sys.lseek_cur(fd).unwrap_or(-1)
    };

    if from_start {
        if current_pos < 0 {
            let eof = start_bytes(prettyname, fd, n_bytes, out, program_name, sys)?;
            if eof {
                return Ok(None);
            }
        }
        let nr = dump_remainder(false, prettyname, fd, None, false, out, program_name, sys)?;
        return Ok(if current_pos >= 0 {
            Some(current_pos.saturating_add(nr as i64))
        } else {
            None
        });
    }

    let initial_pos = current_pos;
    let mut end_pos = -1i64;
    if current_pos >= 0 {
        if is_reg(st.mode) {
            if st.size > st.blksize.max(0) {
                end_pos = st.size;
            }
        } else if let Ok(minus_n) = i64::try_from(n_bytes) {
            if let Ok(e_n_pos) = sys.lseek_whence(fd, -minus_n, 2) {
                current_pos = e_n_pos;
                end_pos = e_n_pos.saturating_add(minus_n);
            } else if let Ok(e_pos) = sys.lseek_end(fd) {
                current_pos = e_pos;
                end_pos = e_pos;
            }
        }
    }

    if end_pos < 0 {
        return pipe_bytes(prettyname, fd, n_bytes, current_pos, out, program_name, sys);
    }

    let want_pos = if initial_pos >= 0 && initial_pos < end_pos && (n_bytes as u128) < ((end_pos - initial_pos) as u128) {
        end_pos - (n_bytes as i64)
    } else if initial_pos >= 0 {
        initial_pos
    } else {
        0
    };
    if want_pos != current_pos {
        current_pos = sys.lseek_set(fd, want_pos)?;
    }

    let nr = dump_remainder(false, prettyname, fd, Some(n_bytes), false, out, program_name, sys)?;
    Ok(Some(current_pos.saturating_add(nr as i64)))
}

#[allow(clippy::too_many_arguments)]
fn tail_lines(
    prettyname: &[u8],
    fd: i32,
    st: &FileStat,
    n_lines: u64,
    from_start: bool,
    delim: u8,
    presume_input_pipe: bool,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<Option<i64>, i32> {
    if from_start {
        if n_lines >= i64::MAX as u64 {
            if let Ok(e) = sys.lseek_end(fd) {
                return Ok(Some(e));
            }
        }
        let eof = start_lines(prettyname, fd, n_lines, delim, out, program_name, sys)?;
        if !eof {
            dump_remainder(false, prettyname, fd, None, false, out, program_name, sys)?;
        }
        return Ok(None);
    }

    let start_pos = if !presume_input_pipe && is_reg(st.mode) {
        sys.lseek_cur(fd).unwrap_or(-1)
    } else {
        -1
    };
    let end_pos = if start_pos < 0 {
        -1
    } else {
        sys.lseek_end(fd).unwrap_or(-1)
    };
    if end_pos < 0 {
        return pipe_lines(prettyname, fd, n_lines, delim, out, program_name, sys);
    }
    if start_pos < end_pos {
        file_lines(prettyname, fd, n_lines, delim, start_pos, end_pos, out, program_name, sys)
    } else if start_pos != end_pos {
        let _ = sys.lseek_set(fd, start_pos)?;
        Ok(Some(start_pos))
    } else {
        Ok(Some(start_pos))
    }
}

fn check_fremote(fd: i32, f: &FileSpec, sys: &dyn Sys) -> bool {
    match sys.fstatfs_type(fd) {
        Ok(t) => !is_local_fs_type(t),
        Err(ENOSYS) => true,
        Err(_) => {
            let _ = f;
            true
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn recheck(
    f: &mut FileSpec,
    blocking: bool,
    follow_mode: FollowMode,
    reopen_inaccessible: bool,
    disable_inotify: bool,
    locale: LocaleKind,
    program_name: &[u8],
    sys: &mut dyn Sys,
) {
    let prev_errnum = f.errnum;
    let is_stdin = f.name == b"-";
    let (fd_res, new_fd_opened) = if is_stdin {
        (Ok(0), false)
    } else {
        (sys.open_tail_read(&f.name, !blocking), true)
    };

    let mut ok = false;
    let mut new_stats = FileStat::default();
    let mut fd_to_close = fd_res.ok().filter(|_| new_fd_opened);

    if !disable_inotify && matches!(sys.lstat_kind(&f.name), Ok(FileKind::Symlink)) {
        f.errnum = -1;
        f.ignore = true;
        let mut m = quote_shell_escape_always(&f.prettyname, locale);
        m.extend_from_slice(b" has been replaced with an untailable symbolic link");
        emit_stderr(sys, &format_error(program_name, None, &m));
    } else {
        match fd_res {
            Err(e) => {
                f.errnum = e;
                if f.tailable {
                    let mut m = quote_shell_escape_always(&f.prettyname, locale);
                    m.extend_from_slice(b" has become inaccessible");
                    emit_stderr(sys, &format_error(program_name, Some(e), &m));
                }
            }
            Ok(fd) => match sys.fstat_fd(fd) {
                Err(e) => {
                    f.errnum = e;
                    if prev_errnum != e {
                        emit_stderr(
                            sys,
                            &format_error(program_name, Some(e), &quote_shell_escape(&f.prettyname, locale)),
                        );
                    }
                }
                Ok(st) => {
                    new_stats = st;
                    if !is_tailable_mode(st.mode) {
                        f.errnum = -1;
                        f.ignore = !(reopen_inaccessible && follow_mode == FollowMode::Name);
                        if f.tailable || !(prev_errnum < 0 || prev_errnum == EISDIR) {
                            let mut m = quote_shell_escape_always(&f.prettyname, locale);
                            m.extend_from_slice(b" has been replaced with an untailable file");
                            if f.ignore {
                                m.extend_from_slice(b"; giving up on this name");
                            }
                            emit_stderr(sys, &format_error(program_name, None, &m));
                        }
                    } else {
                        f.remote = check_fremote(fd, f, sys);
                        if f.remote && !disable_inotify {
                            f.errnum = -1;
                            let mut m = quote_shell_escape_always(&f.prettyname, locale);
                            m.extend_from_slice(b" has been replaced with an untailable remote file");
                            emit_stderr(sys, &format_error(program_name, None, &m));
                            f.ignore = true;
                        } else {
                            ok = true;
                            f.errnum = 0;
                        }
                    }
                }
            },
        }
    }

    f.tailable = ok;
    let mut new_file = false;
    if !ok {
        if let Some(cfd) = fd_to_close.take() {
            let _ = sys.close_fd(cfd);
        }
        if f.fd > 0 {
            let _ = sys.close_fd(f.fd);
        }
        f.fd = -1;
    } else if prev_errnum != 0 && prev_errnum != ENOENT {
        new_file = true;
        let mut m = quote_shell_escape_always(&f.prettyname, locale);
        m.extend_from_slice(b" has become accessible");
        emit_stderr(sys, &format_error(program_name, None, &m));
    } else if f.fd < 0 {
        new_file = true;
        let mut m = quote_shell_escape_always(&f.prettyname, locale);
        m.extend_from_slice(b" has appeared;  following new file");
        emit_stderr(sys, &format_error(program_name, None, &m));
    } else if f.dev != new_stats.dev || f.ino != new_stats.ino {
        new_file = true;
        let mut m = quote_shell_escape_always(&f.prettyname, locale);
        m.extend_from_slice(b" has been replaced;  following new file");
        emit_stderr(sys, &format_error(program_name, None, &m));
        if f.fd > 0 {
            let _ = sys.close_fd(f.fd);
        }
    } else {
        if let Some(cfd) = fd_to_close.take() {
            let _ = sys.close_fd(cfd);
        }
    }

    if new_file {
        if let Ok(fd) = fd_res {
            let _ = fd_to_close.take();
            f.record_open(fd, 0, &new_stats, if is_stdin { false } else { blocking });
        }
    }
}

fn any_live_files(files: &[FileSpec], follow_mode: FollowMode, reopen_inaccessible: bool) -> bool {
    if reopen_inaccessible && follow_mode == FollowMode::Name {
        return true;
    }
    for f in files {
        if f.fd >= 0 || (!f.ignore && reopen_inaccessible) {
            return true;
        }
    }
    false
}

fn some_writers_exist(pids: &mut Vec<i32>, sys: &dyn Sys) -> bool {
    pids.retain(|&p| sys.process_exists(p));
    !pids.is_empty()
}

fn die_pipe(sys: &mut dyn Sys) -> i32 {
    let _ = sys.kill_signal(sys.getpid(), SIGPIPE);
    1
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn tail_forever_polling(
    files: &mut [FileSpec],
    follow_mode: FollowMode,
    reopen_inaccessible: bool,
    max_unchanged_stats: u64,
    sleep_interval: f64,
    pids: &mut Option<Vec<i32>>,
    monitor_output: bool,
    debug: bool,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> i32 {
    let mut last_idx = files.len() - 1;
    let mut debugged = false;
    let (sleep_sec, sleep_nsec) = secs_to_timespec(sleep_interval);

    loop {
        let blocking = pids.is_none()
            && follow_mode == FollowMode::Descriptor
            && files.len() == 1
            && files[0].fd >= 0
            && !is_reg(files[0].mode);

        if debug && !debugged {
            debugged = true;
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    if blocking { b"using blocking mode" } else { b"using polling mode" },
                ),
            );
        }

        let mut any_input = false;
        for i in 0..files.len() {
            if files[i].ignore {
                continue;
            }
            let fd = files[i].fd;
            if fd < 0 {
                recheck(
                    &mut files[i],
                    blocking,
                    follow_mode,
                    reopen_inaccessible,
                    true,
                    out.locale,
                    program_name,
                    sys,
                );
                continue;
            }

            if files[i].blocking != blocking {
                if !blocking {
                    if let Err(e) = sys.dd_set_fd_flags(fd, DD_O_NONBLOCK) {
                        if !(is_reg(files[i].mode) && e == EPERM) {
                            let mut m = quote_shell_escape(&files[i].prettyname, out.locale);
                            m.extend_from_slice(b": cannot change nonblocking mode");
                            emit_stderr(sys, &format_error(program_name, Some(e), &m));
                            return 1;
                        }
                    } else {
                        files[i].blocking = false;
                    }
                } else {
                    files[i].blocking = true;
                }
            }

            let mut read_unchanged = false;
            let mut cur_size = 0i64;
            if !files[i].blocking {
                let stats = match sys.fstat_fd(fd) {
                    Ok(s) => s,
                    Err(e) => {
                        files[i].fd = -1;
                        files[i].errnum = e;
                        emit_stderr(
                            sys,
                            &format_error(program_name, Some(e), &quote_shell_escape(&files[i].prettyname, out.locale)),
                        );
                        if fd > 0 {
                            let _ = sys.close_fd(fd);
                        }
                        continue;
                    }
                };
                cur_size = stats.size;
                if files[i].mode == stats.mode
                    && (!is_reg(stats.mode) || files[i].read_pos == stats.size)
                    && files[i].mtime_sec == stats.mtime_sec
                    && files[i].mtime_nsec == stats.mtime_nsec
                {
                    let unchanged = files[i].n_unchanged_stats;
                    files[i].n_unchanged_stats = unchanged.saturating_add(1);
                    if max_unchanged_stats <= unchanged && follow_mode == FollowMode::Name {
                        let cur_blocking = files[i].blocking;
                        recheck(
                            &mut files[i],
                            cur_blocking,
                            follow_mode,
                            reopen_inaccessible,
                            true,
                            out.locale,
                            program_name,
                            sys,
                        );
                        files[i].n_unchanged_stats = 0;
                    }
                    if fd != files[i].fd || is_reg(stats.mode) || files.len() > 1 {
                        continue;
                    }
                    read_unchanged = true;
                }

                files[i].mtime_sec = stats.mtime_sec;
                files[i].mtime_nsec = stats.mtime_nsec;
                files[i].mode = stats.mode;
                if !read_unchanged {
                    files[i].n_unchanged_stats = 0;
                }

                if is_reg(files[i].mode) && stats.size < files[i].read_pos {
                    let mut m = quote_shell_escape(&files[i].prettyname, out.locale);
                    m.extend_from_slice(b": file truncated");
                    emit_stderr(sys, &format_error(program_name, None, &m));
                    if let Ok(p) = sys.lseek_set(fd, 0) {
                        files[i].read_pos = p;
                    } else {
                        files[i].read_pos = 0;
                    }
                }

                if i != last_idx {
                    if out.print_headers {
                        if !out.write_header(&files[i].prettyname.clone(), program_name, sys) {
                            return 1;
                        }
                    }
                    last_idx = i;
                }
            }

            let limit = if files[i].blocking {
                None
            } else if is_reg(files[i].mode) && files[i].remote {
                Some((cur_size - files[i].read_pos).max(0) as u64)
            } else {
                None
            };
            let single_buf = files[i].blocking;
            let pname = files[i].prettyname.clone();
            let Ok(nr) = dump_remainder(false, &pname, fd, limit, single_buf, out, program_name, sys) else {
                return 1;
            };
            if nr > 0 {
                if is_reg(files[i].mode) {
                    files[i].read_pos = files[i].read_pos.saturating_add(nr as i64);
                }
                if read_unchanged {
                    files[i].n_unchanged_stats = 0;
                }
                any_input = true;
            }
        }

        if !any_live_files(files, follow_mode, reopen_inaccessible) {
            emit_stderr(sys, &format_error(program_name, None, b"no files remaining"));
            return 1;
        }

        if monitor_output {
            if let Ok((_, true)) = sys.poll_tail(None, true, 0) {
                return die_pipe(sys);
            }
        }

        if !any_input {
            if let Some(pid_list) = pids {
                if pid_list.is_empty() {
                    return 0;
                }
                if !some_writers_exist(pid_list, sys) {
                    continue;
                }
            }
            let _ = sys.nanosleep(sleep_sec, sleep_nsec);
        }
    }
}

fn dir_len(path: &[u8]) -> usize {
    let mut i = path.len();
    while i > 0 && path[i - 1] == b'/' {
        i -= 1;
    }
    match path[..i].iter().rposition(|&b| b == b'/') {
        Some(pos) => pos + 1,
        None => 0,
    }
}

fn basename_start(path: &[u8]) -> usize {
    match path.iter().rposition(|&b| b == b'/') {
        Some(pos) => pos + 1,
        None => 0,
    }
}

fn check_fspec_inotify(
    idx: usize,
    files: &mut [FileSpec],
    prev_idx: &mut usize,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    if files[idx].fd < 0 {
        return Ok(());
    }
    let fd = files[idx].fd;
    let stats = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(e) => {
            files[idx].errnum = e;
            if fd > 0 {
                let _ = sys.close_fd(fd);
            }
            files[idx].fd = -1;
            return Ok(());
        }
    };
    if is_reg(files[idx].mode) && stats.size < files[idx].read_pos {
        let mut m = quote_shell_escape(&files[idx].prettyname, out.locale);
        m.extend_from_slice(b": file truncated");
        emit_stderr(sys, &format_error(program_name, None, &m));
        files[idx].read_pos = sys.lseek_set(fd, 0).unwrap_or(0);
    } else if is_reg(files[idx].mode)
        && stats.size == files[idx].read_pos
        && files[idx].mtime_sec == stats.mtime_sec
        && files[idx].mtime_nsec == stats.mtime_nsec
    {
        return Ok(());
    } else {
        files[idx].mtime_sec = stats.mtime_sec;
        files[idx].mtime_nsec = stats.mtime_nsec;
    }

    let want_header = out.print_headers && (idx != *prev_idx);
    let pname = files[idx].prettyname.clone();
    let Ok(nr) = dump_remainder(want_header, &pname, fd, None, false, out, program_name, sys) else {
        return Err(1);
    };
    if nr > 0 {
        if is_reg(files[idx].mode) {
            files[idx].read_pos = files[idx].read_pos.saturating_add(nr as i64);
        }
        *prev_idx = idx;
    }
    Ok(())
}

enum InotifyReturn {
    Exit(i32),
    FallbackPolling,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn tail_forever_inotify(
    wd: i32,
    files: &mut [FileSpec],
    follow_mode: FollowMode,
    reopen_inaccessible: bool,
    sleep_interval: f64,
    pids: &mut Option<Vec<i32>>,
    monitor_output: bool,
    debug: bool,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> InotifyReturn {
    let mut wd_map: Vec<(i32, usize)> = Vec::new();
    let mut found_watchable_file = false;
    let mut tailed_but_unwatchable = false;
    let mut found_unwatchable_dir = false;
    let mut no_inotify_resources = false;

    let mut wd_mask = IN_MODIFY;
    if follow_mode == FollowMode::Name {
        wd_mask |= IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF;
    }

    for i in 0..files.len() {
        if files[i].ignore {
            continue;
        }
        files[i].wd = -1;
        if follow_mode == FollowMode::Name {
            let dlen = dir_len(&files[i].name);
            files[i].basename_start = basename_start(&files[i].name);
            let dir_slice = if dlen == 0 {
                b"."
            } else {
                &files[i].name[..dlen]
            };
            match sys.inotify_add_watch(
                wd,
                dir_slice,
                IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_ATTRIB | IN_DELETE_SELF,
            ) {
                Ok(pwd) => files[i].parent_wd = pwd,
                Err(e) => {
                    if e != ENOSPC {
                        let mut m = Vec::from(&b"cannot watch parent directory of "[..]);
                        m.extend_from_slice(&quote_shell_escape_always(&files[i].name, out.locale));
                        emit_stderr(sys, &format_error(program_name, Some(e), &m));
                    } else {
                        emit_stderr(sys, &format_error(program_name, None, b"inotify resources exhausted"));
                    }
                    found_unwatchable_dir = true;
                    break;
                }
            }
        }

        match sys.inotify_add_watch(wd, &files[i].name, wd_mask) {
            Ok(fwd) => {
                files[i].wd = fwd;
                wd_map.retain(|&(w, _)| w != fwd);
                wd_map.push((fwd, i));
                found_watchable_file = true;
            }
            Err(e) => {
                if files[i].fd >= 0 {
                    tailed_but_unwatchable = true;
                }
                if e == ENOSPC || e == ENOMEM {
                    no_inotify_resources = true;
                    emit_stderr(sys, &format_error(program_name, None, b"inotify resources exhausted"));
                    break;
                } else if e != files[i].errnum {
                    let mut m = Vec::from(&b"cannot watch "[..]);
                    m.extend_from_slice(&quote_shell_escape_always(&files[i].name, out.locale));
                    emit_stderr(sys, &format_error(program_name, Some(e), &m));
                }
            }
        }
    }

    if no_inotify_resources
        || found_unwatchable_dir
        || (follow_mode == FollowMode::Descriptor && tailed_but_unwatchable)
    {
        return InotifyReturn::FallbackPolling;
    }
    if follow_mode == FollowMode::Descriptor && !found_watchable_file {
        return InotifyReturn::Exit(1);
    }

    let mut prev_idx = files.len() - 1;
    for i in 0..files.len() {
        if files[i].ignore {
            continue;
        }
        if follow_mode == FollowMode::Name {
            recheck(
                &mut files[i],
                false,
                follow_mode,
                reopen_inaccessible,
                false,
                out.locale,
                program_name,
                sys,
            );
        } else if files[i].fd >= 0 {
            match sys.stat(&files[i].name, true) {
                Ok(st) if st.dev != files[i].dev || st.ino != files[i].ino => {
                    let mut m = quote_shell_escape_always(&files[i].prettyname, out.locale);
                    m.extend_from_slice(b" was replaced");
                    emit_stderr(sys, &format_error(program_name, None, &m));
                    return InotifyReturn::FallbackPolling;
                }
                _ => {}
            }
        }
        if check_fspec_inotify(i, files, &mut prev_idx, out, program_name, sys).is_err() {
            return InotifyReturn::Exit(1);
        }
    }

    if debug {
        emit_stderr(sys, &format_error(program_name, None, b"using notification mode"));
    }

    let mut pending_events: Vec<rustbox_sys::InotifyEvent> = Vec::new();
    let mut ev_idx = 0usize;

    loop {
        if follow_mode == FollowMode::Name && !reopen_inaccessible && wd_map.is_empty() {
            emit_stderr(sys, &format_error(program_name, None, b"no files remaining"));
            return InotifyReturn::Exit(1);
        }

        if ev_idx >= pending_events.len() {
            pending_events.clear();
            ev_idx = 0;
            loop {
                let mut delay_ms = -1i32;
                if let Some(pid_list) = pids {
                    if pid_list.is_empty() {
                        return InotifyReturn::Exit(0);
                    }
                    if !some_writers_exist(pid_list, sys) || sleep_interval <= 0.0 {
                        delay_ms = 0;
                    } else {
                        let ms = sleep_interval * 1000.0;
                        if ms < (i32::MAX as f64) {
                            let mut d = ms as i32;
                            if (d as f64) < ms {
                                d += 1;
                            }
                            delay_ms = d;
                        }
                    }
                }
                match sys.poll_tail(Some(wd), monitor_output, delay_ms) {
                    Ok((_, true)) => return InotifyReturn::Exit(die_pipe(sys)),
                    Ok((true, false)) => break,
                    Ok((false, false)) => continue,
                    Err(e) => {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                Some(e),
                                b"error waiting for inotify and output events",
                            ),
                        );
                        return InotifyReturn::Exit(1);
                    }
                }
            }

            match sys.inotify_read_events(wd) {
                Ok(evs) => pending_events = evs,
                Err(e) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(e), b"error reading inotify event"),
                    );
                    return InotifyReturn::Exit(1);
                }
            }
            if pending_events.is_empty() {
                continue;
            }
        }

        let ev = pending_events[ev_idx].clone();
        ev_idx += 1;

        if (ev.mask & IN_Q_OVERFLOW) != 0 {
            emit_stderr(sys, &format_error(program_name, None, b"inotify resources exhausted"));
            return InotifyReturn::FallbackPolling;
        }

        if (ev.mask & IN_DELETE_SELF) != 0 && ev.name.is_empty() {
            if files.iter().any(|f| f.parent_wd == ev.wd) {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"directory containing watched file was removed"),
                );
                return InotifyReturn::FallbackPolling;
            }
        }

        let target_idx = if !ev.name.is_empty() {
            let mut found = None;
            for j in 0..files.len() {
                if files[j].parent_wd == ev.wd && ev.name == files[j].name[files[j].basename_start..] {
                    found = Some(j);
                    break;
                }
            }
            let Some(j) = found else {
                continue;
            };
            let deleting = (ev.mask & IN_DELETE) != 0;
            let new_wd = if !deleting {
                match sys.inotify_add_watch(wd, &files[j].name, wd_mask) {
                    Ok(nw) => Some(nw),
                    Err(e) => {
                        if e == ENOSPC || e == ENOMEM {
                            emit_stderr(sys, &format_error(program_name, None, b"inotify resources exhausted"));
                            return InotifyReturn::FallbackPolling;
                        }
                        let mut m = Vec::from(&b"cannot watch "[..]);
                        m.extend_from_slice(&quote_shell_escape_always(&files[j].name, out.locale));
                        emit_stderr(sys, &format_error(program_name, Some(e), &m));
                        None
                    }
                }
            } else {
                None
            };

            let new_watch = !deleting && new_wd.is_some_and(|nw| files[j].wd < 0 || nw != files[j].wd);
            if new_watch {
                if files[j].wd >= 0 {
                    let old = files[j].wd;
                    let _ = sys.inotify_rm_watch(wd, old);
                    wd_map.retain(|&(w, _)| w != old);
                }
                if let Some(nw) = new_wd {
                    files[j].wd = nw;
                    let old_owners: Vec<usize> = wd_map
                        .iter()
                        .filter_map(|&(w, owner)| if w == nw && owner != j { Some(owner) } else { None })
                        .collect();
                    wd_map.retain(|&(w, _)| w != nw);
                    for prev_i in old_owners {
                        if follow_mode == FollowMode::Name {
                            recheck(
                                &mut files[prev_i],
                                false,
                                follow_mode,
                                reopen_inaccessible,
                                false,
                                out.locale,
                                program_name,
                                sys,
                            );
                        }
                        files[prev_i].wd = -1;
                        if files[prev_i].fd > 0 {
                            let _ = sys.close_fd(files[prev_i].fd);
                        }
                        files[prev_i].fd = -1;
                    }
                    wd_map.push((nw, j));
                }
            }
            if follow_mode == FollowMode::Name {
                recheck(
                    &mut files[j],
                    false,
                    follow_mode,
                    reopen_inaccessible,
                    false,
                    out.locale,
                    program_name,
                    sys,
                );
            }
            Some(j)
        } else {
            wd_map.iter().find_map(|&(w, idx)| if w == ev.wd { Some(idx) } else { None })
        };

        let Some(idx) = target_idx else {
            continue;
        };

        if (ev.mask & (IN_ATTRIB | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF)) != 0 {
            if (ev.mask & IN_DELETE_SELF) != 0
                || (!reopen_inaccessible && (ev.mask & IN_MOVE_SELF) != 0)
            {
                if files[idx].wd >= 0 {
                    let _ = sys.inotify_rm_watch(wd, files[idx].wd);
                }
                wd_map.retain(|&(_, owner)| owner != idx);
            }
            recheck(
                &mut files[idx],
                false,
                follow_mode,
                reopen_inaccessible,
                false,
                out.locale,
                program_name,
                sys,
            );
            continue;
        }

        if check_fspec_inotify(idx, files, &mut prev_idx, out, program_name, sys).is_err() {
            return InotifyReturn::Exit(1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn tail_file(
    f: &mut FileSpec,
    n_files: usize,
    n_units: u64,
    from_start: bool,
    count_lines: bool,
    reverse: bool,
    delim: u8,
    forever: bool,
    follow_mode: FollowMode,
    reopen_inaccessible: bool,
    has_pids: bool,
    presume_input_pipe: bool,
    out: &mut OutputState,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> bool {
    let nonblocking = forever && (has_pids || n_files > 1);
    let is_stdin = f.name == b"-";
    let fd_res = if is_stdin {
        Ok(0)
    } else {
        sys.open_tail_read(&f.name, nonblocking)
    };

    f.tailable = false;
    let Ok(fd) = fd_res else {
        let e = fd_res.err().unwrap_or(ENOENT);
        if forever {
            f.fd = -1;
            f.errnum = e;
            f.ignore = !reopen_inaccessible;
            f.dev = 0;
            f.ino = 0;
        }
        let mut m = Vec::from(&b"cannot open "[..]);
        m.extend_from_slice(&quote_shell_escape_always(&f.prettyname, out.locale));
        m.extend_from_slice(b" for reading");
        emit_stderr(sys, &format_error(program_name, Some(e), &m));
        return false;
    };

    if out.print_headers {
        let pname = f.prettyname.clone();
        if !out.write_header(&pname, program_name, sys) {
            if !is_stdin {
                let _ = sys.close_fd(fd);
            }
            return false;
        }
    }

    let stats = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(e) if is_stdin && !forever => {
            // Allow MockSys / non-fstat stdin pipes in non-follow mode; real closed stdin still fails on read.
            let _ = e;
            FileStat {
                mode: S_IFIFO | 0o600,
                ..Default::default()
            }
        }
        Err(e) => {
            f.errnum = e;
            let mut m = Vec::from(&b"cannot fstat "[..]);
            m.extend_from_slice(&quote_shell_escape_always(&f.prettyname, out.locale));
            emit_stderr(sys, &format_error(program_name, Some(e), &m));
            if forever {
                f.ignore = !reopen_inaccessible;
                if !is_stdin {
                    let _ = sys.close_fd(fd);
                }
                f.fd = -1;
            } else if !is_stdin {
                let _ = sys.close_fd(fd);
            }
            return false;
        }
    };

    if reverse && !forever {
        out.capture = Some(Vec::new());
    }
    let read_res = if count_lines {
        tail_lines(
            &f.prettyname,
            fd,
            &stats,
            n_units,
            from_start,
            delim,
            presume_input_pipe,
            out,
            program_name,
            sys,
        )
    } else {
        tail_bytes(
            &f.prettyname,
            fd,
            &stats,
            n_units,
            from_start,
            presume_input_pipe,
            out,
            program_name,
            sys,
        )
    };
    if let Some(captured) = out.capture.take() {
        let rev = reverse_lines(&captured, delim);
        if !out.write_raw_stdout(&rev, program_name, sys) {
            if !is_stdin {
                let _ = sys.close_fd(fd);
            }
            return false;
        }
    }

    let mut ok = read_res.is_ok();
    f.errnum = read_res.err().unwrap_or(0);
    let read_pos = read_res.ok().flatten();

    if is_tailable_mode(stats.mode) {
        f.tailable = true;
    } else if forever {
        ok = false;
        f.errnum = -1;
        let mut m = quote_shell_escape(&f.prettyname, out.locale);
        m.extend_from_slice(b": cannot follow end of this type of file");
        if !reopen_inaccessible {
            m.extend_from_slice(b"; giving up on this name");
        }
        emit_stderr(sys, &format_error(program_name, None, &m));
    }

    if forever {
        if !ok {
            f.ignore = !reopen_inaccessible;
            if !is_stdin {
                let _ = sys.close_fd(fd);
            }
            f.fd = -1;
        } else {
            let rp = match read_pos {
                Some(p) => p,
                None => sys.lseek_cur(fd).unwrap_or(0),
            };
            let blocking = if is_stdin { false } else { !nonblocking };
            f.remote = check_fremote(fd, f, sys);
            f.record_open(fd, rp, &stats, blocking);
        }
    } else if !is_stdin {
        let _ = sys.close_fd(fd);
    }

    let _ = follow_mode;
    ok
}

#[allow(clippy::too_many_lines)]
pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);

    let mut count_lines = true;
    let mut from_start = false;
    let mut n_units: u64 = 10;
    let mut explicit_units = false;
    let mut forever = false;
    let mut reverse = false;
    let mut opt_slice = args;

    if let Some(obs) = parse_obsolete_option(args, sys) {
        n_units = obs.n_units;
        explicit_units = true;
        from_start = obs.from_start;
        count_lines = obs.count_lines;
        forever = obs.forever;
        opt_slice = &args[1..];
    }

    let parsed = match parse_getopt_long(
        program_name,
        opt_slice,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut follow_mode = if forever {
        FollowMode::Descriptor
    } else {
        FollowMode::None
    };
    let mut header_mode = HeaderMode::Multiple;
    let mut zero_term = false;
    let mut reopen_inaccessible = false;
    let mut sleep_interval = 1.0f64;
    let mut max_unchanged_stats = 5u64;
    let mut pids: Vec<i32> = Vec::new();
    let mut disable_inotify = false;
    let mut presume_input_pipe = false;
    let mut debug = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if let Err(errno) = sys.write_fd(1, &text) {
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"write error"));
                    1
                } else {
                    0
                };
            }
            OptEvent::Version => {
                let text = format_version(
                    "tail",
                    &["Paul Rubin", "David MacKenzie", "Ian Lance Taylor", "Jim Meyering"],
                );
                return if let Err(errno) = sys.write_fd(1, &text) {
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"write error"));
                    1
                } else {
                    0
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'c' as i32 || x == b'n' as i32 => {
                    count_lines = x == b'n' as i32;
                    let raw = arg.unwrap_or_default();
                    match parse_tail_count(raw) {
                        Ok((v, fs, _)) => {
                            n_units = v;
                            from_start = fs;
                            explicit_units = true;
                        }
                        Err(bad_rest) => {
                            let label = if count_lines {
                                b"invalid number of lines: "
                            } else {
                                b"invalid number of bytes: "
                            };
                            let mut msg = Vec::from(&label[..]);
                            msg.extend_from_slice(&quote_locale(bad_rest, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                x if x == b'f' as i32 => {
                    forever = true;
                    if let Some(a) = arg {
                        match argmatch(a, &FOLLOW_ENTRIES) {
                            Ok(m) => follow_mode = m,
                            Err(e) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(program_name, b"--follow", a, &FOLLOW_ENTRIES, e, locale),
                                );
                                return 1;
                            }
                        }
                    } else {
                        follow_mode = FollowMode::Descriptor;
                    }
                }
                x if x == b'F' as i32 => {
                    forever = true;
                    follow_mode = FollowMode::Name;
                    reopen_inaccessible = true;
                }
                RETRY_VAL => reopen_inaccessible = true,
                MAX_UNCHANGED_VAL => {
                    let raw = arg.unwrap_or_default();
                    let Ok((v, false, _)) = parse_tail_count(raw) else {
                        let mut m = Vec::from(&b"invalid maximum number of unchanged stats between opens: "[..]);
                        m.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &m));
                        return 1;
                    };
                    max_unchanged_stats = v;
                }
                PID_VAL => {
                    let raw = arg.unwrap_or_default();
                    let parsed_pid = if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
                        None
                    } else {
                        core::str::from_utf8(raw).ok().and_then(|s| s.parse::<i32>().ok())
                    };
                    let Some(pid) = parsed_pid else {
                        let mut m = Vec::from(&b"invalid PID: "[..]);
                        m.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &m));
                        return 1;
                    };
                    pids.push(pid);
                }
                DEBUG_VAL => debug = true,
                DISABLE_INOTIFY_VAL => disable_inotify = true,
                PRESUME_INPUT_PIPE_VAL => presume_input_pipe = true,
                x if x == b'q' as i32 => header_mode = HeaderMode::Never,
                x if x == b'v' as i32 => header_mode = HeaderMode::Always,
                x if x == b'r' as i32 => reverse = true,
                x if x == b'z' as i32 => zero_term = true,
                x if x == b's' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(iv) = parse_sleep_interval(raw) else {
                        let mut m = Vec::from(&b"invalid number of seconds: "[..]);
                        m.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &m));
                        return 1;
                    };
                    sleep_interval = iv;
                }
                x if (b'0' as i32..=b'9' as i32).contains(&x) => {
                    let msg = format!("option used in invalid context -- {}", (x as u8) as char);
                    emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                    return 1;
                }
                _ => {}
            },
        }
    }

    if reopen_inaccessible {
        if !forever {
            reopen_inaccessible = false;
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"warning: --retry ignored; --retry is useful only when following",
                ),
            );
        } else if follow_mode == FollowMode::Descriptor {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"warning: --retry only effective for the initial open",
                ),
            );
        }
    }

    let mut opt_pids = if pids.is_empty() {
        None
    } else if !forever {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"warning: PID ignored; --pid=PID is useful only when following",
            ),
        );
        None
    } else {
        Some(pids)
    };

    if from_start && n_units > 0 && n_units < u64::MAX {
        n_units -= 1;
    }

    let file_args: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-"]
    } else {
        parsed.operands.clone()
    };

    let found_hyphen = file_args.contains(&&b"-"[..]);
    if found_hyphen && follow_mode == FollowMode::Name {
        let mut m = Vec::from(&b"cannot follow "[..]);
        m.extend_from_slice(&quote_shell_escape_always(b"-", locale));
        m.extend_from_slice(b" by name");
        emit_stderr(sys, &format_error(program_name, None, &m));
        return 1;
    }

    if forever && found_hyphen {
        let blocking_stdin = opt_pids.is_none()
            && follow_mode == FollowMode::Descriptor
            && file_args.len() == 1
            && sys.fstat_fd(0).is_ok_and(|st| !is_reg(st.mode));
        if !blocking_stdin && sys.is_tty(0) {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"warning: following standard input indefinitely is ineffective",
                ),
            );
        }
    }

    if !forever && ((from_start && n_units == u64::MAX) || (!from_start && n_units == 0)) {
        return 0;
    }

    if reverse && !explicit_units && !forever {
        n_units = u64::MAX;
        count_lines = true;
        from_start = false;
    }

    let delim = if zero_term { 0u8 } else { b'\n' };
    let mut files: Vec<FileSpec> = file_args.into_iter().map(|s| FileSpec::new(s.to_vec())).collect();
    let print_headers = header_mode == HeaderMode::Always
        || (header_mode == HeaderMode::Multiple && files.len() > 1);
    let mut out = OutputState {
        first_file: true,
        stdout_broken: false,
        print_headers,
        locale,
        capture: None,
    };

    let mut ok = true;
    let has_pids = opt_pids.is_some();
    let n_files = files.len();
    for f in &mut files {
        ok &= tail_file(
            f,
            n_files,
            n_units,
            from_start,
            count_lines,
            reverse,
            delim,
            forever,
            follow_mode,
            reopen_inaccessible,
            has_pids,
            presume_input_pipe,
            &mut out,
            program_name,
            sys,
        );
        if out.stdout_broken {
            return 1;
        }
    }

    if forever {
        let mut some_viable = false;
        for f in &mut files {
            if f.name == b"-" && !f.ignore && f.fd >= 0 && is_fifo(f.mode) {
                f.fd = -1;
                f.errnum = -1;
                f.ignore = true;
            } else {
                some_viable = true;
            }
        }
        if some_viable {
            let monitor_output = match sys.fstat_fd(1) {
                Ok(s) => is_fifo(s.mode),
                Err(e) => {
                    if let Ok((_, true)) = sys.poll_tail(None, true, 0) {
                        emit_stderr(sys, &format_error(program_name, Some(e), b"standard output"));
                        return 1;
                    }
                    false
                }
            };

            let tailable_stdin = files.iter().any(|f| !f.ignore && f.name == b"-");
            let any_remote = files.iter().any(|f| f.fd >= 0 && f.remote);
            let any_non_remote = files.iter().any(|f| f.fd >= 0 && !f.remote);
            let any_symlinks = files
                .iter()
                .any(|f| matches!(sys.lstat_kind(&f.name), Ok(FileKind::Symlink)));
            let any_non_reg_fifo = files
                .iter()
                .any(|f| f.fd >= 0 && !is_reg(f.mode) && !is_fifo(f.mode));

            if disable_inotify
                || tailable_stdin
                || any_remote
                || !any_non_remote
                || any_symlinks
                || any_non_reg_fifo
                || (!ok && follow_mode == FollowMode::Descriptor)
            {
                disable_inotify = true;
            }

            if !disable_inotify {
                match sys.inotify_init() {
                    Ok(wd) => {
                        let res = tail_forever_inotify(
                            wd,
                            &mut files,
                            follow_mode,
                            reopen_inaccessible,
                            sleep_interval,
                            &mut opt_pids,
                            monitor_output,
                            debug,
                            &mut out,
                            program_name,
                            sys,
                        );
                        let _ = sys.close_fd(wd);
                        match res {
                            InotifyReturn::Exit(code) => return code,
                            InotifyReturn::FallbackPolling => {
                                emit_stderr(
                                    sys,
                                    &format_error(
                                        program_name,
                                        None,
                                        b"inotify cannot be used, reverting to polling",
                                    ),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                Some(e),
                                b"inotify cannot be used, reverting to polling",
                            ),
                        );
                    }
                }
            }

            let rc = tail_forever_polling(
                &mut files,
                follow_mode,
                reopen_inaccessible,
                max_unchanged_stats,
                sleep_interval,
                &mut opt_pids,
                monitor_output,
                debug,
                &mut out,
                program_name,
                sys,
            );
            return rc;
        }
    }

    if ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn tail_reverse_posix_and_follow_pid_exit() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/t.txt".to_vec(), b"one\ntwo\nthree\n".to_vec());
        assert_eq!(run(b"tail", &[b"-r", b"/tmp/t.txt"], &mut sys), 0);
        assert_eq!(sys.stdout, b"three\ntwo\none\n");

        let mut sys2 = MockSys::default();
        sys2.files.insert(b"/tmp/t.txt".to_vec(), b"one\ntwo\nthree\n".to_vec());
        assert_eq!(run(b"tail", &[b"-r", b"-n", b"2", b"/tmp/t.txt"], &mut sys2), 0);
        assert_eq!(sys2.stdout, b"three\ntwo\n");

        let mut sys3 = MockSys::default();
        sys3.live_pids = Some(Vec::new());
        sys3.files.insert(b"/tmp/t.txt".to_vec(), b"a\nb\n".to_vec());
        assert_eq!(
            run(b"tail", &[b"-f", b"-s", b"0.01", b"--pid=999999", b"--debug", b"/tmp/t.txt"], &mut sys3),
            0
        );
        assert_eq!(sys3.stdout, b"a\nb\n");

        let mut sys4 = MockSys::default();
        assert_eq!(run(b"tail", &[b"--follow=bogus"], &mut sys4), 1);
    }
}
