// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::size::{SizeError, parse_unsigned_with_suffix};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const PRESUME_INPUT_PIPE_VAL: i32 = 256;
const DEFAULT_NUMBER: u64 = 10;

const SPECS: [OptSpec<'static>; 16] = [
    OptSpec { long: "bytes", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "lines", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "-presume-input-pipe", short: None, arg_kind: OptArgKind::None, val: PRESUME_INPUT_PIPE_VAL },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'q' as i32 },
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
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderMode {
    MultipleFiles,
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
            "Print the first 10 lines of each FILE to standard output.\n",
            "With more than one FILE, precede each with a header giving the file name.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -c, --bytes=[-]NUM\n",
            "         print the first NUM bytes of each file;\n",
            "         with the leading '-', print all but the last NUM bytes of each file\n",
            "  -n, --lines=[-]NUM\n",
            "         print the first NUM lines instead of the first 10;\n",
            "         with the leading '-', print all but the last NUM lines of each file\n",
            "  -q, --quiet, --silent\n",
            "         never print headers giving file names\n",
            "  -v, --verbose\n",
            "         always print headers giving file names\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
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
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "head");
    out
}

fn parse_head_num(
    program_name: &[u8],
    raw: &[u8],
    count_lines: bool,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<u64, i32> {
    match parse_unsigned_with_suffix(raw, b"bkKmMGTPEZYRQ", true) {
        Ok(v) => Ok(u64::try_from(v).unwrap_or(u64::MAX)),
        Err(SizeError::Overflow) => Ok(u64::MAX),
        Err(SizeError::Invalid) => {
            let label = if count_lines {
                b"invalid number of lines: ".as_slice()
            } else {
                b"invalid number of bytes: ".as_slice()
            };
            let mut msg = Vec::from(label);
            msg.extend_from_slice(&quote_locale(raw, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            Err(1)
        }
    }
}

fn head_write_stdout(
    sys: &mut dyn Sys,
    program_name: &[u8],
    locale: LocaleKind,
    data: &[u8],
) -> Result<(), i32> {
    if let Err(errno) = sys.write_stdout(data) {
        let mut msg = Vec::from(&b"error writing "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(b"standard output", locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return Err(1);
    }
    Ok(())
}

fn head_read_chunk(fd: i32, buf: &mut [u8], sys: &mut dyn Sys) -> Result<usize, i32> {
    if fd == 0 {
        sys.read_stdin(buf)
    } else {
        sys.read_fd(fd, buf)
    }
}

fn head_copy_rest(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let mut buf = [0u8; 8192];
    loop {
        let n_read = match head_read_chunk(fd, &mut buf, sys) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let mut msg = Vec::from(&b"error reading "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return Ok(false);
            }
        };
        head_write_stdout(sys, program_name, locale, &buf[..n_read])?;
    }
    Ok(true)
}

fn head_bytes(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    n_bytes: u64,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let mut rem = n_bytes;
    let mut buf = [0u8; 8192];
    while rem > 0 {
        let want = usize::try_from(rem).unwrap_or(buf.len()).min(buf.len());
        let n_read = match head_read_chunk(fd, &mut buf[..want], sys) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let mut msg = Vec::from(&b"error reading "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return Ok(false);
            }
        };
        rem -= n_read as u64;
        head_write_stdout(sys, program_name, locale, &buf[..n_read])?;
    }
    Ok(true)
}

fn head_lines(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    mut lines_left: u64,
    delim: u8,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let mut buf = [0u8; 8192];
    while lines_left > 0 {
        let n_read = match head_read_chunk(fd, &mut buf, sys) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let mut msg = Vec::from(&b"error reading "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return Ok(false);
            }
        };
        let mut to_write = 0usize;
        while to_write < n_read {
            let b = buf[to_write];
            to_write += 1;
            if b == delim {
                lines_left -= 1;
                if lines_left == 0 {
                    let past = (n_read - to_write) as i64;
                    if past > 0 {
                        if let Ok(cur) = sys.lseek_cur(fd) {
                            let _ = sys.lseek_set(fd, cur - past);
                        }
                    }
                    break;
                }
            }
        }
        head_write_stdout(sys, program_name, locale, &buf[..to_write])?;
    }
    Ok(true)
}

fn elide_tail_bytes(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    n_elide: u64,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    if n_elide == 0 {
        return head_copy_rest(fd, pretty, program_name, locale, sys);
    }
    if let (Ok(st), Ok(start_pos)) = (sys.fstat_fd(fd), sys.lseek_cur(fd)) {
        if (st.mode & 0o170000) == 0o100000 && start_pos >= 0 && st.size > st.blksize.max(512) {
            if st.size <= start_pos {
                return Ok(true);
            }
            let avail = (st.size - start_pos) as u64;
            let keep = avail.saturating_sub(n_elide);
            if keep == 0 {
                let _ = sys.lseek_set(fd, st.size);
                return Ok(true);
            }
            return head_bytes(fd, pretty, program_name, locale, keep, sys);
        }
    }

    // Streaming bounded holdback buffer for pipes and small/pseudo files.
    let keep_tail = usize::try_from(n_elide).unwrap_or(usize::MAX);
    let mut ring: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n_read = match head_read_chunk(fd, &mut buf, sys) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let mut msg = Vec::from(&b"error reading "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return Ok(false);
            }
        };
        ring.extend_from_slice(&buf[..n_read]);
        if ring.len() > keep_tail {
            let emit_len = ring.len() - keep_tail;
            head_write_stdout(sys, program_name, locale, &ring[..emit_len])?;
            ring.drain(..emit_len);
        }
    }
    Ok(true)
}

fn elide_tail_lines(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    n_elide: u64,
    delim: u8,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    if n_elide == 0 {
        return head_copy_rest(fd, pretty, program_name, locale, sys);
    }

    if let (Ok(st), Ok(start_pos)) = (sys.fstat_fd(fd), sys.lseek_cur(fd)) {
        if (st.mode & 0o170000) == 0o100000 && start_pos >= 0 && st.size > st.blksize.max(512) {
            if st.size <= start_pos {
                return Ok(true);
            }
            // Seek backward from EOF in 8 KiB blocks matching GNU `elide_tail_lines_seekable`.
            const BLK: i64 = 8192;
            let mut pos = st.size;
            let mut n = (pos - start_pos) % BLK;
            if n == 0 {
                n = BLK;
            }
            pos -= n;
            let mut lines_left = n_elide;
            let mut found_end: Option<i64> = None;
            let mut all_eol = true;
            let mut buf = [0u8; 8192];

            loop {
                if let Err(e) = sys.lseek_set(fd, pos) {
                    let mut msg = Vec::from(&b"cannot lseek "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                    emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                    return Ok(false);
                }
                let nr = match sys.read_fd(fd, &mut buf[..(n as usize)]) {
                    Ok(v) => v,
                    Err(e) => {
                        let mut msg = Vec::from(&b"error reading "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                        emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                        return Ok(false);
                    }
                };
                if nr == 0 {
                    break;
                }
                let mut check = nr;
                if all_eol {
                    all_eol = false;
                    if buf[nr - 1] != delim {
                        lines_left = lines_left.saturating_sub(1);
                    }
                }
                // Walk backwards counting `delim`.
                let mut cur_n = check;
                while cur_n > 0 {
                    if let Some(rel) = buf[..cur_n].iter().rposition(|&b| b == delim) {
                        if lines_left == 0 {
                            found_end = Some(pos + rel as i64 + 1);
                            break;
                        }
                        lines_left -= 1;
                        cur_n = rel;
                    } else {
                        break;
                    }
                }
                let _ = &mut check;
                if found_end.is_some() || pos == start_pos {
                    break;
                }
                n = BLK.min(pos - start_pos);
                pos -= n;
            }

            if let Some(desired_end) = found_end {
                if desired_end > start_pos {
                    let _ = sys.lseek_set(fd, start_pos);
                    let res = head_bytes(
                        fd,
                        pretty,
                        program_name,
                        locale,
                        (desired_end - start_pos) as u64,
                        sys,
                    )?;
                    let _ = sys.lseek_set(fd, desired_end);
                    return Ok(res);
                }
            } else {
                let _ = sys.lseek_set(fd, st.size);
            }
            return Ok(true);
        }
    }

    // Pipe / small-file path: stream keeping only at most `n_elide` trailing lines,
    // and rewind seekable fds so caller sees the exact end position (`head-pos.sh`).
    let start_pos = sys.lseek_cur(fd).ok();
    let keep_lines = usize::try_from(n_elide).unwrap_or(usize::MAX);
    let mut lines: alloc::collections::VecDeque<Vec<u8>> = alloc::collections::VecDeque::new();
    let mut current = Vec::new();
    let mut bytes_written: usize = 0;
    let mut buf = [0u8; 8192];
    loop {
        let n_read = match head_read_chunk(fd, &mut buf, sys) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let mut msg = Vec::from(&b"error reading "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return Ok(false);
            }
        };
        for &b in &buf[..n_read] {
            current.push(b);
            if b == delim {
                lines.push_back(core::mem::take(&mut current));
                if lines.len() > keep_lines {
                    if let Some(front) = lines.pop_front() {
                        bytes_written += front.len();
                        head_write_stdout(sys, program_name, locale, &front)?;
                    }
                }
            }
        }
    }
    if !current.is_empty() {
        lines.push_back(current);
        if lines.len() > keep_lines {
            if let Some(front) = lines.pop_front() {
                bytes_written += front.len();
                head_write_stdout(sys, program_name, locale, &front)?;
            }
        }
    }
    if let Some(sp) = start_pos {
        if sp >= 0 {
            let _ = sys.lseek_set(fd, sp + bytes_written as i64);
        }
    }
    Ok(true)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let mut header_mode = HeaderMode::MultipleFiles;
    let mut count_lines = true;
    let mut elide_from_end = false;
    let mut n_units = DEFAULT_NUMBER;
    let mut delim = b'\n';
    let mut _presume_pipe = false;

    let mut work_args: Vec<&[u8]> = args.to_vec();
    let mut obsolete_raw: Option<Vec<u8>> = None;
    if !work_args.is_empty() && work_args[0].len() >= 2 && work_args[0][0] == b'-' && work_args[0][1].is_ascii_digit() {
        let a = work_args[0];
        let mut i = 1;
        while i < a.len() && a[i].is_ascii_digit() {
            i += 1;
        }
        let mut digits = a[1..i].to_vec();
        let mut mult: Option<u8> = None;
        for &ch in &a[i..] {
            match ch {
                b'c' => {
                    count_lines = false;
                    mult = None;
                }
                b'b' | b'k' | b'm' => {
                    count_lines = false;
                    mult = Some(ch);
                }
                b'l' => count_lines = true,
                b'q' => header_mode = HeaderMode::Never,
                b'v' => header_mode = HeaderMode::Always,
                b'z' => delim = 0,
                other => {
                    let msg = alloc::format!("invalid trailing option -- {}", other as char);
                    let mut full = format_error(program_name, None, msg.as_bytes());
                    append_try_help(&mut full, program_name);
                    emit_stderr(sys, &full);
                    return 1;
                }
            }
        }
        if let Some(m) = mult {
            digits.push(m);
        }
        obsolete_raw = Some(digits);
        work_args.remove(0);
    }

    if let Some(raw) = obsolete_raw {
        match parse_head_num(program_name, &raw, count_lines, locale, sys) {
            Ok(v) => n_units = v,
            Err(code) => return code,
        }
    }

    let mut specs_vec = vec![
        OptSpec { long: "bytes", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "lines", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "-presume-input-pipe", short: None, arg_kind: OptArgKind::None, val: PRESUME_INPUT_PIPE_VAL },
        OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    ];
    for d in b'0'..=b'9' {
        specs_vec.push(OptSpec { long: "", short: Some(d), arg_kind: OptArgKind::None, val: d as i32 });
    }
    let _ = &SPECS;

    let parsed = match parse_getopt_long(
        program_name,
        &work_args,
        &specs_vec,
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
                let text = format_version("head", &["David MacKenzie", "Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'c' as i32 => {
                    count_lines = false;
                    let raw = arg.unwrap_or_default();
                    let unsigned = if let Some(rest) = raw.strip_prefix(b"-") {
                        elide_from_end = true;
                        rest
                    } else {
                        elide_from_end = false;
                        raw
                    };
                    match parse_head_num(program_name, unsigned, count_lines, locale, sys) {
                        Ok(v) => n_units = v,
                        Err(code) => return code,
                    }
                }
                x if x == b'n' as i32 => {
                    count_lines = true;
                    let raw = arg.unwrap_or_default();
                    let unsigned = if let Some(rest) = raw.strip_prefix(b"-") {
                        elide_from_end = true;
                        rest
                    } else {
                        elide_from_end = false;
                        raw
                    };
                    match parse_head_num(program_name, unsigned, count_lines, locale, sys) {
                        Ok(v) => n_units = v,
                        Err(code) => return code,
                    }
                }
                x if x == b'q' as i32 => header_mode = HeaderMode::Never,
                x if x == b'v' as i32 => header_mode = HeaderMode::Always,
                x if x == b'z' as i32 => delim = 0,
                PRESUME_INPUT_PIPE_VAL => _presume_pipe = true,
                d if (b'0' as i32..=b'9' as i32).contains(&d) => {
                    let msg = alloc::format!("invalid trailing option -- {}", d as u8 as char);
                    let mut full = format_error(program_name, None, msg.as_bytes());
                    append_try_help(&mut full, program_name);
                    emit_stderr(sys, &full);
                    return 1;
                }
                _ => {}
            },
        }
    }

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        parsed.operands
    };
    let print_headers =
        header_mode == HeaderMode::Always || (header_mode == HeaderMode::MultipleFiles && files.len() > 1);
    let mut first_file = true;
    let mut ok = true;

    for file in files {
        let is_stdin = file == b"-";
        let pretty = if is_stdin { b"standard input".as_slice() } else { file };
        let fd = if is_stdin {
            0
        } else {
            match sys.open_file_read(file) {
                Ok(fd) => fd,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot open "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                    msg.extend_from_slice(b" for reading");
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    continue;
                }
            }
        };

        if print_headers {
            let mut hdr = Vec::new();
            if !first_file {
                hdr.push(b'\n');
            }
            hdr.extend_from_slice(b"==> ");
            hdr.extend_from_slice(&quote_shell_escape(pretty, locale));
            hdr.extend_from_slice(b" <==\n");
            first_file = false;
            if let Err(code) = write_stdout_checked(sys, program_name, &hdr, 1) {
                if !is_stdin {
                    let _ = sys.close_fd(fd);
                }
                return code;
            }
        }

        let res = if elide_from_end {
            if n_units == u64::MAX {
                Ok(true)
            } else if count_lines {
                elide_tail_lines(fd, pretty, program_name, locale, n_units, delim, sys)
            } else {
                elide_tail_bytes(fd, pretty, program_name, locale, n_units, sys)
            }
        } else if count_lines {
            head_lines(fd, pretty, program_name, locale, n_units, delim, sys)
        } else {
            head_bytes(fd, pretty, program_name, locale, n_units, sys)
        };

        let file_ok = match res {
            Ok(b) => b,
            Err(code) => {
                if !is_stdin {
                    let _ = sys.close_fd(fd);
                }
                return code;
            }
        };
        if !file_ok {
            ok = false;
        }
        if !is_stdin {
            if let Err(errno) = sys.close_fd(fd) {
                let mut msg = Vec::from(&b"failed to close "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
    }

    if ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::run;
    use alloc::vec;
    use rustbox_sys::FileStat;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn head_elide_long_unterminated_final_line_across_blocks() {
        // F18: single 16384-byte unterminated line with `-n -1` must emit 0 bytes
        let mut sys = MockSys::default();
        let big = vec![b'x'; 16384];
        sys.files.insert(b"big.txt".to_vec(), big.clone());
        sys.stats.insert(
            b"big.txt".to_vec(),
            FileStat { mode: 0o100644, blksize: 4096, size: big.len() as i64, nlink: 1, ..FileStat::default() },
        );
        assert_eq!(run(b"head", &[b"-n", b"-1", b"big.txt"], &mut sys), 0);
        assert!(sys.stdout.is_empty());

        // With "prefix\n" before the 16384-byte unterminated line, must emit only "prefix\n"
        let mut sys2 = MockSys::default();
        let mut with_prefix = b"prefix\n".to_vec();
        with_prefix.extend_from_slice(&big);
        sys2.files.insert(b"pref.txt".to_vec(), with_prefix.clone());
        sys2.stats.insert(
            b"pref.txt".to_vec(),
            FileStat {
                mode: 0o100644,
                blksize: 4096,
                size: with_prefix.len() as i64,
                nlink: 1,
                ..FileStat::default()
            },
        );
        assert_eq!(run(b"head", &[b"-n", b"-1", b"pref.txt"], &mut sys2), 0);
        assert_eq!(sys2.stdout, b"prefix\n");
    }
}
