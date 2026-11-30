// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    days_from_civil, format_ul_version, format_ul_warn, format_ul_warnx, format_utc_iso_usec,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

const UTMPX_SIZE: usize = 384;

const SPECS: [OptSpec<'static>; 5] = [
    OptSpec {
        long: "follow",
        short: Some(b'f'),
        arg_kind: OptArgKind::None,
        val: b'f' as i32,
    },
    OptSpec {
        long: "reverse",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "output",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [filename]\n\nDump UTMP and WTMP files in raw format.\n\nOptions:\n -f, --follow         output appended data as the file grows\n -r, --reverse        write back dumped data into utmp file\n -o, --output <file>  write to file instead of standard output\n -h, --help           display this help\n -V, --version        display version\n\nFor more details see utmpdump(1).\n",
    );
    out
}

fn write_output(sys: &mut dyn Sys, out_fd: Option<i32>, data: &[u8]) -> Result<(), i32> {
    match out_fd {
        Some(fd) => sys.write_fd(fd, data),
        None => sys.write_stdout(data),
    }
}

fn cleanse_field(field: &[u8]) -> Vec<u8> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    field[..end]
        .iter()
        .map(|&b| {
            if !(0x20..=0x7e).contains(&b) || b == b'[' || b == b']' {
                b'?'
            } else {
                b
            }
        })
        .collect()
}

fn format_ipv6(addr: &[u8]) -> String {
    let mut words = [0u16; 8];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u16::from_be_bytes([addr[i * 2], addr[i * 2 + 1]]);
    }
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    for (i, &w) in words.iter().enumerate() {
        if w == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }
    if best_len < 2 {
        best_len = 0;
    }

    let mut out = String::new();
    let mut i = 0usize;
    while i < 8 {
        if best_len > 0 && i == best_start {
            out.push_str("::");
            i += best_len;
            if i == 8 {
                break;
            }
            continue;
        }
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        out.push_str(&format!("{:x}", words[i]));
        i += 1;
    }
    out
}

fn format_addr(addr_bytes: &[u8]) -> String {
    if addr_bytes[4..16] == [0u8; 12] {
        format!(
            "{}.{}.{}.{}",
            addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]
        )
    } else {
        format_ipv6(addr_bytes)
    }
}

fn format_padded_col(out: &mut Vec<u8>, bytes: &[u8], width: usize) {
    let take = bytes.len().min(width);
    out.extend_from_slice(&bytes[..take]);
    if take < width {
        out.resize(out.len() + (width - take), b' ');
    }
}

fn format_utline(rec: &[u8; UTMPX_SIZE]) -> Option<Vec<u8>> {
    let ut_type = i16::from_le_bytes([rec[0], rec[1]]);
    let ut_pid = i32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
    let ut_line = cleanse_field(&rec[8..40]);
    let ut_id = cleanse_field(&rec[40..44]);
    let ut_user = cleanse_field(&rec[44..76]);
    let ut_host = cleanse_field(&rec[76..332]);
    let tv_sec = i32::from_le_bytes([rec[340], rec[341], rec[342], rec[343]]) as i64;
    let raw_usec = i32::from_le_bytes([rec[344], rec[345], rec[346], rec[347]]);
    let tv_usec = if (0..1_000_000).contains(&raw_usec) {
        raw_usec as u32
    } else {
        0
    };
    let addr = format_addr(&rec[348..364]);
    let time_bytes = format_utc_iso_usec(tv_sec, tv_usec, b'T');

    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(format!("[{ut_type}] [{ut_pid:05}] [").as_bytes());
    format_padded_col(&mut out, &ut_id, 4);
    out.extend_from_slice(b"] [");
    format_padded_col(&mut out, &ut_user, 8);
    out.extend_from_slice(b"] [");
    format_padded_col(&mut out, &ut_line, 12);
    out.extend_from_slice(b"] [");
    format_padded_col(&mut out, &ut_host, 20);
    out.extend_from_slice(b"] [");
    format_padded_col(&mut out, addr.as_bytes(), 15);
    out.extend_from_slice(b"] [");
    out.extend_from_slice(&time_bytes);
    out.extend_from_slice(b"]\n");
    Some(out)
}

fn read_chunk(sys: &mut dyn Sys, in_fd: Option<i32>, buf: &mut [u8]) -> Result<usize, i32> {
    loop {
        let res = match in_fd {
            Some(fd) => sys.read_fd(fd, buf),
            None => sys.read_stdin(buf),
        };
        match res {
            Err(4) => continue, // EINTR
            other => return other,
        }
    }
}

fn dump_stream(
    program_name: &[u8],
    in_fd: Option<i32>,
    out_fd: Option<i32>,
    follow: bool,
    sys: &mut dyn Sys,
) -> i32 {
    if follow {
        if let Some(fd) = in_fd {
            if let Ok(end) = sys.lseek_end(fd) {
                let target = end.saturating_sub(10 * UTMPX_SIZE as i64);
                let _ = sys.lseek_set(fd, target);
            }
        }
    }

    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];

    loop {
        match read_chunk(sys, in_fd, &mut buf) {
            Ok(0) => {
                if !follow {
                    break;
                }
                let _ = sys.flush_stdout();
                let _ = sys.nanosleep(1, 0);
            }
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                let complete = (pending.len() / UTMPX_SIZE) * UTMPX_SIZE;
                if complete > 0 {
                    for chunk in pending[..complete].chunks_exact(UTMPX_SIZE) {
                        let mut rec = [0u8; UTMPX_SIZE];
                        rec.copy_from_slice(chunk);
                        if let Some(line) = format_utline(&rec) {
                            if let Err(errno) = write_output(sys, out_fd, &line) {
                                let msg = if out_fd.is_some() {
                                    format_ul_warn(program_name, b"write failed", errno)
                                } else {
                                    format_error(program_name, Some(errno), b"write error")
                                };
                                emit_stderr(sys, &msg);
                                return 1;
                            }
                        }
                    }
                    pending.drain(..complete);
                }
            }
            Err(_) => break,
        }
    }
    0
}

fn read_all_input(sys: &mut dyn Sys, in_fd: Option<i32>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match read_chunk(sys, in_fd, &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

fn parse_signed_dec(s: &[u8]) -> Option<(i64, usize)> {
    let mut i = 0usize;
    while i < s.len() && matches!(s[i], b' ' | b'\t') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && s[i] == b'-' {
        neg = true;
        i += 1;
    } else if i < s.len() && s[i] == b'+' {
        i += 1;
    }
    let start = i;
    let mut val = 0i64;
    while i < s.len() && s[i].is_ascii_digit() {
        val = val.wrapping_mul(10).wrapping_add(i64::from(s[i] - b'0'));
        i += 1;
    }
    if i == start {
        return None;
    }
    Some((if neg { -val } else { val }, i))
}

fn parse_prefix(line: &[u8]) -> Option<(i16, i32, [u8; 4])> {
    let mut p = 0usize;
    if line.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    let (ty, n1) = parse_signed_dec(&line[p..])?;
    p += n1;
    if line.get(p) != Some(&b']') {
        return None;
    }
    p += 1;
    while p < line.len() && line[p].is_ascii_whitespace() {
        p += 1;
    }
    if line.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    let (pid, n2) = parse_signed_dec(&line[p..])?;
    p += n2;
    if line.get(p) != Some(&b']') {
        return None;
    }
    p += 1;
    while p < line.len() && line[p].is_ascii_whitespace() {
        p += 1;
    }
    if line.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    let id_slice = line.get(p..p + 4)?;
    let mut id = [0u8; 4];
    id.copy_from_slice(id_slice);
    p += 4;
    if line.get(p) != Some(&b']') {
        return None;
    }
    Some((ty as i16, pid as i32, id))
}

fn gettok<'a>(line: &'a [u8], eatspace: bool) -> Option<(&'a [u8], usize)> {
    let bpos = line.iter().position(|&b| b == b'[')?;
    let after_open = &line[bpos + 1..];
    let epos = after_open.iter().position(|&b| b == b']')?;
    let raw = &after_open[..epos];
    let tok = if eatspace {
        match raw.iter().position(|&b| b == b' ') {
            Some(sp) => &raw[..sp],
            None => raw,
        }
    } else {
        raw
    };
    Some((tok, bpos + epos + 2))
}

fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let text = core::str::from_utf8(s).ok()?;
    let mut parts = text.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = p.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_ipv6(s: &[u8]) -> Option<[u8; 16]> {
    let text = core::str::from_utf8(s).ok()?;
    if text.is_empty() {
        return None;
    }
    let mut out = [0u8; 16];
    let (left_str, right_str) = match text.split_once("::") {
        Some((l, r)) => {
            if r.contains("::") {
                return None;
            }
            (l, Some(r))
        }
        None => (text, None),
    };

    let parse_group = |g: &str| -> Option<u16> {
        if g.is_empty() || g.len() > 4 {
            return None;
        }
        u16::from_str_radix(g, 16).ok()
    };

    let mut left_words = Vec::new();
    if !left_str.is_empty() {
        for seg in left_str.split(':') {
            left_words.push(parse_group(seg)?);
        }
    }
    let mut right_words = Vec::new();
    if let Some(rs) = right_str {
        if !rs.is_empty() {
            for seg in rs.split(':') {
                right_words.push(parse_group(seg)?);
            }
        }
        if left_words.len() + right_words.len() >= 8 {
            return None;
        }
    } else if left_words.len() != 8 {
        return None;
    }

    let mut words = [0u16; 8];
    for (i, w) in left_words.iter().enumerate() {
        words[i] = *w;
    }
    let r_start = 8 - right_words.len();
    for (i, w) in right_words.iter().enumerate() {
        words[r_start + i] = *w;
    }
    for (i, w) in words.iter().enumerate() {
        let be = w.to_be_bytes();
        out[i * 2] = be[0];
        out[i * 2 + 1] = be[1];
    }
    Some(out)
}

fn parse_two_digits(s: &[u8]) -> Option<u32> {
    if s.len() < 2 || !s[0].is_ascii_digit() || !s[1].is_ascii_digit() {
        return None;
    }
    Some(u32::from(s[0] - b'0') * 10 + u32::from(s[1] - b'0'))
}

fn parse_time_sec(s: &[u8]) -> i64 {
    if s.is_empty() || s[0] == b' ' {
        return 0;
    }
    if s[0].is_ascii_digit() {
        // Expect YYYY-MM-DDTHH:MM:SS
        if s.len() < 19 {
            return 0;
        }
        let Ok(y_str) = core::str::from_utf8(&s[0..4]) else {
            return 0;
        };
        let Ok(year) = y_str.parse::<i64>() else {
            return 0;
        };
        let Some(mon) = parse_two_digits(&s[5..7]) else {
            return 0;
        };
        let Some(day) = parse_two_digits(&s[8..10]) else {
            return 0;
        };
        let Some(hour) = parse_two_digits(&s[11..13]) else {
            return 0;
        };
        let Some(min) = parse_two_digits(&s[14..16]) else {
            return 0;
        };
        let Some(sec) = parse_two_digits(&s[17..19]) else {
            return 0;
        };
        let days = days_from_civil(year, mon, day);
        days * 86400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)
    } else {
        // Legacy format: "Tue Sep 01 00:00:00 1998 GMT"
        if s.len() < 24 {
            return 0;
        }
        let mon = match &s[4..7] {
            b"Jan" => 1,
            b"Feb" => 2,
            b"Mar" => 3,
            b"Apr" => 4,
            b"May" => 5,
            b"Jun" => 6,
            b"Jul" => 7,
            b"Aug" => 8,
            b"Sep" => 9,
            b"Oct" => 10,
            b"Nov" => 11,
            b"Dec" => 12,
            _ => return 0,
        };
        let d_hi = if s[8] == b' ' { 0 } else { u32::from(s[8] - b'0') };
        let day = d_hi * 10 + u32::from(s[9].saturating_sub(b'0'));
        let Some(hour) = parse_two_digits(&s[11..13]) else {
            return 0;
        };
        let Some(min) = parse_two_digits(&s[14..16]) else {
            return 0;
        };
        let Some(sec) = parse_two_digits(&s[17..19]) else {
            return 0;
        };
        let Ok(y_str) = core::str::from_utf8(&s[20..24]) else {
            return 0;
        };
        let Ok(year) = y_str.parse::<i64>() else {
            return 0;
        };
        let days = days_from_civil(year, mon, day);
        days * 86400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)
    }
}

fn parse_time_usec(s: &[u8]) -> i32 {
    let Some(comma) = s.iter().position(|&b| b == b',') else {
        return 0;
    };
    let rest = &s[comma + 1..];
    if rest.is_empty() {
        return 0;
    }
    let end = rest
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return 0;
    }
    let Ok(text) = core::str::from_utf8(&rest[..end]) else {
        return 0;
    };
    text.parse::<i32>().unwrap_or(0)
}

fn undump_stream(
    program_name: &[u8],
    in_fd: Option<i32>,
    out_fd: Option<i32>,
    sys: &mut dyn Sys,
) -> i32 {
    let input = read_all_input(sys, in_fd);
    let mut pos = 0usize;
    while pos < input.len() {
        let max_end = (pos + 1022).min(input.len());
        let line_end = match input[pos..max_end].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel + 1,
            None => max_end,
        };
        let line = &input[pos..line_end];
        pos = line_end;

        let Some((ut_type, ut_pid, ut_id)) = parse_prefix(line) else {
            let mut msg = b"parse error: ".to_vec();
            msg.extend_from_slice(line);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            continue;
        };

        let mut rec = [0u8; UTMPX_SIZE];
        rec[0..2].copy_from_slice(&ut_type.to_le_bytes());
        rec[4..8].copy_from_slice(&ut_pid.to_le_bytes());
        rec[40..44].copy_from_slice(&ut_id);

        let mut cur = &line[19.min(line.len())..];
        let Some((user, n1)) = gettok(cur, true) else {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"Extraneous newline in file. Exiting."),
            );
            return 1;
        };
        cur = &cur[n1..];
        let Some((uline, n2)) = gettok(cur, true) else {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"Extraneous newline in file. Exiting."),
            );
            return 1;
        };
        cur = &cur[n2..];
        let Some((host, n3)) = gettok(cur, true) else {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"Extraneous newline in file. Exiting."),
            );
            return 1;
        };
        cur = &cur[n3..];
        let Some((s_addr, n4)) = gettok(cur, true) else {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"Extraneous newline in file. Exiting."),
            );
            return 1;
        };
        cur = &cur[n4..];
        let Some((s_time, _)) = gettok(cur, false) else {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"Extraneous newline in file. Exiting."),
            );
            return 1;
        };

        let ucopy = user.len().min(32);
        rec[44..44 + ucopy].copy_from_slice(&user[..ucopy]);
        let lcopy = uline.len().min(32);
        rec[8..8 + lcopy].copy_from_slice(&uline[..lcopy]);
        let hcopy = host.len().min(256);
        rec[76..76 + hcopy].copy_from_slice(&host[..hcopy]);

        if s_addr.contains(&b'.') {
            if let Some(v4) = parse_ipv4(s_addr) {
                rec[348..352].copy_from_slice(&v4);
            }
        } else if let Some(v6) = parse_ipv6(s_addr) {
            rec[348..364].copy_from_slice(&v6);
        }

        let sec = parse_time_sec(s_time) as i32;
        let usec = parse_time_usec(s_time);
        rec[340..344].copy_from_slice(&sec.to_le_bytes());
        rec[344..348].copy_from_slice(&usec.to_le_bytes());

        if let Err(errno) = write_output(sys, out_fd, &rec) {
            let msg = if out_fd.is_some() {
                format_ul_warn(program_name, b"write failed", errno)
            } else {
                format_error(program_name, Some(errno), b"write error")
            };
            emit_stderr(sys, &msg);
            return 1;
        }
    }
    0
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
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

    let mut follow = false;
    let mut reverse = false;
    let mut out_fd: Option<i32> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                let _ = sys.write_stdout(&text);
                let _ = sys.flush_stdout();
                if let Some(fd) = out_fd {
                    let _ = sys.close_fd(fd);
                }
                return 0;
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                let _ = sys.write_stdout(&text);
                let _ = sys.flush_stdout();
                if let Some(fd) = out_fd {
                    let _ = sys.close_fd(fd);
                }
                return 0;
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    let _ = sys.write_stdout(&text);
                    let _ = sys.flush_stdout();
                    if let Some(fd) = out_fd {
                        let _ = sys.close_fd(fd);
                    }
                    return 0;
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    let _ = sys.write_stdout(&text);
                    let _ = sys.flush_stdout();
                    if let Some(fd) = out_fd {
                        let _ = sys.close_fd(fd);
                    }
                    return 0;
                }
                x if x == b'f' as i32 => follow = true,
                x if x == b'r' as i32 => reverse = true,
                x if x == b'o' as i32 => {
                    if let Some(prev) = out_fd.take() {
                        let _ = sys.close_fd(prev);
                    }
                    let path = arg.unwrap_or_default();
                    match sys.open_create_mode(path, 0o666, true, false) {
                        Ok(fd) => out_fd = Some(fd),
                        Err(errno) => {
                            let mut msg = b"cannot open ".to_vec();
                            msg.extend_from_slice(path);
                            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                            return 1;
                        }
                    }
                }
                _ => return 1,
            },
        }
    }

    let (filename, in_fd) = if let Some(&fname) = parsed.operands.first() {
        match sys.open_file_read(fname) {
            Ok(fd) => (fname, Some(fd)),
            Err(errno) => {
                if let Some(fd) = out_fd {
                    let _ = sys.close_fd(fd);
                }
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(fname);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        }
    } else {
        if follow {
            if let Some(fd) = out_fd {
                let _ = sys.close_fd(fd);
            }
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"following standard input is unsupported"),
            );
            return 1;
        }
        (b"/dev/stdin".as_slice(), None)
    };

    let mut banner = if reverse {
        b"Utmp undump of ".to_vec()
    } else {
        b"Utmp dump of ".to_vec()
    };
    banner.extend_from_slice(filename);
    banner.push(b'\n');
    emit_stderr(sys, &banner);

    let rc = if reverse {
        undump_stream(program_name, in_fd, out_fd, sys)
    } else {
        dump_stream(program_name, in_fd, out_fd, follow, sys)
    };

    if let Some(fd) = out_fd {
        if let Err(errno) = sys.close_fd(fd) {
            if rc == 0 {
                emit_stderr(sys, &format_ul_warn(program_name, b"write failed", errno));
            }
        }
    } else if rc == 0 {
        if let Err(errno) = sys.flush_stdout() {
            emit_stderr(sys, &format_error(program_name, Some(errno), b"write error"));
            return 1;
        }
    }
    if let Some(fd) = in_fd {
        let _ = sys.close_fd(fd);
    }
    rc
}
