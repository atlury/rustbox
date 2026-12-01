// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::archive_net_awk::http_range_end;
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, write_stdout_checked};
use crate::wave28_catalog::{
    CURL_CONFIG_BUILT_SHARED, CURL_CONFIG_CA, CURL_CONFIG_CC, CURL_CONFIG_CFLAGS,
    CURL_CONFIG_CONFIGURE, CURL_CONFIG_FEATURES, CURL_CONFIG_HELP, CURL_CONFIG_LIBS,
    CURL_CONFIG_PREFIX, CURL_CONFIG_PROTOCOLS, CURL_CONFIG_STATIC_LIBS, CURL_CONFIG_VERNUM,
    CURL_CONFIG_VERSION, CURL_HELP_ALL_LEN, CURL_HELP_ALL_ZLIB, CURL_HELP_LEN, CURL_HELP_ZLIB,
    CURL_MANUAL_LEN, CURL_MANUAL_ZLIB, CURL_VERSION,
};

#[derive(Clone, Default)]
struct TransferSpec<'a> {
    silent: bool,
    show_error: bool,
    head: bool,
    range: Option<(u64, Option<u64>)>,
    output: Option<&'a [u8]>,
    write_out: Option<&'a [u8]>,
    urls: Vec<&'a [u8]>,
}

fn parse_range(spec: &[u8]) -> Option<(u64, Option<u64>)> {
    let dash = spec.iter().position(|&b| b == b'-')?;
    let start_s = core::str::from_utf8(&spec[..dash]).ok()?;
    let stop_s = core::str::from_utf8(&spec[dash + 1..]).ok()?;
    let start = if start_s.is_empty() {
        0
    } else {
        start_s.parse::<u64>().ok()?
    };
    let stop = if stop_s.is_empty() {
        None
    } else {
        Some(stop_s.parse::<u64>().ok()?)
    };
    Some((start, stop))
}

fn format_http_date(unix_secs: i64) -> Vec<u8> {
    const WDAYS: [&[u8; 3]; 7] = [
        b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed",
    ];
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(unix_secs);
    let days = unix_secs.div_euclid(86400);
    let wday = WDAYS[(days.rem_euclid(7)) as usize];
    let mon = MONTH_ABBR[m.saturating_sub(1).min(11) as usize];
    let w_str = core::str::from_utf8(wday).unwrap_or("Thu");
    let m_str = core::str::from_utf8(mon).unwrap_or("Jan");
    format!(
        "{w_str}, {d:02} {m_str} {y:04} {hh:02}:{mm:02}:{ss:02} GMT"
    )
    .into_bytes()
}

fn format_write_out(fmt: &[u8], size_download: usize, url: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'\\' && i + 1 < fmt.len() {
            match fmt[i + 1] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                c => {
                    out.push(b'\\');
                    out.push(c);
                }
            }
            i += 2;
            continue;
        }
        if fmt[i] == b'%' && fmt.get(i + 1) == Some(&b'{') {
            if let Some(rel_end) = fmt[i + 2..].iter().position(|&b| b == b'}') {
                let key = &fmt[i + 2..i + 2 + rel_end];
                match key {
                    b"response_code" | b"http_code" => out.extend_from_slice(b"000"),
                    b"size_download" => out.extend_from_slice(format!("{size_download}").as_bytes()),
                    b"url_effective" => out.extend_from_slice(url),
                    _ => {
                        out.extend_from_slice(b"%{");
                        out.extend_from_slice(key);
                        out.push(b'}');
                    }
                }
                i += 2 + rel_end + 1;
                continue;
            }
        }
        out.push(fmt[i]);
        i += 1;
    }
    out
}

fn write_file_trunc(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, 0o666, true, false)?;
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(65536);
        if let Err(e) = sys.write_fd(fd, &data[off..off + chunk]) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
        off += chunk;
    }
    let _ = sys.close_fd(fd);
    Ok(())
}

fn extract_scheme(url: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = url.windows(3).position(|w| w == b"://")?;
    Some((&url[..pos], &url[pos + 3..]))
}

pub fn run_curl(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"curl");
    let mut transfers: Vec<TransferSpec<'_>> = Vec::new();
    let mut cur = TransferSpec::default();
    let mut i = 1usize;

    while i < args.len() {
        let a = args[i];
        if a == b"-q" || a == b"--disable" {
            i += 1;
            continue;
        }
        if a == b"-V" || a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, CURL_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-M" || a == b"--manual" {
            if let Ok(man) = zlib_decompress(CURL_MANUAL_ZLIB, CURL_MANUAL_LEN) {
                if let Err(c) = write_stdout_checked(sys, prog, &man, 1) {
                    return c;
                }
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-h" || a == b"--help" {
            let is_all = args.get(i + 1).copied() == Some(b"all");
            let data = if is_all {
                zlib_decompress(CURL_HELP_ALL_ZLIB, CURL_HELP_ALL_LEN)
            } else {
                zlib_decompress(CURL_HELP_ZLIB, CURL_HELP_LEN)
            };
            if let Ok(text) = data {
                if let Err(c) = write_stdout_checked(sys, prog, &text, 1) {
                    return c;
                }
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-:" || a == b"--next" {
            transfers.push(cur);
            cur = TransferSpec::default();
            i += 1;
            continue;
        }
        if a == b"-s" || a == b"--silent" {
            cur.silent = true;
        } else if a == b"-S" || a == b"--show-error" {
            cur.show_error = true;
        } else if a == b"-I" || a == b"--head" {
            cur.head = true;
        } else if a == b"-r" || a == b"--range" {
            if i + 1 >= args.len() {
                emit_stderr(sys, b"curl: option --range: requires parameter\n");
                return 2;
            }
            i += 1;
            cur.range = parse_range(args[i]);
        } else if let Some(rest) = a.strip_prefix(b"--range=") {
            cur.range = parse_range(rest);
        } else if a == b"-o" || a == b"--output" {
            if i + 1 >= args.len() {
                emit_stderr(sys, b"curl: option --output: requires parameter\n");
                return 2;
            }
            i += 1;
            cur.output = Some(args[i]);
        } else if let Some(rest) = a.strip_prefix(b"--output=") {
            cur.output = Some(rest);
        } else if a == b"-w" || a == b"--write-out" {
            if i + 1 >= args.len() {
                emit_stderr(sys, b"curl: option --write-out: requires parameter\n");
                return 2;
            }
            i += 1;
            cur.write_out = Some(args[i]);
        } else if let Some(rest) = a.strip_prefix(b"--write-out=") {
            cur.write_out = Some(rest);
        } else if a.starts_with(b"-") && a.len() > 1 {
            let mut msg = b"curl: option ".to_vec();
            msg.extend_from_slice(a);
            msg.extend_from_slice(
                b": is unknown\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
            );
            emit_stderr(sys, &msg);
            return 2;
        } else {
            cur.urls.push(a);
        }
        i += 1;
    }
    transfers.push(cur);

    if transfers.iter().all(|t| t.urls.is_empty()) {
        emit_stderr(
            sys,
            b"curl: (2) no URL specified\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
        );
        return 2;
    }

    for tr in transfers {
        for url in tr.urls {
            let (scheme, rest) = match extract_scheme(url) {
                Some(pair) => pair,
                None => {
                    if !tr.silent || tr.show_error {
                        let mut msg = b"curl: (3) URL using bad/illegal format or missing URL\n".to_vec();
                        let _ = &mut msg;
                        emit_stderr(sys, &msg);
                    }
                    return 3;
                }
            };
            if !scheme.eq_ignore_ascii_case(b"file") {
                if !tr.silent || tr.show_error {
                    let mut msg = b"curl: (1) Protocol \"".to_vec();
                    msg.extend_from_slice(scheme);
                    msg.extend_from_slice(b"\" is disabled\n");
                    emit_stderr(sys, &msg);
                }
                return 1;
            }
            let path = rest.strip_prefix(b"localhost").unwrap_or(rest);
            let st = match sys.stat(path, true) {
                Ok(s) => s,
                Err(_) => {
                    if !tr.silent || tr.show_error {
                        let mut msg = b"curl: (37) Couldn't open file ".to_vec();
                        msg.extend_from_slice(path);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                    }
                    return 37;
                }
            };
            let (payload, size_download) = if tr.head {
                let mut hdr = format!(
                    "Content-Length: {}\r\nAccept-ranges: bytes\r\nLast-Modified: ",
                    st.size.max(0)
                )
                .into_bytes();
                hdr.extend_from_slice(&format_http_date(st.mtime_sec));
                hdr.extend_from_slice(b"\r\n\r\n");
                (hdr, 0usize)
            } else {
                let data = match sys.read_file(path) {
                    Ok(d) => d,
                    Err(_) => {
                        if !tr.silent || tr.show_error {
                            let mut msg = b"curl: (37) Couldn't open file ".to_vec();
                            msg.extend_from_slice(path);
                            msg.push(b'\n');
                            emit_stderr(sys, &msg);
                        }
                        return 37;
                    }
                };
                let slice_vec = if let Some((start, stop_opt)) = tr.range {
                    let len = data.len() as u64;
                    if len == 0 || start >= len {
                        Vec::new()
                    } else {
                        let stop = stop_opt.unwrap_or(len - 1);
                        let end = http_range_end(start, stop, len);
                        if start <= end {
                            data[start as usize..=end as usize].to_vec()
                        } else {
                            Vec::new()
                        }
                    }
                } else {
                    data
                };
                let n = slice_vec.len();
                (slice_vec, n)
            };

            if let Some(out_path) = tr.output {
                if write_file_trunc(sys, out_path, &payload).is_err() {
                    return 23;
                }
            } else if !payload.is_empty() {
                if let Err(c) = write_stdout_checked(sys, prog, &payload, 23) {
                    return c;
                }
            }

            if let Some(wo) = tr.write_out {
                let line = format_write_out(wo, size_download, url);
                if let Err(c) = write_stdout_checked(sys, prog, &line, 23) {
                    return c;
                }
            }
        }
    }

    finish_stdout(sys, prog, 0, 1)
}

fn parse_ver_triple(v: &[u8]) -> (u64, u64, u64) {
    let mut parts = v.split(|&b| b == b'.');
    let p0 = parts.next().and_then(|s| core::str::from_utf8(s).ok()).and_then(|s| s.parse().ok()).unwrap_or(0);
    let p1 = parts.next().and_then(|s| core::str::from_utf8(s).ok()).and_then(|s| s.parse().ok()).unwrap_or(0);
    let p2_raw = parts.next().unwrap_or(b"");
    let p2_main = p2_raw.split(|&b| b == b'-').next().unwrap_or(b"");
    let p2 = core::str::from_utf8(p2_main).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    (p0, p1, p2)
}

pub fn run_curl_config(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"curl-config");
    if args.len() <= 1 {
        let _ = write_stdout_checked(sys, prog, CURL_CONFIG_HELP, 1);
        return 1;
    }
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        match a {
            b"--built-shared" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_BUILT_SHARED, 1) {
                    return c;
                }
            }
            b"--ca" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_CA, 1) {
                    return c;
                }
            }
            b"--cc" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_CC, 1) {
                    return c;
                }
            }
            b"--prefix" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_PREFIX, 1) {
                    return c;
                }
            }
            b"--feature" | b"--features" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_FEATURES, 1) {
                    return c;
                }
            }
            b"--protocols" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_PROTOCOLS, 1) {
                    return c;
                }
            }
            b"--version" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_VERSION, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            b"--vernum" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_VERNUM, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            b"--help" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_HELP, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            b"--cflags" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_CFLAGS, 1) {
                    return c;
                }
            }
            b"--libs" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_LIBS, 1) {
                    return c;
                }
            }
            b"--ssl-backends" => {
                if let Err(c) = write_stdout_checked(sys, prog, b"\n", 1) {
                    return c;
                }
            }
            b"--static-libs" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_STATIC_LIBS, 1) {
                    return c;
                }
            }
            b"--configure" => {
                if let Err(c) = write_stdout_checked(sys, prog, CURL_CONFIG_CONFIGURE, 1) {
                    return c;
                }
            }
            b"--checkfor" => {
                let req = args.get(i + 1).copied().unwrap_or(b"");
                let (cmaj, cmin, cpat) = parse_ver_triple(req);
                let ok = (8, 23, 0) > (cmaj, cmin, cpat) || (8, 23, 0) == (cmaj, cmin, cpat);
                if ok {
                    return 0;
                }
                let mut msg = b"requested version ".to_vec();
                msg.extend_from_slice(req);
                msg.extend_from_slice(b" is newer than existing 8.23.0\n");
                let _ = write_stdout_checked(sys, prog, &msg, 1);
                return 1;
            }
            _ => {
                let mut msg = b"unknown option: ".to_vec();
                msg.extend_from_slice(a);
                msg.push(b'\n');
                let _ = write_stdout_checked(sys, prog, &msg, 1);
                let _ = write_stdout_checked(sys, prog, CURL_CONFIG_HELP, 1);
                return 1;
            }
        }
        i += 1;
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_curl(sys, &argv)
}

pub fn run_curl_config_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_curl_config(sys, &argv)
}
