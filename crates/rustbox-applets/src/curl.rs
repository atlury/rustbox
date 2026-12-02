// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustbox_core::archive_net_awk::http_range_end;
use rustbox_core::base64::encode_raw as base64_encode;
use rustbox_core::dns::{
    DnsAnswer, IpAddr, QTYPE_A, QTYPE_AAAA, decode_dns_response, encode_dns_query,
    lookup_etc_hosts, parse_ipv4, parse_ipv6, parse_resolv_conf,
};
use rustbox_core::tls13::{Tls13ClientStream, TlsConfig, TlsError, TlsIo};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{SockAddrIn4, SockAddrIn6, Sys};

use crate::common::{emit_stderr, finish_stdout, read_input_or_stdin, write_stdout_checked};
use crate::gzip_cmd::gzip_decompress_bytes;
use crate::wave28_catalog::{
    CURL_CONFIG_BUILT_SHARED, CURL_CONFIG_CA, CURL_CONFIG_CC, CURL_CONFIG_CFLAGS,
    CURL_CONFIG_CONFIGURE, CURL_CONFIG_FEATURES, CURL_CONFIG_HELP, CURL_CONFIG_LIBS,
    CURL_CONFIG_PREFIX, CURL_CONFIG_PROTOCOLS, CURL_CONFIG_STATIC_LIBS, CURL_CONFIG_VERNUM,
    CURL_CONFIG_VERSION, CURL_HELP_ALL_LEN, CURL_HELP_ALL_ZLIB, CURL_HELP_LEN, CURL_HELP_ZLIB,
    CURL_MANUAL_LEN, CURL_MANUAL_ZLIB,
};

// Linux socket constants matching rustbox-sys
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SHUT_RDWR: i32 = 2;
const ETIMEDOUT: i32 = 110;
const EINPROGRESS: i32 = 115;

// Canonical curl exit codes
const CURLE_OK: i32 = 0;
const CURLE_UNSUPPORTED_PROTOCOL: i32 = 1;
const CURLE_FAILED_INIT: i32 = 2;
const CURLE_URL_MALFORMAT: i32 = 3;
const CURLE_COULDNT_RESOLVE_PROXY: i32 = 5;
const CURLE_COULDNT_RESOLVE_HOST: i32 = 6;
const CURLE_COULDNT_CONNECT: i32 = 7;
const CURLE_WEIRD_SERVER_REPLY: i32 = 8;
const CURLE_REMOTE_ACCESS_DENIED: i32 = 9;
const CURLE_FTP_WEIRD_PASV_REPLY: i32 = 13;
const CURLE_PARTIAL_FILE: i32 = 18;
const CURLE_FTP_COULDNT_RETR_FILE: i32 = 19;
const CURLE_HTTP_RETURNED_ERROR: i32 = 22;
const CURLE_WRITE_ERROR: i32 = 23;
const CURLE_UPLOAD_FAILED: i32 = 25;
const CURLE_READ_ERROR: i32 = 26;
const CURLE_OPERATION_TIMEDOUT: i32 = 28;
const CURLE_SSL_CONNECT_ERROR: i32 = 35;
const CURLE_FILE_COULDNT_READ_FILE: i32 = 37;
const CURLE_TOO_MANY_REDIRECTS: i32 = 47;
const CURLE_GOT_NOTHING: i32 = 52;
const CURLE_SEND_ERROR: i32 = 55;
const CURLE_RECV_ERROR: i32 = 56;
const CURLE_PEER_FAILED_VERIFICATION: i32 = 60;
const CURLE_BAD_CONTENT_ENCODING: i32 = 61;
const CURLE_FILESIZE_EXCEEDED: i32 = 63;
const CURLE_LOGIN_DENIED: i32 = 67;
const CURLE_TFTP_PERM: i32 = 69;
const CURLE_TFTP_ILLEGAL: i32 = 71;
const CURLE_SSL_CACERT_BADFILE: i32 = 77;
const CURLE_REMOTE_FILE_NOT_FOUND: i32 = 78;

const CURL_VERSION_OUTPUT: &[u8] = concat!(
    "curl 8.23.0 (x86_64-pc-linux-gnu) libcurl/8.23.0 rustbox-tls/1.3 zlib/rustbox\n",
    "Release-Date: 2026-10-14\n",
    "Protocols: file ftp http https tftp\n",
    "Features: IPv6 SSL UnixSockets libz\n",
)
.as_bytes();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByteRange {
    FromTo(u64, Option<u64>),
    Suffix(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DataKind {
    Ascii,
    Raw,
    Binary,
    UrlEncode,
    Json,
}

#[derive(Clone, Debug)]
struct DataItem {
    kind: DataKind,
    val: Vec<u8>,
}

#[derive(Clone, Debug)]
struct FormItem {
    literal: bool,
    spec: Vec<u8>,
}

#[derive(Clone, Debug)]
struct TransferSpec {
    silent: bool,
    show_error: bool,
    verbose: bool,
    head: bool,
    include_headers: bool,
    dump_header: Option<Vec<u8>>,
    stderr_path: Option<Vec<u8>>,
    method: Option<Vec<u8>>,
    request_target: Option<Vec<u8>>,
    http10: bool,
    http09: bool,
    get_mode: bool,
    headers: Vec<Vec<u8>>,
    user_agent: Option<Vec<u8>>,
    referer: Option<Vec<u8>>,
    cookies: Vec<Vec<u8>>,
    cookie_jar: Option<Vec<u8>>,
    junk_session_cookies: bool,
    user_pass: Option<Vec<u8>>,
    oauth2_bearer: Option<Vec<u8>>,
    range: Option<ByteRange>,
    continue_at: Option<u64>,
    compressed: bool,
    raw: bool,
    ignore_content_length: bool,
    data_items: Vec<DataItem>,
    form_items: Vec<FormItem>,
    upload_file: Option<Vec<u8>>,
    append: bool,
    crlf: bool,
    url_queries: Vec<Vec<u8>>,
    path_as_is: bool,
    location: bool,
    follow: bool,
    location_trusted: bool,
    max_redirs: i32,
    post301: bool,
    post302: bool,
    post303: bool,
    fail: bool,
    fail_with_body: bool,
    fail_early: bool,
    max_filesize: Option<u64>,
    output: Option<Vec<u8>>,
    output_dir: Option<Vec<u8>>,
    remote_name: bool,
    remote_name_all: bool,
    remote_header_name: bool,
    out_null: bool,
    create_dirs: bool,
    no_clobber: bool,
    skip_existing: bool,
    remove_on_error: bool,
    remote_time: bool,
    write_out: Option<Vec<u8>>,
    proxy: Option<Vec<u8>>,
    proxy10: Option<Vec<u8>>,
    proxy_tunnel: bool,
    proxy_user: Option<Vec<u8>>,
    proxy_headers: Vec<Vec<u8>>,
    noproxy: Option<Vec<u8>>,
    suppress_connect_headers: bool,
    unix_socket: Option<Vec<u8>>,
    abstract_unix_socket: Option<Vec<u8>>,
    ipv4_only: bool,
    ipv6_only: bool,
    resolve_entries: Vec<Vec<u8>>,
    connect_to_entries: Vec<Vec<u8>>,
    dns_servers: Option<Vec<u8>>,
    connect_timeout_ms: u32,
    max_time_ms: u32,
    cacert: Option<Vec<u8>>,
    capath: Option<Vec<u8>>,
    insecure: bool,
    no_alpn: bool,
    list_only: bool,
    use_ascii: bool,
    disable_epsv: bool,
    ftp_skip_pasv_ip: bool,
    ftp_create_dirs: bool,
    ftp_account: Option<Vec<u8>>,
    quote_cmds: Vec<Vec<u8>>,
    tftp_blksize: usize,
    tftp_no_options: bool,
    retry: u32,
    retry_delay: u64,
    retry_max_time: u64,
    retry_all_errors: bool,
    retry_connrefused: bool,
    parallel: bool,
    parallel_max: usize,
    proto_spec: Option<Vec<u8>>,
    proto_default: Option<Vec<u8>>,
    proto_redir_spec: Option<Vec<u8>>,
    disallow_username_in_url: bool,
    globoff: bool,
    etag_save: Option<Vec<u8>>,
    etag_compare: Option<Vec<u8>>,
    urls: Vec<Vec<u8>>,
}

impl Default for TransferSpec {
    fn default() -> Self {
        Self {
            silent: false,
            show_error: false,
            verbose: false,
            head: false,
            include_headers: false,
            dump_header: None,
            stderr_path: None,
            method: None,
            request_target: None,
            http10: false,
            http09: false,
            get_mode: false,
            headers: Vec::new(),
            user_agent: None,
            referer: None,
            cookies: Vec::new(),
            cookie_jar: None,
            junk_session_cookies: false,
            user_pass: None,
            oauth2_bearer: None,
            range: None,
            continue_at: None,
            compressed: false,
            raw: false,
            ignore_content_length: false,
            data_items: Vec::new(),
            form_items: Vec::new(),
            upload_file: None,
            append: false,
            crlf: false,
            url_queries: Vec::new(),
            path_as_is: false,
            location: false,
            follow: false,
            location_trusted: false,
            max_redirs: 50,
            post301: false,
            post302: false,
            post303: false,
            fail: false,
            fail_with_body: false,
            fail_early: false,
            max_filesize: None,
            output: None,
            output_dir: None,
            remote_name: false,
            remote_name_all: false,
            remote_header_name: false,
            out_null: false,
            create_dirs: false,
            no_clobber: false,
            skip_existing: false,
            remove_on_error: false,
            remote_time: false,
            write_out: None,
            proxy: None,
            proxy10: None,
            proxy_tunnel: false,
            proxy_user: None,
            proxy_headers: Vec::new(),
            noproxy: None,
            suppress_connect_headers: false,
            unix_socket: None,
            abstract_unix_socket: None,
            ipv4_only: false,
            ipv6_only: false,
            resolve_entries: Vec::new(),
            connect_to_entries: Vec::new(),
            dns_servers: None,
            connect_timeout_ms: 300_000,
            max_time_ms: 0,
            cacert: None,
            capath: None,
            insecure: false,
            no_alpn: false,
            list_only: false,
            use_ascii: false,
            disable_epsv: false,
            ftp_skip_pasv_ip: false,
            ftp_create_dirs: false,
            ftp_account: None,
            quote_cmds: Vec::new(),
            tftp_blksize: 512,
            tftp_no_options: false,
            retry: 0,
            retry_delay: 0,
            retry_max_time: 0,
            retry_all_errors: false,
            retry_connrefused: false,
            parallel: false,
            parallel_max: 50,
            proto_spec: None,
            proto_default: None,
            proto_redir_spec: None,
            disallow_username_in_url: false,
            globoff: false,
            etag_save: None,
            etag_compare: None,
            urls: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedUrl {
    scheme: Vec<u8>,
    username: Option<Vec<u8>>,
    password: Option<Vec<u8>>,
    host: Vec<u8>,
    is_ipv6: bool,
    port: u16,
    port_explicit: bool,
    path: Vec<u8>,
    query: Option<Vec<u8>>,
    fragment: Option<Vec<u8>>,
    ftp_type: Option<u8>,
    tftp_mode: Option<Vec<u8>>,
}

impl ParsedUrl {
    fn request_uri(&self) -> Vec<u8> {
        let mut out = if self.path.is_empty() {
            b"/".to_vec()
        } else {
            self.path.clone()
        };
        if let Some(q) = &self.query {
            out.push(b'?');
            out.extend_from_slice(q);
        }
        out
    }

    fn host_header(&self) -> Vec<u8> {
        let mut h = Vec::new();
        if self.is_ipv6 {
            h.push(b'[');
            h.extend_from_slice(&self.host);
            h.push(b']');
        } else {
            h.extend_from_slice(&self.host);
        }
        let def_port = default_port_for_scheme(&self.scheme).unwrap_or(0);
        if self.port_explicit && self.port != def_port {
            h.push(b':');
            h.extend_from_slice(format!("{}", self.port).as_bytes());
        }
        h
    }

    fn authority_host_port(&self) -> Vec<u8> {
        let mut h = Vec::new();
        if self.is_ipv6 {
            h.push(b'[');
            h.extend_from_slice(&self.host);
            h.push(b']');
        } else {
            h.extend_from_slice(&self.host);
        }
        h.push(b':');
        h.extend_from_slice(format!("{}", self.port).as_bytes());
        h
    }

    fn effective_url(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.scheme);
        out.extend_from_slice(b"://");
        if self.scheme == b"file" {
            out.extend_from_slice(&self.path);
            return out;
        }
        if self.is_ipv6 {
            out.push(b'[');
            out.extend_from_slice(&self.host);
            out.push(b']');
        } else {
            out.extend_from_slice(&self.host);
        }
        let def_port = default_port_for_scheme(&self.scheme).unwrap_or(0);
        if self.port_explicit && self.port != def_port {
            out.push(b':');
            out.extend_from_slice(format!("{}", self.port).as_bytes());
        }
        out.extend_from_slice(&self.request_uri());
        out
    }
}

#[derive(Clone, Debug, Default)]
struct TransferResult {
    exit_code: i32,
    http_code: u16,
    http_connect: u16,
    size_download: usize,
    size_upload: usize,
    url_effective: Vec<u8>,
    content_type: Vec<u8>,
    scheme: Vec<u8>,
    remote_ip: Vec<u8>,
    remote_port: u16,
    num_redirects: u32,
    filename_effective: Vec<u8>,
    errormsg: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

fn ascii_lower(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b.to_ascii_lowercase()).collect()
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|p| p + 1)
        .unwrap_or(start);
    if start >= end {
        b""
    } else {
        &bytes[start..end]
    }
}

fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    let s = trim_ascii(s);
    if s.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(val)
}

fn parse_seconds_to_ms(s: &[u8]) -> Option<u32> {
    let s = trim_ascii(s);
    if s.is_empty() {
        return None;
    }
    let mut parts = s.splitn(2, |&b| b == b'.');
    let whole_b = parts.next()?;
    let frac_b = parts.next();
    let whole = if whole_b.is_empty() {
        0u64
    } else {
        parse_u64_ascii(whole_b)?
    };
    let mut ms = whole.saturating_mul(1000);
    if let Some(fb) = frac_b {
        if !fb.is_empty() {
            let mut frac_ms = 0u64;
            let mut scale = 100u64;
            for &b in fb {
                if !b.is_ascii_digit() {
                    return None;
                }
                if scale > 0 {
                    frac_ms += ((b - b'0') as u64) * scale;
                    scale /= 10;
                }
            }
            ms = ms.saturating_add(frac_ms);
        }
    }
    Some(ms.min(u32::MAX as u64) as u32)
}

fn parse_range(spec: &[u8]) -> Option<ByteRange> {
    let dash = spec.iter().position(|&b| b == b'-')?;
    let start_b = &spec[..dash];
    let stop_b = &spec[dash + 1..];
    if start_b.is_empty() {
        let suffix = parse_u64_ascii(stop_b)?;
        return Some(ByteRange::Suffix(suffix));
    }
    let start = parse_u64_ascii(start_b)?;
    let stop = if stop_b.is_empty() {
        None
    } else {
        Some(parse_u64_ascii(stop_b)?)
    };
    Some(ByteRange::FromTo(start, stop))
}

fn parse_size_spec(s: &[u8]) -> Option<u64> {
    let s = trim_ascii(s);
    if s.is_empty() {
        return None;
    }
    let last = *s.last()?;
    let (num_b, mult) = match last {
        b'k' | b'K' => (&s[..s.len() - 1], 1024u64),
        b'm' | b'M' => (&s[..s.len() - 1], 1024 * 1024),
        b'g' | b'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    parse_u64_ascii(num_b)?.checked_mul(mult)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn percent_encode_component(input: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
    }
    out
}

fn format_ip(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]).into_bytes(),
        IpAddr::V6(a) => {
            let mut words = [0u16; 8];
            for i in 0..8 {
                words[i] = u16::from_be_bytes([a[i * 2], a[i * 2 + 1]]);
            }
            // Find longest run of zeroes >= 2
            let mut best_start = None;
            let mut best_len = 0usize;
            let mut cur_start = None;
            let mut cur_len = 0usize;
            for (i, &w) in words.iter().enumerate() {
                if w == 0 {
                    if cur_start.is_none() {
                        cur_start = Some(i);
                        cur_len = 1;
                    } else {
                        cur_len += 1;
                    }
                    if cur_len > best_len {
                        best_start = cur_start;
                        best_len = cur_len;
                    }
                } else {
                    cur_start = None;
                    cur_len = 0;
                }
            }
            let (comp_start, comp_end) = if best_len >= 2 {
                let s = best_start.unwrap_or(0);
                (s, s + best_len)
            } else {
                (8, 8)
            };
            let mut out = Vec::new();
            let mut i = 0usize;
            while i < 8 {
                if i == comp_start {
                    out.extend_from_slice(b"::");
                    i = comp_end;
                    continue;
                }
                if i > 0 && i != comp_end {
                    out.push(b':');
                }
                out.extend_from_slice(format!("{:x}", words[i]).as_bytes());
                i += 1;
            }
            out
        }
    }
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
    format!("{w_str}, {d:02} {m_str} {y:04} {hh:02}:{mm:02}:{ss:02} GMT").into_bytes()
}

fn emit_diag(sys: &mut dyn Sys, stderr_path: Option<&[u8]>, msg: &[u8]) {
    if let Some(path) = stderr_path {
        if path == b"-" {
            let _ = sys.write_stdout(msg);
            return;
        }
        if let Ok(fd) = sys.open_write_target(path, true) {
            let _ = sys.write_fd(fd, msg);
            let _ = sys.close_fd(fd);
            return;
        }
    }
    emit_stderr(sys, msg);
}

fn emit_err_if_allowed(sys: &mut dyn Sys, spec: &TransferSpec, msg: &[u8]) {
    if !spec.silent || spec.show_error {
        emit_diag(sys, spec.stderr_path.as_deref(), msg);
    }
}

fn emit_verbose(sys: &mut dyn Sys, spec: &TransferSpec, msg: &[u8]) {
    if spec.verbose {
        emit_diag(sys, spec.stderr_path.as_deref(), msg);
    }
}

fn ensure_parent_dirs(sys: &mut dyn Sys, path: &[u8]) {
    let mut pos = 0usize;
    while let Some(rel) = path[pos..].iter().position(|&b| b == b'/') {
        let slash = pos + rel;
        if slash > 0 {
            let dir = &path[..slash];
            let _ = sys.mkdir(dir, 0o755);
        }
        pos = slash + 1;
    }
}

fn write_file_trunc(sys: &mut dyn Sys, path: &[u8], data: &[u8], create_dirs: bool) -> Result<(), i32> {
    if create_dirs {
        ensure_parent_dirs(sys, path);
    }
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

fn write_file_append(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_write_target(path, true)?;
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

// ---------------------------------------------------------------------------
// URL Parser & Normalizer
// ---------------------------------------------------------------------------

fn default_port_for_scheme(scheme: &[u8]) -> Option<u16> {
    match scheme {
        b"http" => Some(80),
        b"https" => Some(443),
        b"ftp" => Some(21),
        b"tftp" => Some(69),
        b"file" => Some(0),
        _ => None,
    }
}

fn is_supported_scheme(scheme: &[u8]) -> bool {
    matches!(scheme, b"file" | b"http" | b"https" | b"ftp" | b"tftp")
}

fn protocol_allowed(scheme: &[u8], proto_spec: Option<&[u8]>) -> bool {
    let Some(spec) = proto_spec else {
        return is_supported_scheme(scheme);
    };
    let mut allowed = is_supported_scheme(scheme);
    for raw_tok in spec.split(|&b| b == b',') {
        let tok = trim_ascii(raw_tok);
        if tok.is_empty() {
            continue;
        }
        if tok == b"all" || tok == b"+all" {
            allowed = is_supported_scheme(scheme);
        } else if tok == b"-all" {
            allowed = false;
        } else if let Some(name) = tok.strip_prefix(b"=") {
            allowed = name.eq_ignore_ascii_case(scheme);
        } else if let Some(name) = tok.strip_prefix(b"-") {
            if name.eq_ignore_ascii_case(scheme) {
                allowed = false;
            }
        } else if let Some(name) = tok.strip_prefix(b"+") {
            if name.eq_ignore_ascii_case(scheme) {
                allowed = is_supported_scheme(scheme);
            }
        } else if tok.eq_ignore_ascii_case(scheme) {
            allowed = is_supported_scheme(scheme);
        }
    }
    allowed
}

fn normalize_url_path(path: &[u8]) -> Vec<u8> {
    let had_trailing = path.ends_with(b"/");
    let mut segs: Vec<&[u8]> = Vec::new();
    for seg in path.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            segs.pop();
        } else {
            segs.push(seg);
        }
    }
    let mut out = Vec::with_capacity(path.len() + 1);
    for s in segs {
        out.push(b'/');
        out.extend_from_slice(s);
    }
    if out.is_empty() {
        out.push(b'/');
    } else if had_trailing && !out.ends_with(b"/") {
        out.push(b'/');
    }
    out
}

fn parse_port_u16(b: &[u8]) -> Option<u16> {
    if b.is_empty() || b.len() > 5 {
        return None;
    }
    let mut v = 0u32;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    if v == 0 || v > 65535 {
        None
    } else {
        Some(v as u16)
    }
}

fn parse_url(
    raw: &[u8],
    default_scheme: Option<&[u8]>,
    path_as_is: bool,
    disallow_user: bool,
) -> Result<ParsedUrl, i32> {
    if raw.is_empty() || raw.iter().any(|&b| b < 0x20 || b == 0x7f || b == b' ') {
        return Err(CURLE_URL_MALFORMAT);
    }

    let (scheme, rest) = if let Some(pos) = raw.windows(3).position(|w| w == b"://") {
        let sch = &raw[..pos];
        if sch.is_empty()
            || !sch[0].is_ascii_alphabetic()
            || !sch
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(CURLE_URL_MALFORMAT);
        }
        (ascii_lower(sch), &raw[pos + 3..])
    } else {
        let def = default_scheme
            .map(ascii_lower)
            .unwrap_or_else(|| b"http".to_vec());
        (def, raw)
    };

    if !is_supported_scheme(&scheme) {
        return Err(CURLE_UNSUPPORTED_PROTOCOL);
    }

    if scheme == b"file" {
        let path_part = if let Some(after_lh) = rest.strip_prefix(b"localhost") {
            if after_lh.is_empty() || after_lh.starts_with(b"/") {
                after_lh
            } else {
                rest
            }
        } else {
            if !rest.starts_with(b"/") {
                // Non-localhost host in file:// URL
                if let Some(slash) = rest.iter().position(|&b| b == b'/') {
                    let host = &rest[..slash];
                    if !host.is_empty() && !host.eq_ignore_ascii_case(b"localhost") {
                        return Err(CURLE_FILE_COULDNT_READ_FILE);
                    }
                    &rest[slash..]
                } else {
                    return Err(CURLE_URL_MALFORMAT);
                }
            } else {
                rest
            }
        };
        if path_part.is_empty() {
            return Err(CURLE_URL_MALFORMAT);
        }
        return Ok(ParsedUrl {
            scheme,
            username: None,
            password: None,
            host: b"localhost".to_vec(),
            is_ipv6: false,
            port: 0,
            port_explicit: false,
            path: path_part.to_vec(),
            query: None,
            fragment: None,
            ftp_type: None,
            tftp_mode: None,
        });
    }

    // Network schemes: split authority and path/query/fragment
    let auth_end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];

    if authority.is_empty() {
        return Err(CURLE_URL_MALFORMAT);
    }

    let (userinfo, hostport) = if let Some(at_pos) = authority.iter().rposition(|&b| b == b'@') {
        if disallow_user {
            return Err(CURLE_URL_MALFORMAT);
        }
        (Some(&authority[..at_pos]), &authority[at_pos + 1..])
    } else {
        (None, authority)
    };

    let (username, password) = if let Some(ui) = userinfo {
        if let Some(colon) = ui.iter().position(|&b| b == b':') {
            (
                Some(percent_decode(&ui[..colon])),
                Some(percent_decode(&ui[colon + 1..])),
            )
        } else {
            (Some(percent_decode(ui)), None)
        }
    } else {
        (None, None)
    };

    if hostport.is_empty() {
        return Err(CURLE_URL_MALFORMAT);
    }

    let (host, is_ipv6, port, port_explicit) = if hostport.starts_with(b"[") {
        let close = hostport
            .iter()
            .position(|&b| b == b']')
            .ok_or(CURLE_URL_MALFORMAT)?;
        let raw_v6 = &hostport[1..close];
        // Normalize %25 zone encoding if present
        let norm_v6 = if let Some(pct) = raw_v6.windows(3).position(|w| w == b"%25") {
            let mut v = raw_v6[..pct].to_vec();
            v.push(b'%');
            v.extend_from_slice(&raw_v6[pct + 3..]);
            v
        } else {
            raw_v6.to_vec()
        };
        if parse_ipv6(&norm_v6).is_none() {
            return Err(CURLE_URL_MALFORMAT);
        }
        let after_bracket = &hostport[close + 1..];
        let (p, exp) = if after_bracket.is_empty() {
            (
                default_port_for_scheme(&scheme).ok_or(CURLE_UNSUPPORTED_PROTOCOL)?,
                false,
            )
        } else if let Some(p_bytes) = after_bracket.strip_prefix(b":") {
            (parse_port_u16(p_bytes).ok_or(CURLE_URL_MALFORMAT)?, true)
        } else {
            return Err(CURLE_URL_MALFORMAT);
        };
        (norm_v6, true, p, exp)
    } else {
        if let Some(first_colon) = hostport.iter().position(|&b| b == b':') {
            if hostport[first_colon + 1..].contains(&b':') {
                return Err(CURLE_URL_MALFORMAT);
            }
            let h = &hostport[..first_colon];
            let p_bytes = &hostport[first_colon + 1..];
            if h.is_empty() {
                return Err(CURLE_URL_MALFORMAT);
            }
            let p = parse_port_u16(p_bytes).ok_or(CURLE_URL_MALFORMAT)?;
            (h.to_vec(), false, p, true)
        } else {
            let p = default_port_for_scheme(&scheme).ok_or(CURLE_UNSUPPORTED_PROTOCOL)?;
            (hostport.to_vec(), false, p, false)
        }
    };

    if host.is_empty() || host.iter().any(|&b| matches!(b, b'\\' | b'/' | b'?' | b'#')) {
        return Err(CURLE_URL_MALFORMAT);
    }

    // Split fragment, query, path
    let (before_frag, fragment) = if let Some(hash) = tail.iter().position(|&b| b == b'#') {
        (&tail[..hash], Some(tail[hash + 1..].to_vec()))
    } else {
        (tail, None)
    };
    let (raw_path, query) = if let Some(qpos) = before_frag.iter().position(|&b| b == b'?') {
        (&before_frag[..qpos], Some(before_frag[qpos + 1..].to_vec()))
    } else {
        (before_frag, None)
    };

    let mut path_vec = if raw_path.is_empty() {
        b"/".to_vec()
    } else if path_as_is {
        raw_path.to_vec()
    } else {
        normalize_url_path(raw_path)
    };

    let mut ftp_type = None;
    let mut tftp_mode = None;
    if scheme == b"ftp" {
        if let Some(semi) = path_vec.windows(6).rposition(|w| w.eq_ignore_ascii_case(b";type=")) {
            if semi + 7 == path_vec.len() {
                let t = path_vec[semi + 6].to_ascii_uppercase();
                if matches!(t, b'A' | b'I' | b'D') {
                    ftp_type = Some(t);
                    path_vec.truncate(semi);
                    if path_vec.is_empty() {
                        path_vec.push(b'/');
                    }
                }
            }
        }
    } else if scheme == b"tftp" {
        if let Some(semi) = path_vec.windows(6).rposition(|w| w.eq_ignore_ascii_case(b";mode=")) {
            let mode = ascii_lower(&path_vec[semi + 6..]);
            if mode == b"netascii" || mode == b"octet" {
                tftp_mode = Some(mode);
                path_vec.truncate(semi);
                if path_vec.is_empty() {
                    path_vec.push(b'/');
                }
            }
        }
    }

    Ok(ParsedUrl {
        scheme,
        username,
        password,
        host,
        is_ipv6,
        port,
        port_explicit,
        path: path_vec,
        query,
        fragment,
        ftp_type,
        tftp_mode,
    })
}

fn resolve_redirect_url(base: &ParsedUrl, location: &[u8], path_as_is: bool) -> Result<ParsedUrl, i32> {
    let loc = trim_ascii(location);
    if loc.windows(3).any(|w| w == b"://") {
        return parse_url(loc, None, path_as_is, false);
    }
    let mut combined = Vec::new();
    combined.extend_from_slice(&base.scheme);
    combined.extend_from_slice(b"://");
    if let Some(rest) = loc.strip_prefix(b"//") {
        combined.extend_from_slice(rest);
        return parse_url(&combined, None, path_as_is, false);
    }
    if let Some(u) = &base.username {
        combined.extend_from_slice(u);
        if let Some(p) = &base.password {
            combined.push(b':');
            combined.extend_from_slice(p);
        }
        combined.push(b'@');
    }
    combined.extend_from_slice(&base.authority_host_port());
    if loc.starts_with(b"/") {
        combined.extend_from_slice(loc);
    } else if loc.starts_with(b"?") {
        combined.extend_from_slice(&base.path);
        combined.extend_from_slice(loc);
    } else if loc.starts_with(b"#") {
        combined.extend_from_slice(&base.request_uri());
        combined.extend_from_slice(loc);
    } else {
        // Relative to base directory
        let dir_end = base
            .path
            .iter()
            .rposition(|&b| b == b'/')
            .map(|p| p + 1)
            .unwrap_or(1);
        combined.extend_from_slice(&base.path[..dir_end]);
        combined.extend_from_slice(loc);
    }
    parse_url(&combined, None, path_as_is, false)
}

fn append_url_query_params(url: &mut ParsedUrl, extra_params: &[Vec<u8>]) {
    if extra_params.is_empty() {
        return;
    }
    let mut q = url.query.take().unwrap_or_default();
    for item in extra_params {
        if !q.is_empty() {
            q.push(b'&');
        }
        q.extend_from_slice(item);
    }
    url.query = Some(q);
}

// ---------------------------------------------------------------------------
// Host Resolver (/etc/hosts -> IP literal -> RFC 1035 UDP DNS)
// ---------------------------------------------------------------------------

fn filter_addrs_by_family(addrs: Vec<IpAddr>, v4_only: bool, v6_only: bool) -> Vec<IpAddr> {
    addrs
        .into_iter()
        .filter(|ip| match ip {
            IpAddr::V4(_) => !v6_only,
            IpAddr::V6(_) => !v4_only,
        })
        .collect()
}

fn parse_ip_port_pair(s: &[u8], default_port: u16) -> Option<(IpAddr, u16)> {
    let s = trim_ascii(s);
    if s.starts_with(b"[") {
        let close = s.iter().position(|&b| b == b']')?;
        let ip = parse_ipv6(&s[1..close]).map(IpAddr::V6)?;
        let rest = &s[close + 1..];
        let port = if let Some(pb) = rest.strip_prefix(b":") {
            parse_port_u16(pb)?
        } else if rest.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((ip, port));
    }
    if let Some(ip) = parse_ipv6(s).map(IpAddr::V6) {
        return Some((ip, default_port));
    }
    if let Some(colon) = s.iter().position(|&b| b == b':') {
        let ip = parse_ipv4(&s[..colon]).map(IpAddr::V4)?;
        let port = parse_port_u16(&s[colon + 1..])?;
        return Some((ip, port));
    }
    parse_ipv4(s).map(|v4| (IpAddr::V4(v4), default_port))
}

fn check_resolve_override(
    entries: &[Vec<u8>],
    host: &[u8],
    port: u16,
) -> Option<Vec<IpAddr>> {
    for entry in entries {
        let e = entry.strip_prefix(b"+").unwrap_or(entry.as_slice());
        // Format: host:port:addr[,addr]...
        let Some(c1) = e.iter().position(|&b| b == b':') else {
            continue;
        };
        let eh = &e[..c1];
        let rest = &e[c1 + 1..];
        let Some(c2) = rest.iter().position(|&b| b == b':') else {
            continue;
        };
        let ep_bytes = &rest[..c2];
        let addrs_part = &rest[c2 + 1..];
        let port_match = ep_bytes == b"*"
            || parse_port_u16(ep_bytes).map(|p| p == port).unwrap_or(false);
        if !port_match {
            continue;
        }
        if eh == b"*" || eh.eq_ignore_ascii_case(host) {
            let mut out = Vec::new();
            for raw_addr in addrs_part.split(|&b| b == b',') {
                let a = trim_ascii(raw_addr);
                let clean = a
                    .strip_prefix(b"[")
                    .and_then(|x| x.strip_suffix(b"]"))
                    .unwrap_or(a);
                if let Some(v4) = parse_ipv4(clean) {
                    out.push(IpAddr::V4(v4));
                } else if let Some(v6) = parse_ipv6(clean) {
                    out.push(IpAddr::V6(v6));
                }
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
    }
    None
}

fn udp_dns_query(
    sys: &mut dyn Sys,
    ns: IpAddr,
    ns_port: u16,
    qname: &[u8],
    qtype: u16,
    timeout_ms: u32,
) -> Vec<DnsAnswer> {
    let domain = match ns {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let Ok(fd) = sys.net_socket(domain, SOCK_DGRAM, 0) else {
        return Vec::new();
    };
    let _ = sys.net_set_timeout_ms(fd, timeout_ms, timeout_ms);
    let mut rnd = [0u8; 2];
    let txid = if sys.getrandom(&mut rnd).is_ok() {
        u16::from_be_bytes(rnd)
    } else {
        0x4242
    };
    let Ok(pkt) = encode_dns_query(txid, qname, qtype) else {
        let _ = sys.close_fd(fd);
        return Vec::new();
    };
    let send_res = match ns {
        IpAddr::V4(ip) => sys.net_sendto_v4(fd, &pkt, 0, SockAddrIn4 { ip, port: ns_port }),
        IpAddr::V6(ip) => sys.net_sendto_v6(
            fd,
            &pkt,
            0,
            SockAddrIn6 {
                ip,
                port: ns_port,
                flowinfo: 0,
                scope_id: 0,
            },
        ),
    };
    if send_res.is_err() {
        let _ = sys.close_fd(fd);
        return Vec::new();
    }
    let mut resp = [0u8; 2048];
    let res = match sys.net_recvfrom(fd, &mut resp, 0, timeout_ms) {
        Ok((n, _, _)) => decode_dns_response(&resp[..n], txid).unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let _ = sys.close_fd(fd);
    res
}

fn resolve_host(
    sys: &mut dyn Sys,
    spec: &TransferSpec,
    host: &[u8],
    port: u16,
) -> Result<Vec<IpAddr>, i32> {
    if let Some(addrs) = check_resolve_override(&spec.resolve_entries, host, port) {
        let filtered = filter_addrs_by_family(addrs, spec.ipv4_only, spec.ipv6_only);
        if !filtered.is_empty() {
            return Ok(filtered);
        }
    }

    // 1. Check /etc/hosts
    if let Ok(hosts_bytes) = sys.read_file(b"/etc/hosts") {
        let from_hosts = filter_addrs_by_family(
            lookup_etc_hosts(&hosts_bytes, host),
            spec.ipv4_only,
            spec.ipv6_only,
        );
        if !from_hosts.is_empty() {
            return Ok(from_hosts);
        }
    }

    // 2. Check IPv4 / IPv6 literal
    if let Some(v4) = parse_ipv4(host) {
        let filtered = filter_addrs_by_family(vec![IpAddr::V4(v4)], spec.ipv4_only, spec.ipv6_only);
        if !filtered.is_empty() {
            return Ok(filtered);
        }
        return Err(CURLE_COULDNT_RESOLVE_HOST);
    }
    if let Some(v6) = parse_ipv6(host) {
        let filtered = filter_addrs_by_family(vec![IpAddr::V6(v6)], spec.ipv4_only, spec.ipv6_only);
        if !filtered.is_empty() {
            return Ok(filtered);
        }
        return Err(CURLE_COULDNT_RESOLVE_HOST);
    }

    // 3. UDP RFC 1035 DNS query to --dns-servers or /etc/resolv.conf nameservers
    let mut nameservers: Vec<(IpAddr, u16)> = Vec::new();
    let mut search_domains: Vec<Vec<u8>> = Vec::new();
    let mut ndots: u8 = 1;

    if let Some(ds) = &spec.dns_servers {
        for raw in ds.split(|&b| b == b',') {
            if let Some(pair) = parse_ip_port_pair(raw, 53) {
                nameservers.push(pair);
            }
        }
    }
    if nameservers.is_empty() {
        if let Ok(rc_bytes) = sys.read_file(b"/etc/resolv.conf") {
            let conf = parse_resolv_conf(&rc_bytes);
            for ns in conf.nameservers {
                nameservers.push((ns, 53));
            }
            search_domains = conf.search;
            ndots = conf.ndots;
        }
    }
    if nameservers.is_empty() {
        nameservers.push((IpAddr::V4([127, 0, 0, 1]), 53));
    }

    let mut candidate_names: Vec<Vec<u8>> = Vec::new();
    let dot_count = host.iter().filter(|&&b| b == b'.').count();
    if host.ends_with(b".") || dot_count >= ndots as usize {
        candidate_names.push(host.to_vec());
        if !host.ends_with(b".") {
            for dom in &search_domains {
                let mut fqdn = host.to_vec();
                fqdn.push(b'.');
                fqdn.extend_from_slice(dom);
                candidate_names.push(fqdn);
            }
        }
    } else {
        for dom in &search_domains {
            let mut fqdn = host.to_vec();
            fqdn.push(b'.');
            fqdn.extend_from_slice(dom);
            candidate_names.push(fqdn);
        }
        candidate_names.push(host.to_vec());
    }

    let dns_timeout_ms = spec.connect_timeout_ms.min(5000).max(500);
    let mut resolved = Vec::new();
    for qname in &candidate_names {
        for &(ns_ip, ns_port) in &nameservers {
            if !spec.ipv6_only {
                let ans = udp_dns_query(sys, ns_ip, ns_port, qname, QTYPE_A, dns_timeout_ms);
                for a in ans {
                    if let DnsAnswer::A(ip) = a {
                        let addr = IpAddr::V4(ip);
                        if !resolved.contains(&addr) {
                            resolved.push(addr);
                        }
                    }
                }
            }
            if !spec.ipv4_only && (spec.ipv6_only || resolved.is_empty()) {
                let ans = udp_dns_query(sys, ns_ip, ns_port, qname, QTYPE_AAAA, dns_timeout_ms);
                for a in ans {
                    if let DnsAnswer::Aaaa(ip) = a {
                        let addr = IpAddr::V6(ip);
                        if !resolved.contains(&addr) {
                            resolved.push(addr);
                        }
                    }
                }
            }
            if !resolved.is_empty() {
                return Ok(resolved);
            }
        }
    }

    Err(CURLE_COULDNT_RESOLVE_HOST)
}

fn apply_connect_to(entries: &[Vec<u8>], host: &[u8], port: u16) -> (Vec<u8>, u16) {
    for entry in entries {
        // HOST1:PORT1:HOST2:PORT2 (simplified split handling IPv6 brackets if needed)
        let parts: Vec<&[u8]> = entry.split(|&b| b == b':').collect();
        if parts.len() == 4 {
            let h1 = parts[0];
            let p1 = parts[1];
            let h2 = parts[2];
            let p2 = parts[3];
            let h_match = h1.is_empty() || h1.eq_ignore_ascii_case(host);
            let p_match = p1.is_empty() || parse_port_u16(p1).map(|p| p == port).unwrap_or(false);
            if h_match && p_match {
                let new_host = if h2.is_empty() {
                    host.to_vec()
                } else {
                    h2.to_vec()
                };
                let new_port = if p2.is_empty() {
                    port
                } else {
                    parse_port_u16(p2).unwrap_or(port)
                };
                return (new_host, new_port);
            }
        }
    }
    (host.to_vec(), port)
}

// ---------------------------------------------------------------------------
// Socket I/O & Transport Abstraction (Plain TCP/Unix & TLS 1.3)
// ---------------------------------------------------------------------------

struct SocketIo<'a, 's> {
    sys: &'a RefCell<&'s mut dyn Sys>,
    fd: i32,
}

impl<'a, 's> SocketIo<'a, 's> {
    fn new(sys: &'a RefCell<&'s mut dyn Sys>, fd: i32) -> Self {
        Self { sys, fd }
    }
}

impl Drop for SocketIo<'_, '_> {
    fn drop(&mut self) {
        if self.fd >= 0 {
            if let Ok(mut s) = self.sys.try_borrow_mut() {
                let _ = s.net_shutdown(self.fd, SHUT_RDWR);
                let _ = s.close_fd(self.fd);
            }
            self.fd = -1;
        }
    }
}

impl TlsIo for SocketIo<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.sys.borrow_mut().read_fd(self.fd, buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.sys.borrow_mut().write_fd(self.fd, buf)
    }
}

enum Transport<'a, 's> {
    Plain(SocketIo<'a, 's>),
    Tls(Tls13ClientStream<SocketIo<'a, 's>>),
}

impl<'a, 's> Transport<'a, 's> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        match self {
            Transport::Plain(io) => io.read(buf),
            Transport::Tls(tls) => match tls.read(buf) {
                Ok(n) => Ok(n),
                Err(TlsError::Io(e)) => Err(e),
                Err(_) => Err(5), // EIO
            },
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        match self {
            Transport::Plain(io) => io.write_all(buf),
            Transport::Tls(tls) => match tls.write_all(buf) {
                Ok(()) => Ok(()),
                Err(TlsError::Io(e)) => Err(e),
                Err(_) => Err(5),
            },
        }
    }

    fn close_cleanly(&mut self) {
        if let Transport::Tls(tls) = self {
            let _ = tls.close_notify();
        }
    }
}

fn connect_tcp_addrs(
    sys: &mut dyn Sys,
    addrs: &[IpAddr],
    port: u16,
    timeout_ms: u32,
    io_timeout_ms: u32,
) -> Result<(i32, IpAddr), i32> {
    let mut last_err = CURLE_COULDNT_CONNECT;
    for &addr in addrs {
        let domain = match addr {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        let fd = match sys.net_socket(domain, SOCK_STREAM, 0) {
            Ok(fd) => fd,
            Err(_) => continue,
        };
        if io_timeout_ms > 0 {
            let _ = sys.net_set_timeout_ms(fd, io_timeout_ms, io_timeout_ms);
        }
        let conn_res = match addr {
            IpAddr::V4(ip) => sys.net_connect_v4(fd, SockAddrIn4 { ip, port }, timeout_ms),
            IpAddr::V6(ip) => sys.net_connect_v6(
                fd,
                SockAddrIn6 {
                    ip,
                    port,
                    flowinfo: 0,
                    scope_id: 0,
                },
                timeout_ms,
            ),
        };
        match conn_res {
            Ok(()) => return Ok((fd, addr)),
            Err(e) => {
                let _ = sys.close_fd(fd);
                if e == ETIMEDOUT || e == EINPROGRESS {
                    last_err = CURLE_OPERATION_TIMEDOUT;
                } else {
                    last_err = CURLE_COULDNT_CONNECT;
                }
            }
        }
    }
    Err(last_err)
}

fn connect_unix(sys: &mut dyn Sys, path: &[u8], io_timeout_ms: u32) -> Result<i32, i32> {
    let fd = sys
        .unix_socket_connect(path, 2)
        .map_err(|_| CURLE_COULDNT_CONNECT)?;
    if io_timeout_ms > 0 {
        let _ = sys.net_set_timeout_ms(fd, io_timeout_ms, io_timeout_ms);
    }
    Ok(fd)
}

fn load_ca_pem(sys: &dyn Sys, spec: &TransferSpec) -> Result<Vec<u8>, i32> {
    if spec.insecure {
        return Ok(Vec::new());
    }
    if let Some(path) = &spec.cacert {
        return sys.read_file(path).map_err(|_| CURLE_SSL_CACERT_BADFILE);
    }
    if let Some(dir) = &spec.capath {
        if let Ok(entries) = sys.read_dir(dir) {
            let mut combined = Vec::new();
            for (name, _) in entries {
                let mut p = dir.clone();
                if !p.ends_with(b"/") {
                    p.push(b'/');
                }
                p.extend_from_slice(&name);
                if let Ok(data) = sys.read_file(&p) {
                    combined.extend_from_slice(&data);
                    if !combined.ends_with(b"\n") {
                        combined.push(b'\n');
                    }
                }
            }
            if !combined.is_empty() {
                return Ok(combined);
            }
        }
    }
    if let Some(env_ca) = sys.env_var(b"CURL_CA_BUNDLE") {
        if !env_ca.is_empty() {
            if let Ok(data) = sys.read_file(&env_ca) {
                return Ok(data);
            }
        }
    }
    if let Some(env_ca) = sys.env_var(b"SSL_CERT_FILE") {
        if !env_ca.is_empty() {
            if let Ok(data) = sys.read_file(&env_ca) {
                return Ok(data);
            }
        }
    }
    for default_path in [
        b"/etc/ssl/certs/ca-certificates.crt".as_slice(),
        b"/etc/pki/tls/certs/ca-bundle.crt".as_slice(),
    ] {
        if let Ok(data) = sys.read_file(default_path) {
            return Ok(data);
        }
    }
    Ok(Vec::new())
}

fn map_tls_error(err: TlsError) -> i32 {
    match err {
        TlsError::Certificate(_) => CURLE_PEER_FAILED_VERIFICATION,
        TlsError::Alert(_, code) if (42..=49).contains(&code) => CURLE_PEER_FAILED_VERIFICATION,
        _ => CURLE_SSL_CONNECT_ERROR,
    }
}

fn wrap_tls<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    io: SocketIo<'a, 's>,
    server_name: &[u8],
    spec: &TransferSpec,
) -> Result<Tls13ClientStream<SocketIo<'a, 's>>, i32> {
    let (ca_pem, now_sec, rand64) = {
        let mut sys = sys_cell.borrow_mut();
        let ca_pem = load_ca_pem(*sys, spec)?;
        let now_sec = sys.clock_realtime_sec().unwrap_or(0);
        let mut rand64 = [0u8; 64];
        if sys.getrandom(&mut rand64).is_err() {
            for (idx, b) in rand64.iter_mut().enumerate() {
                *b = ((idx * 37 + 17) & 0xff) as u8;
            }
        }
        (ca_pem, now_sec, rand64)
    };
    let alpn = if spec.no_alpn {
        Vec::new()
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let cfg = TlsConfig {
        server_name: server_name.to_vec(),
        ca_pem,
        insecure: spec.insecure,
        alpn,
        now_unix_sec: now_sec,
    };
    Tls13ClientStream::connect(io, &cfg, &rand64).map_err(map_tls_error)
}

// ---------------------------------------------------------------------------
// Raw RFC 1951 Deflate Fallback (when Content-Encoding: deflate lacks zlib hdr)
// ---------------------------------------------------------------------------

struct RawBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u8,
}

impl<'a> RawBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }

    fn ensure(&mut self, n: u8) -> Result<(), ()> {
        while self.bitcnt < n {
            if self.pos >= self.data.len() {
                return Err(());
            }
            self.bitbuf |= (self.data[self.pos] as u32) << self.bitcnt;
            self.pos += 1;
            self.bitcnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, ()> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let v = self.bitbuf & ((1u32 << n) - 1);
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(v)
    }

    fn align_byte(&mut self) {
        let drop = self.bitcnt & 7;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }

    fn read_aligned_byte(&mut self) -> Result<u8, ()> {
        if self.bitcnt >= 8 {
            let b = (self.bitbuf & 0xff) as u8;
            self.bitbuf >>= 8;
            self.bitcnt -= 8;
            Ok(b)
        } else if self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            Ok(b)
        } else {
            Err(())
        }
    }

    fn read_aligned_u16(&mut self) -> Result<u16, ()> {
        let lo = self.read_aligned_byte()? as u16;
        let hi = self.read_aligned_byte()? as u16;
        Ok(lo | (hi << 8))
    }
}

struct RawHuffTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl RawHuffTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, ()> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize > 15 {
                return Err(());
            }
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut offs = [0u16; 16];
        let mut sum = 0u16;
        for bits in 1..=15 {
            offs[bits] = sum;
            sum = sum.checked_add(counts[bits]).ok_or(())?;
        }
        let mut symbols = vec![0u16; sum as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offs[len as usize] as usize;
                offs[len as usize] += 1;
                symbols[idx] = sym as u16;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut RawBitReader<'_>) -> Result<u16, ()> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=15 {
            code |= br.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return self
                    .symbols
                    .get((index + (code - first)) as usize)
                    .copied()
                    .ok_or(());
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(())
    }
}

fn raw_deflate_decompress(src: &[u8], max_out: usize) -> Result<Vec<u8>, ()> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut br = RawBitReader::new(src);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_aligned_u16()? as usize;
                let nlen = br.read_aligned_u16()?;
                if (len as u16) ^ nlen != 0xffff {
                    return Err(());
                }
                if out.len().saturating_add(len) > max_out {
                    return Err(());
                }
                for _ in 0..len {
                    out.push(br.read_aligned_byte()?);
                }
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    let mut ll = [0u8; 288];
                    ll[0..144].fill(8);
                    ll[144..256].fill(9);
                    ll[256..280].fill(7);
                    ll[280..288].fill(8);
                    let dl = [5u8; 32];
                    (RawHuffTree::from_lengths(&ll)?, RawHuffTree::from_lengths(&dl)?)
                } else {
                    let hlit = br.read_bits(5)? as usize + 257;
                    let hdist = br.read_bits(5)? as usize + 1;
                    let hclen = br.read_bits(4)? as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
                    }
                    let cl_tree = RawHuffTree::from_lengths(&cl_lens)?;
                    let total = hlit + hdist;
                    let mut lens = Vec::with_capacity(total);
                    while lens.len() < total {
                        let sym = cl_tree.decode(&mut br)?;
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let prev = *lens.last().ok_or(())?;
                                let rep = br.read_bits(2)? as usize + 3;
                                for _ in 0..rep {
                                    lens.push(prev);
                                }
                            }
                            17 => {
                                let rep = br.read_bits(3)? as usize + 3;
                                for _ in 0..rep {
                                    lens.push(0);
                                }
                            }
                            18 => {
                                let rep = br.read_bits(7)? as usize + 11;
                                for _ in 0..rep {
                                    lens.push(0);
                                }
                            }
                            _ => return Err(()),
                        }
                    }
                    if lens.len() != total {
                        return Err(());
                    }
                    (
                        RawHuffTree::from_lengths(&lens[..hlit])?,
                        RawHuffTree::from_lengths(&lens[hlit..])?,
                    )
                };
                loop {
                    let sym = lit_tree.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(());
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = (sym as usize).checked_sub(257).ok_or(())?;
                        if lidx >= LEN_BASE.len() {
                            return Err(());
                        }
                        let length =
                            LEN_BASE[lidx] as usize + br.read_bits(LEN_EXTRA[lidx])? as usize;
                        let dsym = dist_tree.decode(&mut br)? as usize;
                        if dsym >= DIST_BASE.len() {
                            return Err(());
                        }
                        let dist =
                            DIST_BASE[dsym] as usize + br.read_bits(DIST_EXTRA[dsym])? as usize;
                        if dist == 0 || dist > out.len() || out.len().saturating_add(length) > max_out
                        {
                            return Err(());
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err(()),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

fn decompress_http_body(body: &[u8], encoding: &[u8]) -> Result<Vec<u8>, i32> {
    let enc = ascii_lower(trim_ascii(encoding));
    if enc.is_empty() || enc == b"identity" {
        return Ok(body.to_vec());
    }
    if enc == b"gzip" || enc == b"x-gzip" {
        return gzip_decompress_bytes(body).map_err(|_| CURLE_BAD_CONTENT_ENCODING);
    }
    if enc == b"deflate" {
        if let Ok(dec) = zlib_decompress(body, 256 * 1024 * 1024) {
            return Ok(dec);
        }
        return raw_deflate_decompress(body, 256 * 1024 * 1024)
            .map_err(|_| CURLE_BAD_CONTENT_ENCODING);
    }
    Ok(body.to_vec())
}

// ---------------------------------------------------------------------------
// HTTP Request / Response / Chunked / Proxy / Cookie / Redirects
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct HttpResponse {
    status_code: u16,
    raw_headers: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if i + 3 < buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i + 4, 4));
        }
        if &buf[i..i + 2] == b"\n\n" {
            return Some((i + 2, 2));
        }
        i += 1;
    }
    None
}

fn parse_http_headers(raw: &[u8]) -> Result<(u16, Vec<(Vec<u8>, Vec<u8>)>), i32> {
    let mut lines = raw.split(|&b| b == b'\n');
    let first = lines.next().ok_or(CURLE_RECV_ERROR)?;
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    if !first.starts_with(b"HTTP/") {
        return Err(CURLE_WEIRD_SERVER_REPLY);
    }
    let after_ver = first
        .iter()
        .position(|&b| b == b' ')
        .map(|p| trim_ascii(&first[p + 1..]))
        .ok_or(CURLE_WEIRD_SERVER_REPLY)?;
    let code_end = after_ver
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(after_ver.len());
    if code_end != 3 {
        return Err(CURLE_WEIRD_SERVER_REPLY);
    }
    let status = parse_u64_ascii(&after_ver[..3]).ok_or(CURLE_WEIRD_SERVER_REPLY)? as u16;
    let mut headers = Vec::new();
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = ascii_lower(trim_ascii(&line[..colon]));
            let val = trim_ascii(&line[colon + 1..]).to_vec();
            headers.push((name, val));
        }
    }
    Ok((status, headers))
}

fn header_get<'a>(headers: &'a [(Vec<u8>, Vec<u8>)], name: &[u8]) -> Option<&'a [u8]> {
    let lower = ascii_lower(name);
    headers
        .iter()
        .rfind(|(k, _)| k == &lower)
        .map(|(_, v)| v.as_slice())
}

fn decode_chunked_body(data: &[u8]) -> Result<(Vec<u8>, bool), i32> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_rel = match data[pos..].iter().position(|&b| b == b'\n') {
            Some(p) => p,
            None => return Ok((out, false)),
        };
        let mut line = &data[pos..pos + line_rel];
        if let Some(s) = line.strip_suffix(b"\r") {
            line = s;
        }
        let size_hex = if let Some(semi) = line.iter().position(|&b| b == b';') {
            trim_ascii(&line[..semi])
        } else {
            trim_ascii(line)
        };
        if size_hex.is_empty() {
            return Err(CURLE_RECV_ERROR);
        }
        let mut chunk_size = 0usize;
        for &b in size_hex {
            let d = hex_val(b).ok_or(CURLE_RECV_ERROR)? as usize;
            chunk_size = chunk_size
                .checked_mul(16)
                .and_then(|v| v.checked_add(d))
                .ok_or(CURLE_RECV_ERROR)?;
        }
        pos += line_rel + 1;
        if chunk_size == 0 {
            // Look for terminating blank line after optional trailers
            if pos >= data.len() {
                return Ok((out, false));
            }
            if data[pos..].starts_with(b"\r\n") || data[pos..].starts_with(b"\n") {
                return Ok((out, true));
            }
            if find_header_end(&data[pos..]).is_some() {
                return Ok((out, true));
            }
            return Ok((out, false));
        }
        if pos + chunk_size > data.len() {
            return Ok((out, false));
        }
        out.extend_from_slice(&data[pos..pos + chunk_size]);
        pos += chunk_size;
        if pos >= data.len() {
            return Ok((out, false));
        }
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if data[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            return Err(CURLE_RECV_ERROR);
        }
    }
}

fn read_http_response(
    transport: &mut Transport<'_, '_>,
    is_head: bool,
    allow_http09: bool,
    ignore_content_length: bool,
    raw_mode: bool,
    max_filesize: Option<u64>,
) -> Result<HttpResponse, i32> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];

    let (status_code, raw_headers, headers, mut leftover) = loop {
        // Check if we have header terminator
        if let Some((hdr_end, _)) = find_header_end(&buf) {
            if buf.starts_with(b"HTTP/") {
                let (code, hdrs) = parse_http_headers(&buf[..hdr_end])?;
                if (100..200).contains(&code) && code != 101 {
                    buf.drain(..hdr_end);
                    continue;
                }
                let raw_hdrs = buf[..hdr_end].to_vec();
                let rem = buf[hdr_end..].to_vec();
                break (code, raw_hdrs, hdrs, rem);
            } else if allow_http09 {
                let mut rest = buf;
                loop {
                    match transport.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => rest.extend_from_slice(&chunk[..n]),
                        Err(_) => return Err(CURLE_RECV_ERROR),
                    }
                }
                return Ok(HttpResponse {
                    status_code: 200,
                    raw_headers: Vec::new(),
                    headers: Vec::new(),
                    body: rest,
                });
            } else {
                return Err(CURLE_WEIRD_SERVER_REPLY);
            }
        }
        if buf.len() > 262_144 {
            return Err(CURLE_WEIRD_SERVER_REPLY);
        }
        match transport.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(CURLE_GOT_NOTHING);
                }
                if allow_http09 && !buf.starts_with(b"HTTP/") {
                    return Ok(HttpResponse {
                        status_code: 200,
                        raw_headers: Vec::new(),
                        headers: Vec::new(),
                        body: buf,
                    });
                }
                return Err(CURLE_WEIRD_SERVER_REPLY);
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    };

    if is_head || status_code == 204 || status_code == 304 {
        return Ok(HttpResponse {
            status_code,
            raw_headers,
            headers,
            body: Vec::new(),
        });
    }

    let is_chunked = !raw_mode
        && header_get(&headers, b"transfer-encoding")
            .map(|v| ascii_lower(v).windows(7).any(|w| w == b"chunked"))
            .unwrap_or(false);

    let content_length = if is_chunked || ignore_content_length {
        None
    } else {
        header_get(&headers, b"content-length").and_then(parse_u64_ascii)
    };

    if let (Some(max_f), Some(cl)) = (max_filesize, content_length) {
        if cl > max_f {
            return Err(CURLE_FILESIZE_EXCEEDED);
        }
    }

    let body = if is_chunked {
        loop {
            let (decoded, done) = decode_chunked_body(&leftover)?;
            if let Some(max_f) = max_filesize {
                if decoded.len() as u64 > max_f {
                    return Err(CURLE_FILESIZE_EXCEEDED);
                }
            }
            if done {
                break decoded;
            }
            match transport.read(&mut chunk) {
                Ok(0) => return Err(CURLE_PARTIAL_FILE),
                Ok(n) => leftover.extend_from_slice(&chunk[..n]),
                Err(_) => return Err(CURLE_RECV_ERROR),
            }
        }
    } else if let Some(cl) = content_length {
        let target = cl as usize;
        while leftover.len() < target {
            match transport.read(&mut chunk) {
                Ok(0) => return Err(CURLE_PARTIAL_FILE),
                Ok(n) => {
                    leftover.extend_from_slice(&chunk[..n]);
                    if let Some(max_f) = max_filesize {
                        if leftover.len() as u64 > max_f {
                            return Err(CURLE_FILESIZE_EXCEEDED);
                        }
                    }
                }
                Err(_) => return Err(CURLE_RECV_ERROR),
            }
        }
        leftover.truncate(target);
        leftover
    } else {
        loop {
            if let Some(max_f) = max_filesize {
                if leftover.len() as u64 > max_f {
                    return Err(CURLE_FILESIZE_EXCEEDED);
                }
            }
            match transport.read(&mut chunk) {
                Ok(0) => break leftover,
                Ok(n) => leftover.extend_from_slice(&chunk[..n]),
                Err(_) => return Err(CURLE_RECV_ERROR),
            }
        }
    };

    Ok(HttpResponse {
        status_code,
        raw_headers,
        headers,
        body,
    })
}

fn read_data_spec_bytes(sys: &mut dyn Sys, item: &DataItem) -> Result<Vec<u8>, i32> {
    match item.kind {
        DataKind::Raw => Ok(item.val.clone()),
        DataKind::Binary | DataKind::Json => {
            if let Some(path) = item.val.strip_prefix(b"@") {
                read_input_or_stdin(path, sys).map_err(|_| CURLE_READ_ERROR)
            } else {
                Ok(item.val.clone())
            }
        }
        DataKind::Ascii => {
            if let Some(path) = item.val.strip_prefix(b"@") {
                let raw = read_input_or_stdin(path, sys).map_err(|_| CURLE_READ_ERROR)?;
                let filtered: Vec<u8> = raw
                    .into_iter()
                    .filter(|&b| b != b'\r' && b != b'\n')
                    .collect();
                Ok(filtered)
            } else {
                Ok(item.val.clone())
            }
        }
        DataKind::UrlEncode => {
            let raw = &item.val;
            if let Some(at_pos) = raw.iter().position(|&b| b == b'@') {
                let name = &raw[..at_pos];
                let path = &raw[at_pos + 1..];
                let file_bytes = read_input_or_stdin(path, sys).map_err(|_| CURLE_READ_ERROR)?;
                let enc = percent_encode_component(&file_bytes);
                if name.is_empty() {
                    Ok(enc)
                } else {
                    let mut out = name.to_vec();
                    out.push(b'=');
                    out.extend_from_slice(&enc);
                    Ok(out)
                }
            } else if let Some(eq_pos) = raw.iter().position(|&b| b == b'=') {
                let name = &raw[..eq_pos];
                let val = &raw[eq_pos + 1..];
                let enc = percent_encode_component(val);
                if name.is_empty() {
                    Ok(enc)
                } else {
                    let mut out = name.to_vec();
                    out.push(b'=');
                    out.extend_from_slice(&enc);
                    Ok(out)
                }
            } else {
                Ok(percent_encode_component(raw))
            }
        }
    }
}

fn build_multipart_body(
    sys: &mut dyn Sys,
    items: &[FormItem],
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let mut rnd = [0u8; 8];
    let _ = sys.getrandom(&mut rnd);
    let mut boundary = b"----rustboxcurl".to_vec();
    for b in rnd {
        boundary.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    let mut body = Vec::new();
    for item in items {
        let eq = item
            .spec
            .iter()
            .position(|&b| b == b'=')
            .ok_or(CURLE_FAILED_INIT)?;
        let name = &item.spec[..eq];
        let mut val = &item.spec[eq + 1..];

        body.extend_from_slice(b"--");
        body.extend_from_slice(&boundary);
        body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        body.extend_from_slice(name);
        body.push(b'"');

        if !item.literal && (val.starts_with(b"@") || val.starts_with(b"<")) {
            let is_file_upload = val.starts_with(b"@");
            val = &val[1..];
            // Optional ;type= and ;filename=
            let mut ctype: Option<&[u8]> = None;
            let mut custom_fname: Option<&[u8]> = None;
            let mut path = val;
            if let Some(semi) = val.iter().position(|&b| b == b';') {
                path = &val[..semi];
                for part in val[semi + 1..].split(|&b| b == b';') {
                    if let Some(t) = part.strip_prefix(b"type=") {
                        ctype = Some(t);
                    } else if let Some(f) = part.strip_prefix(b"filename=") {
                        custom_fname = Some(f);
                    }
                }
            }
            let content = read_input_or_stdin(path, sys).map_err(|_| CURLE_READ_ERROR)?;
            if is_file_upload {
                let fname = custom_fname.unwrap_or_else(|| {
                    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
                });
                body.extend_from_slice(b"; filename=\"");
                body.extend_from_slice(fname);
                body.push(b'"');
            }
            body.extend_from_slice(b"\r\n");
            if let Some(ct) = ctype {
                body.extend_from_slice(b"Content-Type: ");
                body.extend_from_slice(ct);
                body.extend_from_slice(b"\r\n");
            } else if is_file_upload {
                body.extend_from_slice(b"Content-Type: application/octet-stream\r\n");
            }
            body.extend_from_slice(b"\r\n");
            body.extend_from_slice(&content);
            body.extend_from_slice(b"\r\n");
        } else {
            body.extend_from_slice(b"\r\n\r\n");
            body.extend_from_slice(val);
            body.extend_from_slice(b"\r\n");
        }
    }
    body.extend_from_slice(b"--");
    body.extend_from_slice(&boundary);
    body.extend_from_slice(b"--\r\n");
    Ok((boundary, body))
}

fn host_matches_noproxy(host: &[u8], noproxy: &[u8]) -> bool {
    for raw_pat in noproxy.split(|&b| b == b',') {
        let pat = trim_ascii(raw_pat);
        if pat.is_empty() {
            continue;
        }
        if pat == b"*" {
            return true;
        }
        let pat_clean = pat.strip_prefix(b".").unwrap_or(pat);
        if host.eq_ignore_ascii_case(pat_clean) {
            return true;
        }
        if host.len() > pat_clean.len() {
            let off = host.len() - pat_clean.len();
            if host[off - 1] == b'.' && host[off..].eq_ignore_ascii_case(pat_clean) {
                return true;
            }
        }
    }
    false
}

fn select_proxy(sys: &dyn Sys, spec: &TransferSpec, target: &ParsedUrl) -> Option<(Vec<u8>, bool)> {
    let noproxy = spec
        .noproxy
        .clone()
        .or_else(|| sys.env_var(b"no_proxy"))
        .or_else(|| sys.env_var(b"NO_PROXY"));
    if let Some(np) = noproxy {
        if host_matches_noproxy(&target.host, &np) {
            return None;
        }
    }
    if let Some(p) = &spec.proxy10 {
        if p.is_empty() {
            return None;
        }
        return Some((p.clone(), true));
    }
    if let Some(p) = &spec.proxy {
        if p.is_empty() {
            return None;
        }
        return Some((p.clone(), false));
    }
    let env_proxy = if target.scheme == b"https" {
        sys.env_var(b"https_proxy").or_else(|| sys.env_var(b"HTTPS_PROXY"))
    } else {
        sys.env_var(b"http_proxy").or_else(|| sys.env_var(b"HTTP_PROXY"))
    }
    .or_else(|| sys.env_var(b"all_proxy"))
    .or_else(|| sys.env_var(b"ALL_PROXY"));
    env_proxy.filter(|p| !p.is_empty()).map(|p| (p, false))
}

fn parse_proxy_url(raw: &[u8]) -> Result<ParsedUrl, i32> {
    let mut url = parse_url(raw, Some(b"http"), true, false).map_err(|_| CURLE_COULDNT_RESOLVE_PROXY)?;
    if !raw.windows(3).any(|w| w == b"://") && !url.port_explicit {
        url.port = 1080;
    } else if !url.port_explicit && url.scheme == b"http" && !raw.contains(&b':') {
        url.port = 1080;
    }
    Ok(url)
}

fn expand_user_headers(sys: &mut dyn Sys, raw_headers: &[Vec<u8>]) -> Result<Vec<(Vec<u8>, Option<Vec<u8>>)>, i32> {
    let mut out = Vec::new();
    for h in raw_headers {
        if let Some(path) = h.strip_prefix(b"@") {
            let data = read_input_or_stdin(path, sys).map_err(|_| CURLE_READ_ERROR)?;
            for line in data.split(|&b| b == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if trim_ascii(line).is_empty() {
                    continue;
                }
                parse_single_user_header(line, &mut out);
            }
        } else {
            parse_single_user_header(h, &mut out);
        }
    }
    Ok(out)
}

fn parse_single_user_header(h: &[u8], out: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>) {
    if let Some(colon) = h.iter().position(|&b| b == b':') {
        let name = trim_ascii(&h[..colon]).to_vec();
        let val = trim_ascii(&h[colon + 1..]);
        if val.is_empty() {
            // Suppress header
            out.push((name, None));
        } else {
            out.push((name, Some(val.to_vec())));
        }
    } else if let Some(semi) = h.iter().position(|&b| b == b';') {
        // curl "-H 'Header;'" sends empty header value
        let name = trim_ascii(&h[..semi]).to_vec();
        out.push((name, Some(Vec::new())));
    }
}

fn collect_request_cookies(
    sys: &dyn Sys,
    cookie_specs: &[Vec<u8>],
    jar: &[(Vec<u8>, Vec<u8>)],
    junk_session: bool,
) -> Option<Vec<u8>> {
    let mut pairs: Vec<u8> = Vec::new();
    for spec in cookie_specs {
        if spec.contains(&b'=') {
            if !pairs.is_empty() {
                pairs.extend_from_slice(b"; ");
            }
            pairs.extend_from_slice(spec);
        } else if let Ok(data) = sys.read_file(spec) {
            // Netscape cookie jar format
            for raw_line in data.split(|&b| b == b'\n') {
                let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                if line.is_empty() || line.starts_with(b"#") {
                    continue;
                }
                let cols: Vec<&[u8]> = line.split(|&b| b == b'\t').collect();
                if cols.len() >= 7 {
                    if junk_session && cols[4] == b"0" {
                        continue;
                    }
                    if !pairs.is_empty() {
                        pairs.extend_from_slice(b"; ");
                    }
                    pairs.extend_from_slice(cols[5]);
                    pairs.push(b'=');
                    pairs.extend_from_slice(cols[6]);
                }
            }
        }
    }
    for (k, v) in jar {
        if !pairs.is_empty() {
            pairs.extend_from_slice(b"; ");
        }
        pairs.extend_from_slice(k);
        pairs.push(b'=');
        pairs.extend_from_slice(v);
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs)
    }
}

fn extract_set_cookies(headers: &[(Vec<u8>, Vec<u8>)], jar: &mut Vec<(Vec<u8>, Vec<u8>)>) {
    for (name, val) in headers {
        if name == b"set-cookie" {
            let kv = val.split(|&b| b == b';').next().unwrap_or(val);
            if let Some(eq) = kv.iter().position(|&b| b == b'=') {
                let ck = trim_ascii(&kv[..eq]).to_vec();
                let cv = trim_ascii(&kv[eq + 1..]).to_vec();
                if let Some(existing) = jar.iter_mut().find(|(k, _)| k == &ck) {
                    existing.1 = cv;
                } else {
                    jar.push((ck, cv));
                }
            }
        }
    }
}

fn write_cookie_jar_file(sys: &mut dyn Sys, path: &[u8], host: &[u8], jar: &[(Vec<u8>, Vec<u8>)]) -> Result<(), i32> {
    let mut out = b"# Netscape HTTP Cookie File\n".to_vec();
    for (k, v) in jar {
        out.extend_from_slice(host);
        out.extend_from_slice(b"\tFALSE\t/\tFALSE\t0\t");
        out.extend_from_slice(k);
        out.push(b'\t');
        out.extend_from_slice(v);
        out.push(b'\n');
    }
    write_file_trunc(sys, path, &out, false)
}

fn extract_content_disposition_filename(headers: &[(Vec<u8>, Vec<u8>)]) -> Option<Vec<u8>> {
    let val = header_get(headers, b"content-disposition")?;
    for part in val.split(|&b| b == b';') {
        let p = trim_ascii(part);
        if p.len() >= 9 && p[..9].eq_ignore_ascii_case(b"filename=") {
            let mut fname = trim_ascii(&p[9..]);
            if fname.starts_with(b"\"") && fname.ends_with(b"\"") && fname.len() >= 2 {
                fname = &fname[1..fname.len() - 1];
            }
            let base = fname
                .rsplit(|&b| b == b'/' || b == b'\\')
                .next()
                .unwrap_or(fname);
            if !base.is_empty() && base != b"." && base != b".." {
                return Some(base.to_vec());
            }
        }
    }
    None
}

fn http_transfer(
    sys: &mut dyn Sys,
    spec: &TransferSpec,
    initial_url: ParsedUrl,
    res: &mut TransferResult,
) -> Result<(Vec<u8>, Vec<u8>, Option<Vec<u8>>), i32> {
    let mut url = initial_url;
    let initial_host = url.host.clone();
    let initial_port = url.port;
    let mut cookie_jar: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut redirects: u32 = 0;

    // Prepare initial method and body
    let has_data = !spec.data_items.is_empty();
    let has_form = !spec.form_items.is_empty();
    let has_upload = spec.upload_file.is_some();

    let mut method: Vec<u8> = if let Some(m) = &spec.method {
        m.clone()
    } else if spec.head {
        b"HEAD".to_vec()
    } else if has_upload {
        b"PUT".to_vec()
    } else if spec.get_mode {
        b"GET".to_vec()
    } else if has_data || has_form {
        b"POST".to_vec()
    } else {
        b"GET".to_vec()
    };

    let mut body_bytes: Vec<u8> = Vec::new();
    let mut default_content_type: Option<Vec<u8>> = None;
    let mut json_accept = false;

    if spec.get_mode && has_data {
        let mut q_items = Vec::new();
        for item in &spec.data_items {
            q_items.push(read_data_spec_bytes(sys, item)?);
        }
        append_url_query_params(&mut url, &q_items);
    } else if has_form {
        let (boundary, mbody) = build_multipart_body(sys, &spec.form_items)?;
        let mut ct = b"multipart/form-data; boundary=".to_vec();
        ct.extend_from_slice(&boundary);
        default_content_type = Some(ct);
        body_bytes = mbody;
    } else if has_data {
        let mut first = true;
        let mut is_json = false;
        for item in &spec.data_items {
            let chunk = read_data_spec_bytes(sys, item)?;
            if item.kind == DataKind::Json {
                is_json = true;
                body_bytes.extend_from_slice(&chunk);
            } else {
                if !first {
                    body_bytes.push(b'&');
                }
                body_bytes.extend_from_slice(&chunk);
            }
            first = false;
        }
        if is_json {
            default_content_type = Some(b"application/json".to_vec());
            json_accept = true;
        } else {
            default_content_type = Some(b"application/x-www-form-urlencoded".to_vec());
        }
    } else if let Some(up_path) = &spec.upload_file {
        body_bytes = read_input_or_stdin(up_path, sys).map_err(|_| CURLE_READ_ERROR)?;
    }

    append_url_query_params(&mut url, &spec.url_queries);

    let mut auto_referer: Option<Vec<u8>> = None;
    let mut active_referer = spec.referer.as_ref().map(|r| {
        if let Some(stripped) = r.strip_suffix(b";auto") {
            stripped.to_vec()
        } else {
            r.clone()
        }
    });
    let use_auto_referer = spec
        .referer
        .as_ref()
        .map(|r| r.ends_with(b";auto"))
        .unwrap_or(false);

    let user_headers = expand_user_headers(sys, &spec.headers)?;
    let sys_cell = RefCell::new(sys);

    loop {
        if !protocol_allowed(&url.scheme, spec.proto_redir_spec.as_deref().filter(|_| redirects > 0).or(spec.proto_spec.as_deref())) {
            return Err(CURLE_UNSUPPORTED_PROTOCOL);
        }

        let is_https = url.scheme == b"https";
        let is_head_req = method.eq_ignore_ascii_case(b"HEAD");
        let same_origin = url.host.eq_ignore_ascii_case(&initial_host) && url.port == initial_port;
        let send_secrets = redirects == 0 || same_origin || spec.location_trusted;

        let proxy_opt = {
            let s = sys_cell.borrow();
            select_proxy(*s, spec, &url)
        };
        let mut connect_headers_dump: Vec<u8> = Vec::new();

        let (fd, peer_ip_str, peer_port, used_plain_http_proxy, proxy_http10, proxy_url_opt) =
            if let Some(unix_path) = &spec.unix_socket {
                let fd = connect_unix(*sys_cell.borrow_mut(), unix_path, spec.max_time_ms)?;
                (fd, unix_path.clone(), 0u16, false, false, None)
            } else if let Some(abs_path) = &spec.abstract_unix_socket {
                let mut p = vec![0u8];
                p.extend_from_slice(abs_path);
                let fd = connect_unix(*sys_cell.borrow_mut(), &p, spec.max_time_ms)?;
                (fd, abs_path.clone(), 0u16, false, false, None)
            } else if let Some((proxy_raw, p10)) = proxy_opt {
                let purl = parse_proxy_url(&proxy_raw)?;
                let (conn_host, conn_port) =
                    apply_connect_to(&spec.connect_to_entries, &purl.host, purl.port);
                let addrs = resolve_host(*sys_cell.borrow_mut(), spec, &conn_host, conn_port)
                    .map_err(|_| CURLE_COULDNT_RESOLVE_PROXY)?;
                let (fd, chosen_ip) = connect_tcp_addrs(
                    *sys_cell.borrow_mut(),
                    &addrs,
                    conn_port,
                    spec.connect_timeout_ms,
                    spec.max_time_ms,
                )?;
                let ip_s = format_ip(chosen_ip);
                emit_verbose(
                    *sys_cell.borrow_mut(),
                    spec,
                    format!(
                        "* Connected to {} ({}) port {}\n",
                        StringLossy(&purl.host),
                        StringLossy(&ip_s),
                        conn_port
                    )
                    .as_bytes(),
                );
                let need_tunnel = is_https || spec.proxy_tunnel;
                (fd, ip_s, conn_port, !need_tunnel, p10, Some(purl))
            } else {
                let (conn_host, conn_port) =
                    apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
                let addrs = resolve_host(*sys_cell.borrow_mut(), spec, &conn_host, conn_port)?;
                let (fd, chosen_ip) = connect_tcp_addrs(
                    *sys_cell.borrow_mut(),
                    &addrs,
                    conn_port,
                    spec.connect_timeout_ms,
                    spec.max_time_ms,
                )?;
                let ip_s = format_ip(chosen_ip);
                emit_verbose(
                    *sys_cell.borrow_mut(),
                    spec,
                    format!(
                        "* Connected to {} ({}) port {}\n",
                        StringLossy(&url.host),
                        StringLossy(&ip_s),
                        conn_port
                    )
                    .as_bytes(),
                );
                (fd, ip_s, conn_port, false, false, None)
            };

        res.remote_ip = peer_ip_str;
        res.remote_port = peer_port;
        res.scheme = url.scheme.clone();
        res.url_effective = url.effective_url();

        // Build HTTP request bytes before borrowing sys into RefCell
        let target_uri = if let Some(rt) = &spec.request_target {
            rt.clone()
        } else if used_plain_http_proxy {
            url.effective_url()
        } else {
            url.request_uri()
        };

        let http_ver = if spec.http10 || (used_plain_http_proxy && proxy_http10) {
            b"HTTP/1.0".as_slice()
        } else {
            b"HTTP/1.1".as_slice()
        };

        let mut req_buf = Vec::new();
        req_buf.extend_from_slice(&method);
        req_buf.push(b' ');
        req_buf.extend_from_slice(&target_uri);
        req_buf.push(b' ');
        req_buf.extend_from_slice(http_ver);
        req_buf.extend_from_slice(b"\r\n");

        let mut req_headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        req_headers.push((b"Host".to_vec(), url.host_header()));
        req_headers.push((
            b"User-Agent".to_vec(),
            spec.user_agent
                .clone()
                .unwrap_or_else(|| b"curl/8.23.0".to_vec()),
        ));
        req_headers.push((
            b"Accept".to_vec(),
            if json_accept {
                b"application/json".to_vec()
            } else {
                b"*/*".to_vec()
            },
        ));
        req_headers.push((b"Connection".to_vec(), b"close".to_vec()));

        if let Some(ref_val) = &active_referer {
            if !ref_val.is_empty() {
                req_headers.push((b"Referer".to_vec(), ref_val.clone()));
            }
        } else if let Some(ar) = &auto_referer {
            req_headers.push((b"Referer".to_vec(), ar.clone()));
        }

        if let Some(bearer) = &spec.oauth2_bearer {
            if send_secrets {
                let mut v = b"Bearer ".to_vec();
                v.extend_from_slice(bearer);
                req_headers.push((b"Authorization".to_vec(), v));
            }
        } else if send_secrets {
            let cred_opt: Option<Vec<u8>> = if let Some(up) = &spec.user_pass {
                Some(up.clone())
            } else if let Some(u) = &url.username {
                let mut c = u.clone();
                c.push(b':');
                if let Some(p) = &url.password {
                    c.extend_from_slice(p);
                }
                Some(c)
            } else {
                None
            };
            if let Some(cred) = cred_opt {
                let mut v = b"Basic ".to_vec();
                v.extend_from_slice(&base64_encode(&cred));
                req_headers.push((b"Authorization".to_vec(), v));
            }
        }

        if used_plain_http_proxy {
            if let Some(pu) = &proxy_url_opt {
                let pcred_opt = spec.proxy_user.clone().or_else(|| {
                    pu.username.as_ref().map(|u| {
                        let mut c = u.clone();
                        c.push(b':');
                        if let Some(p) = &pu.password {
                            c.extend_from_slice(p);
                        }
                        c
                    })
                });
                if let Some(pcred) = pcred_opt {
                    let mut v = b"Basic ".to_vec();
                    v.extend_from_slice(&base64_encode(&pcred));
                    req_headers.push((b"Proxy-Authorization".to_vec(), v));
                }
            }
        }

        if let Some(r) = spec.range {
            let rv = match r {
                ByteRange::FromTo(s, Some(e)) => format!("bytes={s}-{e}").into_bytes(),
                ByteRange::FromTo(s, None) => format!("bytes={s}-").into_bytes(),
                ByteRange::Suffix(n) => format!("bytes=-{n}").into_bytes(),
            };
            req_headers.push((b"Range".to_vec(), rv));
        } else if let Some(off) = spec.continue_at {
            req_headers.push((b"Range".to_vec(), format!("bytes={off}-").into_bytes()));
        }

        if spec.compressed {
            req_headers.push((b"Accept-Encoding".to_vec(), b"gzip, deflate".to_vec()));
        }

        if let Some(etag_path) = &spec.etag_compare {
            if let Ok(etag) = sys_cell.borrow().read_file(etag_path) {
                let et = trim_ascii(&etag);
                if !et.is_empty() {
                    req_headers.push((b"If-None-Match".to_vec(), et.to_vec()));
                }
            }
        }

        if send_secrets {
            let s = sys_cell.borrow();
            if let Some(cookie_hdr) =
                collect_request_cookies(*s, &spec.cookies, &cookie_jar, spec.junk_session_cookies)
            {
                req_headers.push((b"Cookie".to_vec(), cookie_hdr));
            }
        }

        if !body_bytes.is_empty() || method.eq_ignore_ascii_case(b"POST") || method.eq_ignore_ascii_case(b"PUT") {
            if let Some(ct) = &default_content_type {
                req_headers.push((b"Content-Type".to_vec(), ct.clone()));
            }
            req_headers.push((
                b"Content-Length".to_vec(),
                format!("{}", body_bytes.len()).into_bytes(),
            ));
        }

        // Apply user -H overrides / suppressions
        for (uname, uval_opt) in &user_headers {
            req_headers.retain(|(k, _)| !k.eq_ignore_ascii_case(uname));
            if let Some(uval) = uval_opt {
                req_headers.push((uname.clone(), uval.clone()));
            }
        }

        for (k, v) in &req_headers {
            req_buf.extend_from_slice(k);
            req_buf.extend_from_slice(b": ");
            req_buf.extend_from_slice(v);
            req_buf.extend_from_slice(b"\r\n");
        }
        req_buf.extend_from_slice(b"\r\n");

        if spec.verbose {
            let mut vmsg = Vec::new();
            for line in req_buf.split(|&b| b == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if !line.is_empty() {
                    vmsg.extend_from_slice(b"> ");
                    vmsg.extend_from_slice(line);
                    vmsg.push(b'\n');
                }
            }
            emit_verbose(*sys_cell.borrow_mut(), spec, &vmsg);
        }

        // Build proxy CONNECT request if tunneling
        let connect_req_opt = if let Some(purl) = proxy_url_opt.as_ref().filter(|_| !used_plain_http_proxy) {
            let mut creq = Vec::new();
            let target_hp = url.authority_host_port();
            creq.extend_from_slice(b"CONNECT ");
            creq.extend_from_slice(&target_hp);
            creq.extend_from_slice(b" HTTP/1.1\r\nHost: ");
            creq.extend_from_slice(&target_hp);
            creq.extend_from_slice(b"\r\nProxy-Connection: Keep-Alive\r\n");
            let pcred_opt = spec.proxy_user.clone().or_else(|| {
                purl.username.as_ref().map(|u| {
                    let mut c = u.clone();
                    c.push(b':');
                    if let Some(p) = &pu_pass(purl) {
                        c.extend_from_slice(p);
                    }
                    c
                })
            });
            if let Some(pcred) = pcred_opt {
                creq.extend_from_slice(b"Proxy-Authorization: Basic ");
                creq.extend_from_slice(&base64_encode(&pcred));
                creq.extend_from_slice(b"\r\n");
            }
            for ph in &spec.proxy_headers {
                creq.extend_from_slice(ph);
                creq.extend_from_slice(b"\r\n");
            }
            creq.extend_from_slice(b"\r\n");
            Some(creq)
        } else {
            None
        };

        let outcome = (|| -> Result<HttpResponse, i32> {
            let mut socket_io = SocketIo::new(&sys_cell, fd);
            if let Some(creq) = connect_req_opt {
                socket_io.write_all(&creq).map_err(|_| CURLE_SEND_ERROR)?;
                let mut cbuf = Vec::new();
                let mut tmp = [0u8; 2048];
                let hdr_end = loop {
                    if let Some((end, _)) = find_header_end(&cbuf) {
                        break end;
                    }
                    if cbuf.len() > 65536 {
                        return Err(CURLE_RECV_ERROR);
                    }
                    match socket_io.read(&mut tmp) {
                        Ok(0) => return Err(CURLE_RECV_ERROR),
                        Ok(n) => cbuf.extend_from_slice(&tmp[..n]),
                        Err(_) => return Err(CURLE_RECV_ERROR),
                    }
                };
                let (ccode, _) = parse_http_headers(&cbuf[..hdr_end])?;
                res.http_connect = ccode;
                if !spec.suppress_connect_headers {
                    connect_headers_dump = cbuf[..hdr_end].to_vec();
                }
                if !(200..300).contains(&ccode) {
                    return Err(CURLE_RECV_ERROR);
                }
            }

            let mut transport = if is_https {
                Transport::Tls(wrap_tls(&sys_cell, socket_io, &url.host, spec)?)
            } else {
                Transport::Plain(socket_io)
            };

            transport.write_all(&req_buf).map_err(|_| CURLE_SEND_ERROR)?;
            if !body_bytes.is_empty() {
                res.size_upload += body_bytes.len();
                transport
                    .write_all(&body_bytes)
                    .map_err(|_| CURLE_SEND_ERROR)?;
            }

            let resp = read_http_response(
                &mut transport,
                is_head_req,
                spec.http09,
                spec.ignore_content_length,
                spec.raw,
                spec.max_filesize,
            )?;
            transport.close_cleanly();
            Ok(resp)
        })();

        let resp = outcome?;
        res.http_code = resp.status_code;

        if spec.verbose {
            let mut vmsg = Vec::new();
            for line in resp.raw_headers.split(|&b| b == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if !line.is_empty() {
                    vmsg.extend_from_slice(b"< ");
                    vmsg.extend_from_slice(line);
                    vmsg.push(b'\n');
                }
            }
            emit_verbose(*sys_cell.borrow_mut(), spec, &vmsg);
        }

        extract_set_cookies(&resp.headers, &mut cookie_jar);
        if let Some(ct) = header_get(&resp.headers, b"content-type") {
            res.content_type = ct.to_vec();
        }

        // Check redirect
        let is_redir = matches!(resp.status_code, 301 | 302 | 303 | 307 | 308);
        if (spec.location || spec.follow) && is_redir {
            if let Some(loc) = header_get(&resp.headers, b"location") {
                if spec.max_redirs >= 0 && redirects >= spec.max_redirs as u32 {
                    return Err(CURLE_TOO_MANY_REDIRECTS);
                }
                redirects += 1;
                res.num_redirects = redirects;
                if use_auto_referer {
                    auto_referer = Some(url.effective_url());
                    active_referer = None;
                }
                // Method switching rules
                if resp.status_code == 303 && !spec.post303 {
                    if !method.eq_ignore_ascii_case(b"HEAD") {
                        method = b"GET".to_vec();
                        body_bytes.clear();
                    }
                } else if resp.status_code == 301 && !spec.post301 && !spec.follow {
                    if method.eq_ignore_ascii_case(b"POST") {
                        method = b"GET".to_vec();
                        body_bytes.clear();
                    }
                } else if resp.status_code == 302 && !spec.post302 && !spec.follow {
                    if method.eq_ignore_ascii_case(b"POST") {
                        method = b"GET".to_vec();
                        body_bytes.clear();
                    }
                }
                url = resolve_redirect_url(&url, loc, spec.path_as_is)?;
                continue;
            }
        }

        if let Some(jar_path) = &spec.cookie_jar {
            let _ = write_cookie_jar_file(*sys_cell.borrow_mut(), jar_path, &url.host, &cookie_jar);
        }
        if let Some(etag_path) = &spec.etag_save {
            if let Some(etag) = header_get(&resp.headers, b"etag") {
                let _ = write_file_trunc(*sys_cell.borrow_mut(), etag_path, etag, false);
            }
        }

        let final_body = if spec.compressed && !spec.raw && !resp.body.is_empty() {
            if let Some(ce) = header_get(&resp.headers, b"content-encoding") {
                decompress_http_body(&resp.body, ce)?
            } else {
                resp.body
            }
        } else {
            resp.body
        };

        let mut combined_hdrs = connect_headers_dump;
        combined_hdrs.extend_from_slice(&resp.raw_headers);
        let cd_fname = if spec.remote_header_name {
            extract_content_disposition_filename(&resp.headers)
        } else {
            None
        };

        res.size_download = final_body.len();
        return Ok((combined_hdrs, final_body, cd_fname));
    }
}

fn pu_pass(purl: &ParsedUrl) -> Option<Vec<u8>> {
    purl.password.clone()
}

struct StringLossy<'a>(&'a [u8]);
impl core::fmt::Display for StringLossy<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &b in self.0 {
            if b.is_ascii() && !b.is_ascii_control() {
                write!(f, "{}", b as char)?;
            } else {
                write!(f, "\\x{b:02x}")?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// FTP (RFC 959) Client
// ---------------------------------------------------------------------------

fn ftp_send_cmd(
    sys: &mut dyn Sys,
    fd: i32,
    spec: &TransferSpec,
    cmd: &[u8],
) -> Result<(), i32> {
    if spec.verbose {
        let mut msg = b"> ".to_vec();
        if cmd.starts_with(b"PASS ") {
            msg.extend_from_slice(b"PASS ********");
        } else {
            msg.extend_from_slice(cmd);
        }
        msg.push(b'\n');
        emit_verbose(sys, spec, &msg);
    }
    let mut line = cmd.to_vec();
    line.extend_from_slice(b"\r\n");
    sys.write_fd(fd, &line).map_err(|_| CURLE_SEND_ERROR)
}

fn ftp_read_reply(
    sys: &mut dyn Sys,
    fd: i32,
    spec: &TransferSpec,
    buf: &mut Vec<u8>,
) -> Result<(u16, Vec<u8>), i32> {
    let mut tmp = [0u8; 1024];
    let mut full_msg = Vec::new();
    let mut target_code: Option<[u8; 3]> = None;

    loop {
        while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let line = buf[..nl].strip_suffix(b"\r").unwrap_or(&buf[..nl]).to_vec();
            buf.drain(..=nl);
            if spec.verbose {
                let mut msg = b"< ".to_vec();
                msg.extend_from_slice(&line);
                msg.push(b'\n');
                emit_verbose(sys, spec, &msg);
            }
            if !full_msg.is_empty() {
                full_msg.push(b'\n');
            }
            full_msg.extend_from_slice(&line);

            if line.len() >= 4
                && line[0..3].iter().all(|b| b.is_ascii_digit())
            {
                let code_bytes = [line[0], line[1], line[2]];
                if let Some(tc) = target_code {
                    if code_bytes == tc && line[3] == b' ' {
                        let code = parse_u64_ascii(&code_bytes).unwrap_or(0) as u16;
                        return Ok((code, full_msg));
                    }
                } else if line[3] == b' ' {
                    let code = parse_u64_ascii(&code_bytes).unwrap_or(0) as u16;
                    return Ok((code, full_msg));
                } else if line[3] == b'-' {
                    target_code = Some(code_bytes);
                }
            } else if line.len() == 3 && line.iter().all(|b| b.is_ascii_digit()) && target_code.is_none() {
                let code = parse_u64_ascii(&line).unwrap_or(0) as u16;
                return Ok((code, full_msg));
            }
        }
        match sys.read_fd(fd, &mut tmp) {
            Ok(0) => return Err(CURLE_WEIRD_SERVER_REPLY),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    }
}

fn parse_ftp_epsv_port(msg: &[u8]) -> Option<u16> {
    let open = msg.iter().position(|&b| b == b'(')?;
    let close = msg[open + 1..].iter().position(|&b| b == b')')? + open + 1;
    let inside = &msg[open + 1..close];
    if inside.len() < 5 {
        return None;
    }
    let delim = inside[0];
    let parts: Vec<&[u8]> = inside.split(|&b| b == delim).collect();
    if parts.len() >= 5 {
        parse_port_u16(parts[3])
    } else {
        None
    }
}

fn parse_ftp_pasv_addr(msg: &[u8]) -> Option<([u8; 4], u16)> {
    let open = msg.iter().position(|&b| b == b'(')?;
    let close = msg[open + 1..].iter().position(|&b| b == b')')? + open + 1;
    let inside = &msg[open + 1..close];
    let nums: Vec<u8> = inside
        .split(|&b| b == b',')
        .filter_map(|p| parse_u64_ascii(p).filter(|&v| v <= 255).map(|v| v as u8))
        .collect();
    if nums.len() != 6 {
        return None;
    }
    let ip = [nums[0], nums[1], nums[2], nums[3]];
    let port = ((nums[4] as u16) << 8) | (nums[5] as u16);
    if port == 0 {
        None
    } else {
        Some((ip, port))
    }
}

fn ftp_open_data_conn(
    sys: &mut dyn Sys,
    ctrl_fd: i32,
    ctrl_ip: IpAddr,
    spec: &TransferSpec,
    ctrl_buf: &mut Vec<u8>,
) -> Result<i32, i32> {
    if !spec.disable_epsv {
        ftp_send_cmd(sys, ctrl_fd, spec, b"EPSV")?;
        if let Ok((229, msg)) = ftp_read_reply(sys, ctrl_fd, spec, ctrl_buf) {
            if let Some(dport) = parse_ftp_epsv_port(&msg) {
                let (dfd, _) = connect_tcp_addrs(
                    sys,
                    &[ctrl_ip],
                    dport,
                    spec.connect_timeout_ms,
                    spec.max_time_ms,
                )?;
                return Ok(dfd);
            }
        }
    }

    ftp_send_cmd(sys, ctrl_fd, spec, b"PASV")?;
    let (code, msg) = ftp_read_reply(sys, ctrl_fd, spec, ctrl_buf)?;
    if code != 227 {
        return Err(CURLE_FTP_WEIRD_PASV_REPLY);
    }
    let (pasv_ip, dport) = parse_ftp_pasv_addr(&msg).ok_or(CURLE_FTP_WEIRD_PASV_REPLY)?;
    let data_ip = if spec.ftp_skip_pasv_ip || pasv_ip == [0, 0, 0, 0] {
        ctrl_ip
    } else {
        IpAddr::V4(pasv_ip)
    };
    let (dfd, _) = connect_tcp_addrs(
        sys,
        &[data_ip],
        dport,
        spec.connect_timeout_ms,
        spec.max_time_ms,
    )?;
    Ok(dfd)
}

fn ftp_transfer(
    sys: &mut dyn Sys,
    spec: &TransferSpec,
    url: &ParsedUrl,
    res: &mut TransferResult,
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    res.scheme = b"ftp".to_vec();
    res.url_effective = url.effective_url();

    let (conn_host, conn_port) = apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
    let addrs = resolve_host(sys, spec, &conn_host, conn_port)?;
    let (ctrl_fd, ctrl_ip) = connect_tcp_addrs(
        sys,
        &addrs,
        conn_port,
        spec.connect_timeout_ms,
        spec.max_time_ms,
    )?;
    res.remote_ip = format_ip(ctrl_ip);
    res.remote_port = conn_port;

    let result = (|| -> Result<(Vec<u8>, Vec<u8>), i32> {
        let mut ctrl_buf = Vec::new();
        let (code, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
        if code != 220 {
            return Err(CURLE_WEIRD_SERVER_REPLY);
        }

        // USER / PASS
        let (user, pass) = if let Some(up) = &spec.user_pass {
            if let Some(c) = up.iter().position(|&b| b == b':') {
                (up[..c].to_vec(), up[c + 1..].to_vec())
            } else {
                (up.clone(), Vec::new())
            }
        } else if let Some(u) = &url.username {
            (u.clone(), url.password.clone().unwrap_or_default())
        } else {
            (b"anonymous".to_vec(), b"anonymous@example.com".to_vec())
        };

        let mut ucmd = b"USER ".to_vec();
        ucmd.extend_from_slice(&user);
        ftp_send_cmd(sys, ctrl_fd, spec, &ucmd)?;
        let (ucode, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
        if ucode == 331 {
            let mut pcmd = b"PASS ".to_vec();
            pcmd.extend_from_slice(&pass);
            ftp_send_cmd(sys, ctrl_fd, spec, &pcmd)?;
            let (pcode, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
            if pcode == 332 {
                if let Some(acct) = &spec.ftp_account {
                    let mut acmd = b"ACCT ".to_vec();
                    acmd.extend_from_slice(acct);
                    ftp_send_cmd(sys, ctrl_fd, spec, &acmd)?;
                    let (acode, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
                    if acode != 230 && acode != 202 {
                        return Err(CURLE_LOGIN_DENIED);
                    }
                } else {
                    return Err(CURLE_LOGIN_DENIED);
                }
            } else if pcode != 230 && pcode != 202 {
                return Err(CURLE_LOGIN_DENIED);
            }
        } else if ucode != 230 && ucode != 202 {
            return Err(CURLE_LOGIN_DENIED);
        }

        // Pre-transfer -Q/--quote commands
        for q in &spec.quote_cmds {
            if !q.starts_with(b"-") && !q.starts_with(b"+") {
                ftp_send_cmd(sys, ctrl_fd, spec, q)?;
                let (qcode, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
                if qcode >= 400 {
                    return Err(CURLE_WEIRD_SERVER_REPLY);
                }
            }
        }

        // TYPE A / I
        let is_ascii = spec.use_ascii || url.ftp_type == Some(b'A');
        let type_cmd = if is_ascii { b"TYPE A" } else { b"TYPE I" };
        ftp_send_cmd(sys, ctrl_fd, spec, type_cmd)?;
        let (tcode, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
        if tcode >= 400 {
            return Err(CURLE_WEIRD_SERVER_REPLY);
        }

        let remote_path = percent_decode(url.path.strip_prefix(b"/").unwrap_or(&url.path));

        if spec.head {
            if !remote_path.is_empty() {
                let mut scmd = b"SIZE ".to_vec();
                scmd.extend_from_slice(&remote_path);
                ftp_send_cmd(sys, ctrl_fd, spec, &scmd)?;
                let (scode, smsg) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
                if scode == 213 {
                    let sz_txt = smsg.splitn(2, |&b| b == b' ').nth(1).unwrap_or(b"0");
                    let mut hdr = b"Content-Length: ".to_vec();
                    hdr.extend_from_slice(trim_ascii(sz_txt));
                    hdr.extend_from_slice(b"\r\nAccept-ranges: bytes\r\n\r\n");
                    let _ = ftp_send_cmd(sys, ctrl_fd, spec, b"QUIT");
                    return Ok((hdr, Vec::new()));
                } else if scode == 550 {
                    return Err(CURLE_FTP_COULDNT_RETR_FILE);
                }
            }
            let _ = ftp_send_cmd(sys, ctrl_fd, spec, b"QUIT");
            return Ok((b"Accept-ranges: bytes\r\n\r\n".to_vec(), Vec::new()));
        }

        if let Some(up_path) = &spec.upload_file {
            let payload = read_input_or_stdin(up_path, sys).map_err(|_| CURLE_READ_ERROR)?;
            if spec.ftp_create_dirs {
                let mut pos = 0usize;
                while let Some(rel) = remote_path[pos..].iter().position(|&b| b == b'/') {
                    let dir = &remote_path[..pos + rel];
                    if !dir.is_empty() {
                        let mut mcmd = b"MKD ".to_vec();
                        mcmd.extend_from_slice(dir);
                        let _ = ftp_send_cmd(sys, ctrl_fd, spec, &mcmd);
                        let _ = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf);
                    }
                    pos += rel + 1;
                }
            }
            let data_fd = ftp_open_data_conn(sys, ctrl_fd, ctrl_ip, spec, &mut ctrl_buf)?;
            let mut cmd = if spec.append {
                b"APPE ".to_vec()
            } else {
                b"STOR ".to_vec()
            };
            cmd.extend_from_slice(&remote_path);
            if let Err(e) = ftp_send_cmd(sys, ctrl_fd, spec, &cmd) {
                let _ = sys.close_fd(data_fd);
                return Err(e);
            }
            let (code1, _) = match ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf) {
                Ok(r) => r,
                Err(e) => {
                    let _ = sys.close_fd(data_fd);
                    return Err(e);
                }
            };
            if code1 != 150 && code1 != 125 {
                let _ = sys.close_fd(data_fd);
                return Err(if code1 == 550 || code1 == 553 || code1 == 532 {
                    CURLE_REMOTE_ACCESS_DENIED
                } else {
                    CURLE_UPLOAD_FAILED
                });
            }
            let write_res = sys.write_fd(data_fd, &payload);
            let _ = sys.net_shutdown(data_fd, SHUT_RDWR);
            let _ = sys.close_fd(data_fd);
            write_res.map_err(|_| CURLE_SEND_ERROR)?;
            res.size_upload = payload.len();
            let (code2, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
            if code2 != 226 && code2 != 250 {
                return Err(CURLE_UPLOAD_FAILED);
            }
            let _ = ftp_send_cmd(sys, ctrl_fd, spec, b"QUIT");
            return Ok((Vec::new(), Vec::new()));
        }

        let is_dir = url.path == b"/" || url.path.ends_with(b"/") || spec.list_only;
        if is_dir {
            let dir_target = remote_path.strip_suffix(b"/").unwrap_or(&remote_path);
            if !dir_target.is_empty() {
                let mut cwd = b"CWD ".to_vec();
                cwd.extend_from_slice(dir_target);
                ftp_send_cmd(sys, ctrl_fd, spec, &cwd)?;
                let (ccode, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
                if ccode >= 500 {
                    return Err(CURLE_REMOTE_ACCESS_DENIED);
                }
            }
            let data_fd = ftp_open_data_conn(sys, ctrl_fd, ctrl_ip, spec, &mut ctrl_buf)?;
            let lcmd = if spec.list_only { b"NLST" } else { b"LIST" };
            if let Err(e) = ftp_send_cmd(sys, ctrl_fd, spec, lcmd) {
                let _ = sys.close_fd(data_fd);
                return Err(e);
            }
            let (code1, _) = match ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf) {
                Ok(r) => r,
                Err(e) => {
                    let _ = sys.close_fd(data_fd);
                    return Err(e);
                }
            };
            if code1 != 150 && code1 != 125 {
                let _ = sys.close_fd(data_fd);
                return Err(if code1 == 550 {
                    CURLE_REMOTE_ACCESS_DENIED
                } else {
                    CURLE_FTP_COULDNT_RETR_FILE
                });
            }
            let mut out = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match sys.read_fd(data_fd, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(_) => {
                        let _ = sys.close_fd(data_fd);
                        return Err(CURLE_RECV_ERROR);
                    }
                }
            }
            let _ = sys.close_fd(data_fd);
            let (code2, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
            if code2 != 226 && code2 != 250 {
                return Err(CURLE_FTP_COULDNT_RETR_FILE);
            }
            let _ = ftp_send_cmd(sys, ctrl_fd, spec, b"QUIT");
            res.size_download = out.len();
            return Ok((Vec::new(), out));
        }

        // File download (SIZE, optional REST, RETR)
        if let Some(max_f) = spec.max_filesize {
            let mut scmd = b"SIZE ".to_vec();
            scmd.extend_from_slice(&remote_path);
            ftp_send_cmd(sys, ctrl_fd, spec, &scmd)?;
            if let Ok((213, smsg)) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf) {
                if let Some(sz) = smsg
                    .splitn(2, |&b| b == b' ')
                    .nth(1)
                    .and_then(parse_u64_ascii)
                {
                    if sz > max_f {
                        return Err(CURLE_FILESIZE_EXCEEDED);
                    }
                }
            }
        }

        let data_fd = ftp_open_data_conn(sys, ctrl_fd, ctrl_ip, spec, &mut ctrl_buf)?;

        let rest_offset = match spec.range {
            Some(ByteRange::FromTo(s, _)) if s > 0 => Some(s),
            _ => spec.continue_at.filter(|&o| o > 0),
        };
        if let Some(off) = rest_offset {
            let rcmd = format!("REST {off}").into_bytes();
            if let Err(e) = ftp_send_cmd(sys, ctrl_fd, spec, &rcmd) {
                let _ = sys.close_fd(data_fd);
                return Err(e);
            }
            let _ = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf);
        }

        let mut rcmd = b"RETR ".to_vec();
        rcmd.extend_from_slice(&remote_path);
        if let Err(e) = ftp_send_cmd(sys, ctrl_fd, spec, &rcmd) {
            let _ = sys.close_fd(data_fd);
            return Err(e);
        }
        let (code1, _) = match ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf) {
            Ok(r) => r,
            Err(e) => {
                let _ = sys.close_fd(data_fd);
                return Err(e);
            }
        };
        if code1 != 150 && code1 != 125 {
            let _ = sys.close_fd(data_fd);
            return Err(if code1 == 550 {
                CURLE_FTP_COULDNT_RETR_FILE
            } else if code1 == 530 || code1 == 553 {
                CURLE_REMOTE_ACCESS_DENIED
            } else {
                CURLE_FTP_COULDNT_RETR_FILE
            });
        }

        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match sys.read_fd(data_fd, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if let Some(max_f) = spec.max_filesize {
                        if out.len() as u64 > max_f {
                            let _ = sys.close_fd(data_fd);
                            return Err(CURLE_FILESIZE_EXCEEDED);
                        }
                    }
                }
                Err(_) => {
                    let _ = sys.close_fd(data_fd);
                    return Err(CURLE_RECV_ERROR);
                }
            }
        }
        let _ = sys.close_fd(data_fd);

        if let Some(ByteRange::FromTo(s, Some(e))) = spec.range {
            if e >= s {
                let max_len = (e - s + 1) as usize;
                if out.len() > max_len {
                    out.truncate(max_len);
                }
            }
        }

        let (code2, _) = ftp_read_reply(sys, ctrl_fd, spec, &mut ctrl_buf)?;
        if code2 != 226 && code2 != 250 {
            return Err(CURLE_FTP_COULDNT_RETR_FILE);
        }
        let _ = ftp_send_cmd(sys, ctrl_fd, spec, b"QUIT");
        res.size_download = out.len();
        Ok((Vec::new(), out))
    })();

    let _ = sys.net_shutdown(ctrl_fd, SHUT_RDWR);
    let _ = sys.close_fd(ctrl_fd);
    result
}

// ---------------------------------------------------------------------------
// TFTP (RFC 1350 + RFC 2347/2348) UDP Client
// ---------------------------------------------------------------------------

const TFTP_RRQ: u16 = 1;
const TFTP_WRQ: u16 = 2;
const TFTP_DATA: u16 = 3;
const TFTP_ACK: u16 = 4;
const TFTP_ERROR: u16 = 5;
const TFTP_OACK: u16 = 6;

fn tftp_send_pkt(
    sys: &mut dyn Sys,
    fd: i32,
    ip: IpAddr,
    port: u16,
    pkt: &[u8],
) -> Result<(), i32> {
    let r = match ip {
        IpAddr::V4(v4) => sys.net_sendto_v4(fd, pkt, 0, SockAddrIn4 { ip: v4, port }),
        IpAddr::V6(v6) => sys.net_sendto_v6(
            fd,
            pkt,
            0,
            SockAddrIn6 {
                ip: v6,
                port,
                flowinfo: 0,
                scope_id: 0,
            },
        ),
    };
    r.map(|_| ()).map_err(|_| CURLE_SEND_ERROR)
}

fn tftp_peer_ip(peer: &[u8], fallback: IpAddr) -> IpAddr {
    if peer.len() == 4 {
        IpAddr::V4([peer[0], peer[1], peer[2], peer[3]])
    } else if peer.len() == 16 {
        let mut a = [0u8; 16];
        a.copy_from_slice(peer);
        IpAddr::V6(a)
    } else {
        fallback
    }
}

fn tftp_parse_oack_blksize(pkt: &[u8], default_sz: usize) -> usize {
    let mut pos = 2usize;
    while pos < pkt.len() {
        let Some(k_end) = pkt[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let key = &pkt[pos..pos + k_end];
        pos += k_end + 1;
        let Some(v_end) = pkt[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let val = &pkt[pos..pos + v_end];
        pos += v_end + 1;
        if key.eq_ignore_ascii_case(b"blksize") {
            if let Some(sz) = parse_u64_ascii(val) {
                if (8..=65464).contains(&sz) {
                    return sz as usize;
                }
            }
        }
    }
    default_sz
}

fn tftp_map_error(err_code: u16) -> i32 {
    match err_code {
        1 => CURLE_REMOTE_FILE_NOT_FOUND,
        2 => CURLE_TFTP_PERM,
        _ => CURLE_TFTP_ILLEGAL,
    }
}

fn tftp_transfer(
    sys: &mut dyn Sys,
    spec: &TransferSpec,
    url: &ParsedUrl,
    res: &mut TransferResult,
) -> Result<Vec<u8>, i32> {
    res.scheme = b"tftp".to_vec();
    res.url_effective = url.effective_url();

    let (conn_host, conn_port) = apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
    let addrs = resolve_host(sys, spec, &conn_host, conn_port)?;
    let srv_ip = addrs[0];
    res.remote_ip = format_ip(srv_ip);
    res.remote_port = conn_port;

    let domain = match srv_ip {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let fd = sys
        .net_socket(domain, SOCK_DGRAM, 0)
        .map_err(|_| CURLE_COULDNT_CONNECT)?;
    let timeout_ms = spec.connect_timeout_ms.min(5000).max(500);
    let _ = sys.net_set_timeout_ms(fd, timeout_ms, timeout_ms);

    let result = (|| -> Result<Vec<u8>, i32> {
        let is_upload = spec.upload_file.is_some();
        let filename = percent_decode(url.path.strip_prefix(b"/").unwrap_or(&url.path));
        let mode: &[u8] = if spec.use_ascii
            || url.tftp_mode.as_deref() == Some(b"netascii")
        {
            b"netascii"
        } else {
            b"octet"
        };

        let mut req = Vec::new();
        req.extend_from_slice(&(if is_upload { TFTP_WRQ } else { TFTP_RRQ }).to_be_bytes());
        req.extend_from_slice(&filename);
        req.push(0);
        req.extend_from_slice(mode);
        req.push(0);
        if !spec.tftp_no_options && spec.tftp_blksize != 512 {
            req.extend_from_slice(b"blksize\0");
            req.extend_from_slice(format!("{}", spec.tftp_blksize).as_bytes());
            req.push(0);
        }

        let mut blksize = 512usize;
        let mut recv_buf = vec![0u8; 4 + spec.tftp_blksize.max(512) + 64];

        if !is_upload {
            tftp_send_pkt(sys, fd, srv_ip, conn_port, &req)?;
            let mut out = Vec::new();
            let mut expected_block: u16 = 1;
            let mut tid_addr: Option<(IpAddr, u16)> = None;

            loop {
                let (n, peer_raw, peer_port) = sys
                    .net_recvfrom(fd, &mut recv_buf, 0, timeout_ms)
                    .map_err(|_| CURLE_OPERATION_TIMEDOUT)?;
                if n < 4 {
                    continue;
                }
                let peer_ip = tftp_peer_ip(&peer_raw, srv_ip);
                let op = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                match op {
                    TFTP_OACK => {
                        tid_addr = Some((peer_ip, peer_port));
                        if !spec.tftp_no_options {
                            blksize = tftp_parse_oack_blksize(&recv_buf[..n], 512);
                        }
                        let mut ack0 = [0u8; 4];
                        ack0[0..2].copy_from_slice(&TFTP_ACK.to_be_bytes());
                        tftp_send_pkt(sys, fd, peer_ip, peer_port, &ack0)?;
                    }
                    TFTP_DATA => {
                        let block = u16::from_be_bytes([recv_buf[2], recv_buf[3]]);
                        let (dst_ip, dst_port) = tid_addr.unwrap_or((peer_ip, peer_port));
                        tid_addr = Some((dst_ip, dst_port));
                        let mut ack = [0u8; 4];
                        ack[0..2].copy_from_slice(&TFTP_ACK.to_be_bytes());
                        ack[2..4].copy_from_slice(&block.to_be_bytes());
                        tftp_send_pkt(sys, fd, dst_ip, dst_port, &ack)?;
                        if block == expected_block {
                            let chunk = &recv_buf[4..n];
                            out.extend_from_slice(chunk);
                            expected_block = expected_block.wrapping_add(1);
                            if chunk.len() < blksize {
                                break;
                            }
                        }
                    }
                    TFTP_ERROR => {
                        let ecode = u16::from_be_bytes([recv_buf[2], recv_buf[3]]);
                        return Err(tftp_map_error(ecode));
                    }
                    _ => return Err(CURLE_TFTP_ILLEGAL),
                }
            }
            res.size_download = out.len();
            Ok(out)
        } else {
            let up_path = spec.upload_file.as_ref().ok_or(CURLE_READ_ERROR)?;
            let payload = read_input_or_stdin(up_path, sys).map_err(|_| CURLE_READ_ERROR)?;
            tftp_send_pkt(sys, fd, srv_ip, conn_port, &req)?;

            let (n, peer_raw, peer_port) = sys
                .net_recvfrom(fd, &mut recv_buf, 0, timeout_ms)
                .map_err(|_| CURLE_OPERATION_TIMEDOUT)?;
            if n < 2 {
                return Err(CURLE_TFTP_ILLEGAL);
            }
            let peer_ip = tftp_peer_ip(&peer_raw, srv_ip);
            let op = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
            match op {
                TFTP_OACK => {
                    if !spec.tftp_no_options {
                        blksize = tftp_parse_oack_blksize(&recv_buf[..n], 512);
                    }
                }
                TFTP_ACK if n >= 4 && u16::from_be_bytes([recv_buf[2], recv_buf[3]]) == 0 => {}
                TFTP_ERROR if n >= 4 => {
                    let ecode = u16::from_be_bytes([recv_buf[2], recv_buf[3]]);
                    return Err(tftp_map_error(ecode));
                }
                _ => return Err(CURLE_TFTP_ILLEGAL),
            }

            let mut off = 0usize;
            let mut block: u16 = 1;
            loop {
                let end = (off + blksize).min(payload.len());
                let slice = &payload[off..end];
                let mut dpkt = Vec::with_capacity(4 + slice.len());
                dpkt.extend_from_slice(&TFTP_DATA.to_be_bytes());
                dpkt.extend_from_slice(&block.to_be_bytes());
                dpkt.extend_from_slice(slice);
                tftp_send_pkt(sys, fd, peer_ip, peer_port, &dpkt)?;

                let (an, _, _) = sys
                    .net_recvfrom(fd, &mut recv_buf, 0, timeout_ms)
                    .map_err(|_| CURLE_OPERATION_TIMEDOUT)?;
                if an < 4 {
                    return Err(CURLE_TFTP_ILLEGAL);
                }
                let aop = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                if aop == TFTP_ERROR {
                    let ecode = u16::from_be_bytes([recv_buf[2], recv_buf[3]]);
                    return Err(tftp_map_error(ecode));
                }
                if aop != TFTP_ACK || u16::from_be_bytes([recv_buf[2], recv_buf[3]]) != block {
                    return Err(CURLE_TFTP_ILLEGAL);
                }
                off = end;
                block = block.wrapping_add(1);
                if slice.len() < blksize {
                    break;
                }
            }
            res.size_upload = payload.len();
            Ok(Vec::new())
        }
    })();

    let _ = sys.close_fd(fd);
    result
}

// ---------------------------------------------------------------------------
// file:// Handler
// ---------------------------------------------------------------------------

fn file_transfer(
    sys: &mut dyn Sys,
    spec: &TransferSpec,
    url: &ParsedUrl,
    res: &mut TransferResult,
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    res.scheme = b"file".to_vec();
    res.url_effective = url.effective_url();

    let path = &url.path;

    if let Some(up_path) = &spec.upload_file {
        let data = read_input_or_stdin(up_path, sys).map_err(|_| CURLE_READ_ERROR)?;
        if spec.append {
            if spec.create_dirs {
                ensure_parent_dirs(sys, path);
            }
            write_file_append(sys, path, &data).map_err(|_| CURLE_WRITE_ERROR)?;
        } else {
            write_file_trunc(sys, path, &data, spec.create_dirs).map_err(|_| CURLE_WRITE_ERROR)?;
        }
        res.size_upload = data.len();
        return Ok((Vec::new(), Vec::new()));
    }

    let (st, dir_path) = match sys.stat(path, true) {
        Ok(s) => (s, path.clone()),
        Err(_) => {
            if path.len() > 1 && path.ends_with(b"/") {
                let stripped = &path[..path.len() - 1];
                match sys.stat(stripped, true) {
                    Ok(s) => (s, stripped.to_vec()),
                    Err(_) => return Err(CURLE_FILE_COULDNT_READ_FILE),
                }
            } else {
                return Err(CURLE_FILE_COULDNT_READ_FILE);
            }
        }
    };

    let is_dir = (st.mode & 0o170000) == 0o040000;
    if is_dir {
        let mut entries = sys.read_dir(&dir_path).map_err(|_| CURLE_FILE_COULDNT_READ_FILE)?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut listing = Vec::new();
        for (name, _) in entries {
            listing.extend_from_slice(&name);
            listing.push(b'\n');
        }
        if spec.head {
            let hdr = format!("Content-Length: {}\r\n\r\n", listing.len()).into_bytes();
            return Ok((hdr, Vec::new()));
        }
        res.size_download = listing.len();
        return Ok((Vec::new(), listing));
    }

    if spec.head {
        let mut hdr = format!(
            "Content-Length: {}\r\nAccept-ranges: bytes\r\nLast-Modified: ",
            st.size.max(0)
        )
        .into_bytes();
        hdr.extend_from_slice(&format_http_date(st.mtime_sec));
        hdr.extend_from_slice(b"\r\n\r\n");
        return Ok((hdr, Vec::new()));
    }

    let data = sys.read_file(path).map_err(|_| CURLE_FILE_COULDNT_READ_FILE)?;
    if let Some(max_f) = spec.max_filesize {
        if data.len() as u64 > max_f {
            return Err(CURLE_FILESIZE_EXCEEDED);
        }
    }

    let slice_vec = if let Some(r) = spec.range {
        let len = data.len() as u64;
        match r {
            ByteRange::FromTo(start, stop_opt) => {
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
            }
            ByteRange::Suffix(n) => {
                let start = len.saturating_sub(n) as usize;
                data[start..].to_vec()
            }
        }
    } else if let Some(off) = spec.continue_at {
        let start = off.min(data.len() as u64) as usize;
        data[start..].to_vec()
    } else {
        data
    };
    res.size_download = slice_vec.len();
    Ok((Vec::new(), slice_vec))
}

// ---------------------------------------------------------------------------
// Write-out (-w) Formatter
// ---------------------------------------------------------------------------

fn format_write_out(fmt: &[u8], res: &TransferResult, time_total_us: u64) -> Vec<u8> {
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
                    b"response_code" | b"http_code" => {
                        out.extend_from_slice(format!("{:03}", res.http_code).as_bytes());
                    }
                    b"http_connect" => {
                        out.extend_from_slice(format!("{:03}", res.http_connect).as_bytes());
                    }
                    b"size_download" => {
                        out.extend_from_slice(format!("{}", res.size_download).as_bytes());
                    }
                    b"size_upload" => {
                        out.extend_from_slice(format!("{}", res.size_upload).as_bytes());
                    }
                    b"url_effective" => {
                        out.extend_from_slice(&res.url_effective);
                    }
                    b"content_type" => {
                        out.extend_from_slice(&res.content_type);
                    }
                    b"time_total" => {
                        let secs = time_total_us / 1_000_000;
                        let micros = time_total_us % 1_000_000;
                        out.extend_from_slice(format!("{secs}.{micros:06}").as_bytes());
                    }
                    b"scheme" => {
                        out.extend_from_slice(&res.scheme);
                    }
                    b"remote_ip" => {
                        out.extend_from_slice(&res.remote_ip);
                    }
                    b"remote_port" => {
                        out.extend_from_slice(format!("{}", res.remote_port).as_bytes());
                    }
                    b"num_redirects" => {
                        out.extend_from_slice(format!("{}", res.num_redirects).as_bytes());
                    }
                    b"exitcode" => {
                        out.extend_from_slice(format!("{}", res.exit_code).as_bytes());
                    }
                    b"errormsg" => {
                        out.extend_from_slice(&res.errormsg);
                    }
                    b"filename_effective" => {
                        out.extend_from_slice(&res.filename_effective);
                    }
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

// ---------------------------------------------------------------------------
// curlrc (-K / --config) Parser
// ---------------------------------------------------------------------------

fn parse_curlrc_token(line: &[u8], start: usize) -> Option<(Vec<u8>, usize, bool)> {
    let mut i = start;
    while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
        i += 1;
    }
    if i >= line.len() || line[i] == b'#' {
        return None;
    }
    if line[i] == b'"' {
        i += 1;
        let mut out = Vec::new();
        while i < line.len() {
            if line[i] == b'\\' && i + 1 < line.len() {
                match line[i + 1] {
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'v' => out.push(0x0b),
                    other => out.push(other),
                }
                i += 2;
            } else if line[i] == b'"' {
                i += 1;
                break;
            } else {
                out.push(line[i]);
                i += 1;
            }
        }
        return Some((out, i, true));
    }
    let mut out = Vec::new();
    while i < line.len() && !matches!(line[i], b' ' | b'\t' | b'=' | b':' | b'#') {
        out.push(line[i]);
        i += 1;
    }
    Some((out, i, false))
}

fn parse_curlrc_param(line: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut i = start;
    while i < line.len() && matches!(line[i], b' ' | b'\t' | b'=' | b':') {
        i += 1;
    }
    if i >= line.len() || line[i] == b'#' {
        return None;
    }
    if line[i] == b'"' {
        return parse_curlrc_token(line, i).map(|(v, next, _)| (v, next));
    }
    let mut out = Vec::new();
    while i < line.len() && !matches!(line[i], b' ' | b'\t') {
        out.push(line[i]);
        i += 1;
    }
    Some((out, i))
}

fn parse_curlrc_bytes(data: &[u8]) -> Vec<Vec<u8>> {
    let mut tokens = Vec::new();
    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Some((opt_tok, mut pos, quoted)) = parse_curlrc_token(line, 0) else {
            continue;
        };
        if opt_tok.is_empty() {
            continue;
        }
        let normalized_opt = if quoted || opt_tok.starts_with(b"-") {
            opt_tok
        } else if opt_tok.len() == 1 {
            let mut v = b"-".to_vec();
            v.extend_from_slice(&opt_tok);
            v
        } else {
            let mut v = b"--".to_vec();
            v.extend_from_slice(&opt_tok);
            v
        };
        tokens.push(normalized_opt);

        // Check for optional separator '=' or ':' or whitespace + parameter
        while pos < line.len() && (line[pos] == b' ' || line[pos] == b'\t') {
            pos += 1;
        }
        if pos < line.len() && (line[pos] == b'=' || line[pos] == b':') {
            pos += 1;
            if let Some((param, _)) = parse_curlrc_param(line, pos) {
                tokens.push(param);
            } else {
                tokens.push(Vec::new());
            }
        } else if let Some((param, _)) = parse_curlrc_param(line, pos) {
            tokens.push(param);
        }
    }
    tokens
}

// ---------------------------------------------------------------------------
// CLI Option Parsing (Full curl-8.23.0 GNU/HTML UAPI Compatibility)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum OptKind {
    NoArg,
    ReqArg,
}

fn long_option_kind(name: &[u8]) -> Option<OptKind> {
    match name {
        // Long options taking NO argument
        b"--anyauth"
        | b"--append"
        | b"--basic"
        | b"--ca-native"
        | b"--cert-status"
        | b"--compressed"
        | b"--compressed-ssh"
        | b"--create-dirs"
        | b"--crlf"
        | b"--digest"
        | b"--disable"
        | b"--disable-eprt"
        | b"--disable-epsv"
        | b"--disallow-username-in-url"
        | b"--doh-cert-status"
        | b"--doh-insecure"
        | b"--dump-ca-embed"
        | b"--fail"
        | b"--fail-early"
        | b"--fail-with-body"
        | b"--false-start"
        | b"--follow"
        | b"--form-escape"
        | b"--ftp-create-dirs"
        | b"--ftp-pasv"
        | b"--ftp-pret"
        | b"--ftp-skip-pasv-ip"
        | b"--ftp-ssl-ccc"
        | b"--ftp-ssl-control"
        | b"--get"
        | b"--globoff"
        | b"--haproxy-protocol"
        | b"--head"
        | b"--http0.9"
        | b"--http1.0"
        | b"--http1.1"
        | b"--http2"
        | b"--http2-prior-knowledge"
        | b"--http3"
        | b"--http3-only"
        | b"--ignore-content-length"
        | b"--include"
        | b"--insecure"
        | b"--ipv4"
        | b"--ipv6"
        | b"--junk-session-cookies"
        | b"--list-only"
        | b"--location"
        | b"--location-trusted"
        | b"--mail-rcpt-allowfails"
        | b"--manual"
        | b"--metalink"
        | b"--mptcp"
        | b"--negotiate"
        | b"--netrc"
        | b"--netrc-optional"
        | b"--next"
        | b"--no-alpn"
        | b"--no-buffer"
        | b"--no-clobber"
        | b"--no-compressed"
        | b"--no-fail"
        | b"--no-insecure"
        | b"--no-keepalive"
        | b"--no-location"
        | b"--no-npn"
        | b"--no-progress-meter"
        | b"--no-sessionid"
        | b"--no-silent"
        | b"--no-styled-output"
        | b"--no-verbose"
        | b"--ntlm"
        | b"--ntlm-wb"
        | b"--out-null"
        | b"--parallel"
        | b"--parallel-immediate"
        | b"--path-as-is"
        | b"--post301"
        | b"--post302"
        | b"--post303"
        | b"--progress-bar"
        | b"--proxy-anyauth"
        | b"--proxy-basic"
        | b"--proxy-ca-native"
        | b"--proxy-digest"
        | b"--proxy-http2"
        | b"--proxy-http3"
        | b"--proxy-insecure"
        | b"--proxy-negotiate"
        | b"--proxy-ntlm"
        | b"--proxy-ssl-allow-beast"
        | b"--proxy-ssl-auto-client-cert"
        | b"--proxy-tlsv1"
        | b"--proxytunnel"
        | b"--raw"
        | b"--remote-header-name"
        | b"--remote-name"
        | b"--remote-name-all"
        | b"--remote-time"
        | b"--remove-on-error"
        | b"--retry-all-errors"
        | b"--retry-connrefused"
        | b"--sasl-ir"
        | b"--show-error"
        | b"--show-headers"
        | b"--silent"
        | b"--skip-existing"
        | b"--socks5-basic"
        | b"--socks5-gssapi"
        | b"--socks5-gssapi-nec"
        | b"--ssl"
        | b"--ssl-allow-beast"
        | b"--ssl-auto-client-cert"
        | b"--ssl-no-revoke"
        | b"--ssl-reqd"
        | b"--ssl-revoke-best-effort"
        | b"--sslv2"
        | b"--sslv3"
        | b"--styled-output"
        | b"--suppress-connect-headers"
        | b"--tcp-fastopen"
        | b"--tcp-nodelay"
        | b"--tftp-no-options"
        | b"--tls-earlydata"
        | b"--tlsv1"
        | b"--tlsv1.0"
        | b"--tlsv1.1"
        | b"--tlsv1.2"
        | b"--tlsv1.3"
        | b"--tr-encoding"
        | b"--trace-ids"
        | b"--trace-time"
        | b"--use-ascii"
        | b"--verbose"
        | b"--version"
        | b"--xattr" => Some(OptKind::NoArg),

        // Long options taking REQUIRED argument
        b"--abstract-unix-socket"
        | b"--alt-svc"
        | b"--aws-sigv4"
        | b"--cacert"
        | b"--capath"
        | b"--cert"
        | b"--cert-type"
        | b"--ciphers"
        | b"--config"
        | b"--connect-timeout"
        | b"--connect-to"
        | b"--continue-at"
        | b"--cookie"
        | b"--cookie-jar"
        | b"--create-file-mode"
        | b"--crlfile"
        | b"--curves"
        | b"--data"
        | b"--data-ascii"
        | b"--data-binary"
        | b"--data-raw"
        | b"--data-urlencode"
        | b"--delegation"
        | b"--dns-interface"
        | b"--dns-ipv4-addr"
        | b"--dns-ipv6-addr"
        | b"--dns-servers"
        | b"--doh-url"
        | b"--dump-header"
        | b"--ech"
        | b"--egd-file"
        | b"--engine"
        | b"--etag-compare"
        | b"--etag-save"
        | b"--expect100-timeout"
        | b"--form"
        | b"--form-string"
        | b"--ftp-account"
        | b"--ftp-alternative-to-user"
        | b"--ftp-method"
        | b"--ftp-port"
        | b"--ftp-ssl-ccc-mode"
        | b"--happy-eyeballs-timeout-ms"
        | b"--haproxy-clientip"
        | b"--header"
        | b"--help"
        | b"--hostpubmd5"
        | b"--hostpubsha256"
        | b"--hsts"
        | b"--httpsig-algo"
        | b"--httpsig-headers"
        | b"--httpsig-key"
        | b"--httpsig-keyid"
        | b"--interface"
        | b"--ip-tos"
        | b"--ipfs-gateway"
        | b"--json"
        | b"--keepalive-cnt"
        | b"--keepalive-time"
        | b"--key"
        | b"--key-type"
        | b"--knownhosts"
        | b"--krb"
        | b"--libcurl"
        | b"--limit-rate"
        | b"--local-port"
        | b"--login-options"
        | b"--mail-auth"
        | b"--mail-from"
        | b"--mail-rcpt"
        | b"--max-filesize"
        | b"--max-redirs"
        | b"--max-time"
        | b"--netrc-file"
        | b"--noproxy"
        | b"--oauth2-bearer"
        | b"--output"
        | b"--output-dir"
        | b"--parallel-max"
        | b"--parallel-max-host"
        | b"--pass"
        | b"--pinnedpubkey"
        | b"--preproxy"
        | b"--proto"
        | b"--proto-default"
        | b"--proto-redir"
        | b"--proxy"
        | b"--proxy-cacert"
        | b"--proxy-capath"
        | b"--proxy-cert"
        | b"--proxy-cert-type"
        | b"--proxy-ciphers"
        | b"--proxy-crlfile"
        | b"--proxy-header"
        | b"--proxy-key"
        | b"--proxy-key-type"
        | b"--proxy-pass"
        | b"--proxy-pinnedpubkey"
        | b"--proxy-service-name"
        | b"--proxy-tls13-ciphers"
        | b"--proxy-tlsauthtype"
        | b"--proxy-tlspassword"
        | b"--proxy-tlsuser"
        | b"--proxy-user"
        | b"--proxy1.0"
        | b"--pubkey"
        | b"--quote"
        | b"--random-file"
        | b"--range"
        | b"--rate"
        | b"--referer"
        | b"--request"
        | b"--request-target"
        | b"--resolve"
        | b"--retry"
        | b"--retry-delay"
        | b"--retry-max-time"
        | b"--sasl-authzid"
        | b"--service-name"
        | b"--sigalgs"
        | b"--socks4"
        | b"--socks4a"
        | b"--socks5"
        | b"--socks5-gssapi-service"
        | b"--socks5-hostname"
        | b"--speed-limit"
        | b"--speed-time"
        | b"--ssl-sessions"
        | b"--stderr"
        | b"--telnet-option"
        | b"--tftp-blksize"
        | b"--time-cond"
        | b"--tls-max"
        | b"--tls13-ciphers"
        | b"--tlsauthtype"
        | b"--tlspassword"
        | b"--tlsuser"
        | b"--trace"
        | b"--trace-ascii"
        | b"--trace-config"
        | b"--unix-socket"
        | b"--upload-file"
        | b"--upload-flags"
        | b"--url"
        | b"--url-query"
        | b"--user"
        | b"--user-agent"
        | b"--variable"
        | b"--vlan-priority"
        | b"--write-out" => Some(OptKind::ReqArg),

        _ => None,
    }
}

fn short_option_takes_arg(ch: u8) -> bool {
    matches!(
        ch,
        b'A' | b'b'
            | b'c'
            | b'C'
            | b'd'
            | b'D'
            | b'e'
            | b'E'
            | b'F'
            | b'H'
            | b'K'
            | b'm'
            | b'o'
            | b'P'
            | b'Q'
            | b'r'
            | b't'
            | b'T'
            | b'u'
            | b'U'
            | b'w'
            | b'x'
            | b'X'
            | b'y'
            | b'Y'
            | b'z'
    )
}

fn short_to_long(ch: u8) -> Option<&'static [u8]> {
    match ch {
        b'0' => Some(b"--http1.0"),
        b'1' => Some(b"--tlsv1"),
        b'2' => Some(b"--sslv2"),
        b'3' => Some(b"--sslv3"),
        b'4' => Some(b"--ipv4"),
        b'6' => Some(b"--ipv6"),
        b'#' => Some(b"--progress-bar"),
        b':' => Some(b"--next"),
        b'a' => Some(b"--append"),
        b'A' => Some(b"--user-agent"),
        b'b' => Some(b"--cookie"),
        b'B' => Some(b"--use-ascii"),
        b'c' => Some(b"--cookie-jar"),
        b'C' => Some(b"--continue-at"),
        b'd' => Some(b"--data"),
        b'D' => Some(b"--dump-header"),
        b'e' => Some(b"--referer"),
        b'E' => Some(b"--cert"),
        b'f' => Some(b"--fail"),
        b'F' => Some(b"--form"),
        b'g' => Some(b"--globoff"),
        b'G' => Some(b"--get"),
        b'h' => Some(b"--help"),
        b'H' => Some(b"--header"),
        b'i' => Some(b"--show-headers"),
        b'I' => Some(b"--head"),
        b'j' => Some(b"--junk-session-cookies"),
        b'J' => Some(b"--remote-header-name"),
        b'k' => Some(b"--insecure"),
        b'K' => Some(b"--config"),
        b'l' => Some(b"--list-only"),
        b'L' => Some(b"--location"),
        b'm' => Some(b"--max-time"),
        b'M' => Some(b"--manual"),
        b'n' => Some(b"--netrc"),
        b'N' => Some(b"--no-buffer"),
        b'o' => Some(b"--output"),
        b'O' => Some(b"--remote-name"),
        b'p' => Some(b"--proxytunnel"),
        b'P' => Some(b"--ftp-port"),
        b'q' => Some(b"--disable"),
        b'Q' => Some(b"--quote"),
        b'r' => Some(b"--range"),
        b'R' => Some(b"--remote-time"),
        b's' => Some(b"--silent"),
        b'S' => Some(b"--show-error"),
        b't' => Some(b"--telnet-option"),
        b'T' => Some(b"--upload-file"),
        b'u' => Some(b"--user"),
        b'U' => Some(b"--proxy-user"),
        b'v' => Some(b"--verbose"),
        b'V' => Some(b"--version"),
        b'w' => Some(b"--write-out"),
        b'x' => Some(b"--proxy"),
        b'X' => Some(b"--request"),
        b'y' => Some(b"--speed-time"),
        b'Y' => Some(b"--speed-limit"),
        b'z' => Some(b"--time-cond"),
        b'Z' => Some(b"--parallel"),
        _ => None,
    }
}

enum ParseOutcome {
    Continue,
    Version,
    Manual,
    Help(bool),
    Next,
    Err(i32),
}

fn apply_option(
    sys: &mut dyn Sys,
    cur: &mut TransferSpec,
    opt: &[u8],
    val: Option<&[u8]>,
    depth: usize,
    transfers: &mut Vec<TransferSpec>,
) -> ParseOutcome {
    match opt {
        b"--version" => return ParseOutcome::Version,
        b"--manual" => return ParseOutcome::Manual,
        b"--help" => return ParseOutcome::Help(val == Some(b"all")),
        b"--next" => return ParseOutcome::Next,
        b"--disable" => return ParseOutcome::Continue,

        b"--silent" => cur.silent = true,
        b"--no-silent" => cur.silent = false,
        b"--show-error" => cur.show_error = true,
        b"--verbose" => cur.verbose = true,
        b"--no-verbose" => cur.verbose = false,
        b"--head" => cur.head = true,
        b"--include" | b"--show-headers" => cur.include_headers = true,
        b"--http1.0" => cur.http10 = true,
        b"--http1.1" => cur.http10 = false,
        b"--http0.9" => cur.http09 = true,
        b"--get" => cur.get_mode = true,
        b"--compressed" => cur.compressed = true,
        b"--no-compressed" => cur.compressed = false,
        b"--raw" => cur.raw = true,
        b"--ignore-content-length" => cur.ignore_content_length = true,
        b"--append" => cur.append = true,
        b"--crlf" => cur.crlf = true,
        b"--path-as-is" => cur.path_as_is = true,
        b"--location" => cur.location = true,
        b"--no-location" => {
            cur.location = false;
            cur.follow = false;
        }
        b"--follow" => cur.follow = true,
        b"--location-trusted" => {
            cur.location = true;
            cur.location_trusted = true;
        }
        b"--post301" => cur.post301 = true,
        b"--post302" => cur.post302 = true,
        b"--post303" => cur.post303 = true,
        b"--fail" => cur.fail = true,
        b"--no-fail" => cur.fail = false,
        b"--fail-with-body" => cur.fail_with_body = true,
        b"--fail-early" => cur.fail_early = true,
        b"--remote-name" => cur.remote_name = true,
        b"--remote-name-all" => cur.remote_name_all = true,
        b"--remote-header-name" => cur.remote_header_name = true,
        b"--out-null" => cur.out_null = true,
        b"--create-dirs" => cur.create_dirs = true,
        b"--no-clobber" => cur.no_clobber = true,
        b"--skip-existing" => cur.skip_existing = true,
        b"--remove-on-error" => cur.remove_on_error = true,
        b"--remote-time" => cur.remote_time = true,
        b"--proxytunnel" => cur.proxy_tunnel = true,
        b"--suppress-connect-headers" => cur.suppress_connect_headers = true,
        b"--ipv4" => {
            cur.ipv4_only = true;
            cur.ipv6_only = false;
        }
        b"--ipv6" => {
            cur.ipv6_only = true;
            cur.ipv4_only = false;
        }
        b"--insecure" => cur.insecure = true,
        b"--no-insecure" => cur.insecure = false,
        b"--no-alpn" => cur.no_alpn = true,
        b"--list-only" => cur.list_only = true,
        b"--use-ascii" => cur.use_ascii = true,
        b"--disable-epsv" => cur.disable_epsv = true,
        b"--ftp-pasv" => cur.disable_epsv = false,
        b"--ftp-skip-pasv-ip" => cur.ftp_skip_pasv_ip = true,
        b"--ftp-create-dirs" => cur.ftp_create_dirs = true,
        b"--tftp-no-options" => cur.tftp_no_options = true,
        b"--retry-all-errors" => cur.retry_all_errors = true,
        b"--retry-connrefused" => cur.retry_connrefused = true,
        b"--parallel" => cur.parallel = true,
        b"--junk-session-cookies" => cur.junk_session_cookies = true,
        b"--disallow-username-in-url" => cur.disallow_username_in_url = true,
        b"--globoff" => cur.globoff = true,

        // Required-argument options
        b"--output" => cur.output = val.map(|v| v.to_vec()),
        b"--output-dir" => cur.output_dir = val.map(|v| v.to_vec()),
        b"--dump-header" => cur.dump_header = val.map(|v| v.to_vec()),
        b"--stderr" => cur.stderr_path = val.map(|v| v.to_vec()),
        b"--request" => cur.method = val.map(|v| v.to_vec()),
        b"--request-target" => cur.request_target = val.map(|v| v.to_vec()),
        b"--header" => {
            if let Some(v) = val {
                cur.headers.push(v.to_vec());
            }
        }
        b"--user-agent" => cur.user_agent = val.map(|v| v.to_vec()),
        b"--referer" => cur.referer = val.map(|v| v.to_vec()),
        b"--cookie" => {
            if let Some(v) = val {
                cur.cookies.push(v.to_vec());
            }
        }
        b"--cookie-jar" => cur.cookie_jar = val.map(|v| v.to_vec()),
        b"--user" => cur.user_pass = val.map(|v| v.to_vec()),
        b"--oauth2-bearer" => cur.oauth2_bearer = val.map(|v| v.to_vec()),
        b"--range" => {
            if let Some(v) = val {
                cur.range = parse_range(v);
            }
        }
        b"--continue-at" => {
            if let Some(v) = val {
                if v != b"-" {
                    cur.continue_at = parse_u64_ascii(v);
                }
            }
        }
        b"--data" | b"--data-ascii" => {
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::Ascii,
                    val: v.to_vec(),
                });
            }
        }
        b"--data-raw" => {
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::Raw,
                    val: v.to_vec(),
                });
            }
        }
        b"--data-binary" => {
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::Binary,
                    val: v.to_vec(),
                });
            }
        }
        b"--data-urlencode" => {
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::UrlEncode,
                    val: v.to_vec(),
                });
            }
        }
        b"--json" => {
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::Json,
                    val: v.to_vec(),
                });
            }
        }
        b"--form" => {
            if let Some(v) = val {
                cur.form_items.push(FormItem {
                    literal: false,
                    spec: v.to_vec(),
                });
            }
        }
        b"--form-string" => {
            if let Some(v) = val {
                cur.form_items.push(FormItem {
                    literal: true,
                    spec: v.to_vec(),
                });
            }
        }
        b"--upload-file" => cur.upload_file = val.map(|v| v.to_vec()),
        b"--url" => {
            if let Some(v) = val {
                cur.urls.push(v.to_vec());
            }
        }
        b"--url-query" => {
            if let Some(v) = val {
                cur.url_queries.push(v.to_vec());
            }
        }
        b"--write-out" => {
            if let Some(v) = val {
                if let Some(path) = v.strip_prefix(b"@") {
                    if let Ok(d) = read_input_or_stdin(path, sys) {
                        cur.write_out = Some(d);
                    } else {
                        return ParseOutcome::Err(CURLE_READ_ERROR);
                    }
                } else {
                    cur.write_out = Some(v.to_vec());
                }
            }
        }
        b"--max-redirs" => {
            if let Some(v) = val {
                if v == b"-1" {
                    cur.max_redirs = -1;
                } else if let Some(n) = parse_u64_ascii(v) {
                    cur.max_redirs = n.min(i32::MAX as u64) as i32;
                } else {
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
            }
        }
        b"--max-filesize" => {
            if let Some(v) = val {
                cur.max_filesize = parse_size_spec(v);
            }
        }
        b"--proxy" => cur.proxy = val.map(|v| v.to_vec()),
        b"--proxy1.0" => cur.proxy10 = val.map(|v| v.to_vec()),
        b"--proxy-user" => cur.proxy_user = val.map(|v| v.to_vec()),
        b"--proxy-header" => {
            if let Some(v) = val {
                cur.proxy_headers.push(v.to_vec());
            }
        }
        b"--noproxy" => cur.noproxy = val.map(|v| v.to_vec()),
        b"--unix-socket" => cur.unix_socket = val.map(|v| v.to_vec()),
        b"--abstract-unix-socket" => cur.abstract_unix_socket = val.map(|v| v.to_vec()),
        b"--resolve" => {
            if let Some(v) = val {
                cur.resolve_entries.push(v.to_vec());
            }
        }
        b"--connect-to" => {
            if let Some(v) = val {
                cur.connect_to_entries.push(v.to_vec());
            }
        }
        b"--dns-servers" => cur.dns_servers = val.map(|v| v.to_vec()),
        b"--connect-timeout" => {
            if let Some(v) = val {
                if let Some(ms) = parse_seconds_to_ms(v) {
                    cur.connect_timeout_ms = ms;
                } else {
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
            }
        }
        b"--max-time" => {
            if let Some(v) = val {
                if let Some(ms) = parse_seconds_to_ms(v) {
                    cur.max_time_ms = ms;
                } else {
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
            }
        }
        b"--cacert" => cur.cacert = val.map(|v| v.to_vec()),
        b"--capath" => cur.capath = val.map(|v| v.to_vec()),
        b"--ftp-account" => cur.ftp_account = val.map(|v| v.to_vec()),
        b"--quote" => {
            if let Some(v) = val {
                cur.quote_cmds.push(v.to_vec());
            }
        }
        b"--tftp-blksize" => {
            if let Some(v) = val {
                if let Some(n) = parse_u64_ascii(v) {
                    cur.tftp_blksize = (n as usize).clamp(512, 65464);
                }
            }
        }
        b"--retry" => {
            if let Some(v) = val {
                cur.retry = parse_u64_ascii(v).unwrap_or(0) as u32;
            }
        }
        b"--retry-delay" => {
            if let Some(v) = val {
                cur.retry_delay = parse_u64_ascii(v).unwrap_or(0);
            }
        }
        b"--retry-max-time" => {
            if let Some(v) = val {
                cur.retry_max_time = parse_u64_ascii(v).unwrap_or(0);
            }
        }
        b"--parallel-max" => {
            if let Some(v) = val {
                cur.parallel_max = parse_u64_ascii(v).unwrap_or(50) as usize;
            }
        }
        b"--proto" => cur.proto_spec = val.map(|v| v.to_vec()),
        b"--proto-default" => cur.proto_default = val.map(|v| v.to_vec()),
        b"--proto-redir" => cur.proto_redir_spec = val.map(|v| v.to_vec()),
        b"--etag-save" => cur.etag_save = val.map(|v| v.to_vec()),
        b"--etag-compare" => cur.etag_compare = val.map(|v| v.to_vec()),
        b"--config" => {
            if let Some(path) = val {
                if depth >= 16 {
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
                let Ok(cfg_bytes) = read_input_or_stdin(path, sys) else {
                    if !cur.silent || cur.show_error {
                        let mut msg = b"curl: option --config: error opening ".to_vec();
                        msg.extend_from_slice(path);
                        msg.push(b'\n');
                        emit_diag(sys, cur.stderr_path.as_deref(), &msg);
                    }
                    return ParseOutcome::Continue;
                };
                let cfg_tokens = parse_curlrc_bytes(&cfg_bytes);
                let cfg_refs: Vec<&[u8]> = cfg_tokens.iter().map(|v| v.as_slice()).collect();
                match parse_args_slice(sys, &cfg_refs, cur, transfers, depth + 1) {
                    ParseOutcome::Continue => {}
                    other => return other,
                }
            }
        }
        _ => {}
    }
    ParseOutcome::Continue
}

fn parse_args_slice(
    sys: &mut dyn Sys,
    args: &[&[u8]],
    cur: &mut TransferSpec,
    transfers: &mut Vec<TransferSpec>,
    depth: usize,
) -> ParseOutcome {
    let mut i = 0usize;
    let mut end_of_opts = false;

    while i < args.len() {
        let a = args[i];
        if end_of_opts {
            cur.urls.push(a.to_vec());
            i += 1;
            continue;
        }
        if a == b"--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if a == b"-:" || a == b"--next" {
            transfers.push(cur.clone());
            *cur = TransferSpec::default();
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (opt_name, eq_val) = if let Some(eq) = a.iter().position(|&b| b == b'=') {
                (&a[..eq], Some(&a[eq + 1..]))
            } else {
                (a, None)
            };
            let Some(kind) = long_option_kind(opt_name) else {
                let mut msg = b"curl: option ".to_vec();
                msg.extend_from_slice(a);
                msg.extend_from_slice(
                    b": is unknown\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                );
                emit_stderr(sys, &msg);
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            };
            let val = match kind {
                OptKind::NoArg => {
                    // Special case: --help [subject]
                    if opt_name == b"--help" {
                        args.get(i + 1).copied()
                    } else {
                        None
                    }
                }
                OptKind::ReqArg => {
                    if let Some(v) = eq_val {
                        Some(v)
                    } else if i + 1 < args.len() {
                        i += 1;
                        Some(args[i])
                    } else if opt_name == b"--help" {
                        None
                    } else {
                        let mut msg = b"curl: option ".to_vec();
                        msg.extend_from_slice(opt_name);
                        msg.extend_from_slice(b": requires parameter\n");
                        emit_stderr(sys, &msg);
                        return ParseOutcome::Err(CURLE_FAILED_INIT);
                    }
                }
            };
            match apply_option(sys, cur, opt_name, val, depth, transfers) {
                ParseOutcome::Continue => {}
                ParseOutcome::Next => {
                    transfers.push(cur.clone());
                    *cur = TransferSpec::default();
                }
                other => return other,
            }
            i += 1;
            continue;
        }

        if a.starts_with(b"-") && a.len() > 1 {
            let mut j = 1usize;
            while j < a.len() {
                let ch = a[j];
                let Some(long_name) = short_to_long(ch) else {
                    let mut msg = b"curl: option -".to_vec();
                    msg.push(ch);
                    msg.extend_from_slice(
                        b": is unknown\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                    );
                    emit_stderr(sys, &msg);
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                };
                if ch == b':' {
                    transfers.push(cur.clone());
                    *cur = TransferSpec::default();
                    j += 1;
                    continue;
                }
                let val = if short_option_takes_arg(ch) {
                    let rest = &a[j + 1..];
                    if !rest.is_empty() {
                        j = a.len();
                        Some(rest)
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        Some(args[i])
                    } else {
                        let mut msg = b"curl: option ".to_vec();
                        msg.extend_from_slice(long_name);
                        msg.extend_from_slice(b": requires parameter\n");
                        emit_stderr(sys, &msg);
                        return ParseOutcome::Err(CURLE_FAILED_INIT);
                    }
                } else {
                    j += 1;
                    if ch == b'h' {
                        args.get(i + 1).copied()
                    } else {
                        None
                    }
                };
                match apply_option(sys, cur, long_name, val, depth, transfers) {
                    ParseOutcome::Continue => {}
                    ParseOutcome::Next => {
                        transfers.push(cur.clone());
                        *cur = TransferSpec::default();
                    }
                    other => return other,
                }
            }
            i += 1;
            continue;
        }

        cur.urls.push(a.to_vec());
        i += 1;
    }

    ParseOutcome::Continue
}

// ---------------------------------------------------------------------------
// Single Transfer Execution + Retry + Output Writing
// ---------------------------------------------------------------------------

fn derive_remote_filename(url: &ParsedUrl) -> Option<Vec<u8>> {
    let base = url.path.rsplit(|&b| b == b'/').next().unwrap_or(b"");
    if base.is_empty() || base == b"." || base == b".." {
        None
    } else {
        Some(base.to_vec())
    }
}

fn resolve_output_target(
    spec: &TransferSpec,
    url: &ParsedUrl,
    cd_fname: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, i32> {
    if spec.out_null {
        return Ok(None);
    }
    let raw_target = if let Some(out) = &spec.output {
        if out == b"-" {
            return Ok(None);
        }
        out.clone()
    } else if spec.remote_name || spec.remote_name_all {
        if let Some(f) = cd_fname {
            f.to_vec()
        } else if let Some(f) = derive_remote_filename(url) {
            f
        } else {
            return Err(CURLE_WRITE_ERROR);
        }
    } else {
        return Ok(None);
    };

    if let Some(dir) = &spec.output_dir {
        if !raw_target.starts_with(b"/") {
            let mut full = dir.clone();
            if !full.ends_with(b"/") {
                full.push(b'/');
            }
            full.extend_from_slice(&raw_target);
            return Ok(Some(full));
        }
    }
    Ok(Some(raw_target))
}

fn execute_single_url_once(
    sys: &mut dyn Sys,
    prog: &[u8],
    spec: &TransferSpec,
    raw_url: &[u8],
) -> TransferResult {
    let mut res = TransferResult {
        url_effective: raw_url.to_vec(),
        ..Default::default()
    };

    let parsed = match parse_url(
        raw_url,
        spec.proto_default.as_deref(),
        spec.path_as_is,
        spec.disallow_username_in_url,
    ) {
        Ok(u) => u,
        Err(code) => {
            res.exit_code = code;
            if code == CURLE_UNSUPPORTED_PROTOCOL {
                res.errormsg = b"Unsupported protocol".to_vec();
                emit_err_if_allowed(sys, spec, b"curl: (1) Unsupported protocol\n");
            } else if code == CURLE_FILE_COULDNT_READ_FILE {
                res.errormsg = b"Couldn't open file".to_vec();
                emit_err_if_allowed(sys, spec, b"curl: (37) Couldn't open file\n");
            } else {
                res.errormsg = b"URL using bad/illegal format or missing URL".to_vec();
                emit_err_if_allowed(
                    sys,
                    spec,
                    b"curl: (3) URL using bad/illegal format or missing URL\n",
                );
            }
            return res;
        }
    };

    if !protocol_allowed(&parsed.scheme, spec.proto_spec.as_deref()) {
        res.exit_code = CURLE_UNSUPPORTED_PROTOCOL;
        let mut msg = b"curl: (1) Protocol \"".to_vec();
        msg.extend_from_slice(&parsed.scheme);
        msg.extend_from_slice(b"\" not supported or disabled in libcurl\n");
        emit_err_if_allowed(sys, spec, &msg);
        return res;
    }

    let transfer_out: Result<(Vec<u8>, Vec<u8>, Option<Vec<u8>>), i32> = match parsed.scheme.as_slice() {
        b"file" => file_transfer(sys, spec, &parsed, &mut res).map(|(h, b)| (h, b, None)),
        b"http" | b"https" => http_transfer(sys, spec, parsed.clone(), &mut res),
        b"ftp" => ftp_transfer(sys, spec, &parsed, &mut res).map(|(h, b)| (h, b, None)),
        b"tftp" => tftp_transfer(sys, spec, &parsed, &mut res).map(|b| (Vec::new(), b, None)),
        _ => Err(CURLE_UNSUPPORTED_PROTOCOL),
    };

    let (raw_hdrs, body, cd_fname) = match transfer_out {
        Ok(v) => v,
        Err(code) => {
            res.exit_code = code;
            let emsg = match code {
                CURLE_COULDNT_RESOLVE_HOST => b"Could not resolve host".as_slice(),
                CURLE_COULDNT_RESOLVE_PROXY => b"Could not resolve proxy".as_slice(),
                CURLE_COULDNT_CONNECT => b"Failed to connect to host".as_slice(),
                CURLE_OPERATION_TIMEDOUT => b"Operation timed out".as_slice(),
                CURLE_SSL_CONNECT_ERROR => b"SSL connect error".as_slice(),
                CURLE_PEER_FAILED_VERIFICATION => b"SSL certificate problem".as_slice(),
                CURLE_SSL_CACERT_BADFILE => b"Problem with the SSL CA cert".as_slice(),
                CURLE_TOO_MANY_REDIRECTS => b"Maximum redirects followed".as_slice(),
                CURLE_FILE_COULDNT_READ_FILE => b"Couldn't open file".as_slice(),
                CURLE_REMOTE_ACCESS_DENIED => b"Access denied to remote resource".as_slice(),
                CURLE_FTP_COULDNT_RETR_FILE => b"FTP: couldn't retrieve file".as_slice(),
                CURLE_BAD_CONTENT_ENCODING => b"Unrecognized content encoding".as_slice(),
                CURLE_GOT_NOTHING => b"Empty reply from server".as_slice(),
                CURLE_PARTIAL_FILE => b"Transferred a partial file".as_slice(),
                CURLE_FILESIZE_EXCEEDED => b"Maximum file size exceeded".as_slice(),
                CURLE_LOGIN_DENIED => b"Login denied".as_slice(),
                CURLE_REMOTE_FILE_NOT_FOUND => b"Remote file not found".as_slice(),
                _ => b"Transfer error".as_slice(),
            };
            res.errormsg = emsg.to_vec();
            let mut full = format!("curl: ({code}) ").into_bytes();
            full.extend_from_slice(emsg);
            full.push(b'\n');
            emit_err_if_allowed(sys, spec, &full);
            return res;
        }
    };

    // Dump headers (-D)
    if let Some(dh_path) = &spec.dump_header {
        if dh_path == b"-" {
            let _ = write_stdout_checked(sys, prog, &raw_hdrs, CURLE_WRITE_ERROR);
        } else if write_file_trunc(sys, dh_path, &raw_hdrs, spec.create_dirs).is_err() {
            res.exit_code = CURLE_WRITE_ERROR;
            return res;
        }
    }

    // Handle -f / --fail and --fail-with-body
    let is_http_err = (parsed.scheme == b"http" || parsed.scheme == b"https") && res.http_code >= 400;
    if spec.fail && is_http_err {
        res.exit_code = CURLE_HTTP_RETURNED_ERROR;
        let msg = format!("curl: (22) The requested URL returned error: {}\n", res.http_code)
            .into_bytes();
        emit_err_if_allowed(sys, spec, &msg);
        return res;
    }

    let mut payload = Vec::new();
    if spec.include_headers {
        payload.extend_from_slice(&raw_hdrs);
    }
    if !spec.head {
        payload.extend_from_slice(&body);
    } else if !spec.include_headers {
        // With -I/--head on HTTP/FTP/file, headers ARE the output
        payload.extend_from_slice(&raw_hdrs);
    }

    if !spec.out_null {
        let out_path_opt = match resolve_output_target(spec, &parsed, cd_fname.as_deref()) {
            Ok(p) => p,
            Err(code) => {
                res.exit_code = code;
                emit_err_if_allowed(sys, spec, b"curl: (23) Remote file name has no length\n");
                return res;
            }
        };

        if let Some(out_path) = out_path_opt {
            res.filename_effective = out_path.clone();
            if (spec.no_clobber || spec.skip_existing) && sys.stat(&out_path, true).is_ok() {
                if spec.skip_existing {
                    res.exit_code = CURLE_OK;
                    return res;
                }
            }
            if write_file_trunc(sys, &out_path, &payload, spec.create_dirs).is_err() {
                if spec.remove_on_error {
                    let _ = sys.unlink(&out_path);
                }
                res.exit_code = CURLE_WRITE_ERROR;
                emit_err_if_allowed(sys, spec, b"curl: (23) Failed writing body\n");
                return res;
            }
        } else if !payload.is_empty() {
            if let Err(c) = write_stdout_checked(sys, prog, &payload, CURLE_WRITE_ERROR) {
                res.exit_code = c;
                return res;
            }
        }
    }

    if spec.fail_with_body && is_http_err {
        res.exit_code = CURLE_HTTP_RETURNED_ERROR;
        let msg = format!("curl: (22) The requested URL returned error: {}\n", res.http_code)
            .into_bytes();
        emit_err_if_allowed(sys, spec, &msg);
        return res;
    }

    res
}

fn is_transient_failure(spec: &TransferSpec, res: &TransferResult) -> bool {
    if spec.retry_all_errors && res.exit_code != 0 {
        return true;
    }
    if matches!(res.http_code, 408 | 429 | 500 | 502 | 503 | 504) {
        return true;
    }
    match res.exit_code {
        CURLE_OPERATION_TIMEDOUT | CURLE_PARTIAL_FILE | CURLE_GOT_NOTHING | CURLE_RECV_ERROR => true,
        CURLE_COULDNT_CONNECT if spec.retry_connrefused => true,
        _ => false,
    }
}

fn now_us(sys: &dyn Sys) -> u64 {
    if let Ok((s, ns)) = sys.clock_realtime_timespec() {
        (s.max(0) as u64)
            .saturating_mul(1_000_000)
            .saturating_add((ns.max(0) as u64) / 1000)
    } else {
        (sys.clock_realtime_sec().unwrap_or(0).max(0) as u64).saturating_mul(1_000_000)
    }
}

fn execute_single_url(
    sys: &mut dyn Sys,
    prog: &[u8],
    spec: &TransferSpec,
    raw_url: &[u8],
) -> i32 {
    let start_us = now_us(sys);
    let mut attempts = 0u32;
    let mut backoff = 1u64;

    let res = loop {
        let r = execute_single_url_once(sys, prog, spec, raw_url);
        if r.exit_code == 0 || attempts >= spec.retry || !is_transient_failure(spec, &r) {
            break r;
        }
        if spec.retry_max_time > 0 {
            let elapsed_s = now_us(sys).saturating_sub(start_us) / 1_000_000;
            if elapsed_s >= spec.retry_max_time {
                break r;
            }
        }
        let sleep_s = if spec.retry_delay > 0 {
            spec.retry_delay
        } else {
            let cur = backoff;
            backoff = (backoff * 2).min(600);
            cur
        };
        let _ = sys.nanosleep(sleep_s, 0);
        attempts += 1;
    };

    let elapsed_us = now_us(sys).saturating_sub(start_us);
    if let Some(wo) = &spec.write_out {
        let line = format_write_out(wo, &res, elapsed_us);
        if let Err(c) = write_stdout_checked(sys, prog, &line, CURLE_WRITE_ERROR) {
            return c;
        }
    }

    res.exit_code
}

// ---------------------------------------------------------------------------
// Entry points: curl & curl-config
// ---------------------------------------------------------------------------

pub fn run_curl(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"curl");
    let mut transfers: Vec<TransferSpec> = Vec::new();
    let mut cur = TransferSpec::default();

    match parse_args_slice(sys, &args[1..], &mut cur, &mut transfers, 0) {
        ParseOutcome::Continue => {}
        ParseOutcome::Version => {
            if let Err(c) = write_stdout_checked(sys, prog, CURL_VERSION_OUTPUT, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        ParseOutcome::Manual => {
            if let Ok(man) = zlib_decompress(CURL_MANUAL_ZLIB, CURL_MANUAL_LEN) {
                if let Err(c) = write_stdout_checked(sys, prog, &man, 1) {
                    return c;
                }
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        ParseOutcome::Help(is_all) => {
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
        ParseOutcome::Next => {
            transfers.push(cur);
            cur = TransferSpec::default();
        }
        ParseOutcome::Err(code) => return code,
    }
    transfers.push(cur);

    if transfers.iter().all(|t| t.urls.is_empty()) {
        emit_stderr(
            sys,
            b"curl: (2) no URL specified\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
        );
        return CURLE_FAILED_INIT;
    }

    let mut final_code = 0i32;
    for tr in &transfers {
        for url in &tr.urls {
            let code = execute_single_url(sys, prog, tr, url);
            if code != 0 {
                final_code = code;
                if tr.fail_early {
                    return finish_stdout(sys, prog, final_code, CURLE_WRITE_ERROR);
                }
            }
        }
    }

    finish_stdout(sys, prog, final_code, 1)
}

fn parse_ver_triple(v: &[u8]) -> (u64, u64, u64) {
    let mut parts = v.split(|&b| b == b'.');
    let p0 = parts
        .next()
        .and_then(|s| core::str::from_utf8(s).ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let p1 = parts
        .next()
        .and_then(|s| core::str::from_utf8(s).ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let p2_raw = parts.next().unwrap_or(b"");
    let p2_main = p2_raw.split(|&b| b == b'-').next().unwrap_or(b"");
    let p2 = core::str::from_utf8(p2_main)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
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
            b"--prefix" | b"--exec-prefix" => {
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
                let Some(req) = args.get(i + 1).copied() else {
                    let _ = write_stdout_checked(sys, prog, CURL_CONFIG_HELP, 1);
                    return 1;
                };
                let (cmaj, cmin, cpat) = parse_ver_triple(req);
                let ok = (8, 23, 0) >= (cmaj, cmin, cpat);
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

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{
        FileKind, FileStat, FloppyParam, SchedUclampAttr, StatFsInfo, SyncMode, SyncStep,
        TermiosState, TimeoutOutcome, UtsName,
    };

    #[test]
    fn test_url_parser_and_malformed() {
        let u = parse_url(b"http://alice:s%3Aecret@[2001:db8::1]:8080/a/b/../c?x=1#frag", None, false, false).unwrap();
        assert_eq!(u.scheme, b"http");
        assert_eq!(u.username.as_deref(), Some(b"alice".as_slice()));
        assert_eq!(u.password.as_deref(), Some(b"s:ecret".as_slice()));
        assert_eq!(u.host, b"2001:db8::1");
        assert!(u.is_ipv6);
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, b"/a/c");
        assert_eq!(u.query.as_deref(), Some(b"x=1".as_slice()));
        assert_eq!(u.fragment.as_deref(), Some(b"frag".as_slice()));

        let def = parse_url(b"example.com/hello", None, false, false).unwrap();
        assert_eq!(def.scheme, b"http");
        assert_eq!(def.host, b"example.com");
        assert_eq!(def.port, 80);
        assert_eq!(def.path, b"/hello");

        assert_eq!(parse_url(b"", None, false, false), Err(CURLE_URL_MALFORMAT));
        assert_eq!(parse_url(b"http://[::1", None, false, false), Err(CURLE_URL_MALFORMAT));
        assert_eq!(parse_url(b"http://host:99999/", None, false, false), Err(CURLE_URL_MALFORMAT));
        assert_eq!(parse_url(b"http:///onlypath", None, false, false), Err(CURLE_URL_MALFORMAT));
        assert_eq!(parse_url(b"gopher://example.com/", None, false, false), Err(CURLE_UNSUPPORTED_PROTOCOL));
    }

    #[test]
    fn test_file_protocol_read_range_head_write_dir() {
        let mut sys = MockSys::default();
        sys.now_sec = 1_700_000_000;
        sys.dirs.push(b"/data".to_vec());
        sys.files.insert(b"/data/hello.txt".to_vec(), b"0123456789abcdef".to_vec());
        sys.files.insert(b"/data/upload_src.txt".to_vec(), b"uploaded!".to_vec());

        // Basic GET
        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"file:///data/hello.txt"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"0123456789abcdef");

        // Range read
        sys.stdout.clear();
        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"-r", b"4-9", b"file:///data/hello.txt"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"456789");

        // Head
        sys.stdout.clear();
        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"-I", b"file:///data/hello.txt"]);
        assert_eq!(rc, 0);
        assert!(sys.stdout.windows(18).any(|w| w == b"Content-Length: 16"));

        // Upload (-T)
        sys.stdout.clear();
        let rc = run_curl(
            &mut sys,
            &[b"curl", b"-s", b"-T", b"/data/upload_src.txt", b"file:///data/dest.txt"],
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.files.get(b"/data/dest.txt".as_slice()).unwrap(), b"uploaded!");

        // Directory listing
        sys.stdout.clear();
        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"file:///data/"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"dest.txt\nhello.txt\nupload_src.txt\n");

        // Missing file -> exit 37
        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"-S", b"file:///data/missing"]);
        assert_eq!(rc, 37);
    }

    #[test]
    fn test_curlrc_config_parser() {
        let cfg = b"# comment line\n\
            silent\n\
            --request = POST\n\
            header: \"X-Test: hello \\\"world\\\"\"\n\
            url = \"http://example.org/api\"\n";
        let toks = parse_curlrc_bytes(cfg);
        let refs: Vec<&[u8]> = toks.iter().map(|v| v.as_slice()).collect();
        assert_eq!(
            refs,
            vec![
                b"--silent".as_slice(),
                b"--request".as_slice(),
                b"POST".as_slice(),
                b"--header".as_slice(),
                b"X-Test: hello \"world\"".as_slice(),
                b"--url".as_slice(),
                b"http://example.org/api".as_slice(),
            ]
        );

        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/test.curlrc".to_vec(), b"silent\nrange = 2-5\nurl = \"file:///tmp/in.txt\"\n".to_vec());
        sys.files.insert(b"/tmp/in.txt".to_vec(), b"abcdefgh".to_vec());
        let rc = run_curl(&mut sys, &[b"curl", b"-K", b"/tmp/test.curlrc"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"cdef");
    }

    #[test]
    fn test_write_out_formatting() {
        let res = TransferResult {
            exit_code: 0,
            http_code: 200,
            http_connect: 0,
            size_download: 42,
            size_upload: 7,
            url_effective: b"https://example.com/ok".to_vec(),
            content_type: b"text/plain".to_vec(),
            scheme: b"https".to_vec(),
            remote_ip: b"93.184.216.34".to_vec(),
            remote_port: 443,
            num_redirects: 2,
            filename_effective: b"out.txt".to_vec(),
            errormsg: Vec::new(),
        };
        let out = format_write_out(
            b"code=%{http_code}\\tresp=%{response_code}\\tdl=%{size_download}\\tul=%{size_upload}\\turl=%{url_effective}\\tct=%{content_type}\\tt=%{time_total}\\tsch=%{scheme}\\tip=%{remote_ip}:%{remote_port}\\tredir=%{num_redirects}\\n",
            &res,
            1_250_000,
        );
        assert_eq!(
            out,
            b"code=200\tresp=200\tdl=42\tul=7\turl=https://example.com/ok\tct=text/plain\tt=1.250000\tsch=https\tip=93.184.216.34:443\tredir=2\n"
        );
    }

    #[test]
    fn test_chunked_and_gzip_response_decoding() {
        let payload = b"Hello chunked world!";
        let gz = crate::gzip_cmd::gzip_compress_bytes(payload, 6);
        let mid = gz.len() / 2;
        let mut wire = Vec::new();
        wire.extend_from_slice(format!("{:x}\r\n", mid).as_bytes());
        wire.extend_from_slice(&gz[..mid]);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", gz.len() - mid).as_bytes());
        wire.extend_from_slice(&gz[mid..]);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");

        let (decoded, done) = decode_chunked_body(&wire).unwrap();
        assert!(done);
        assert_eq!(decoded, gz);
        let plain = decompress_http_body(&decoded, b"gzip").unwrap();
        assert_eq!(plain, payload);
    }

    #[test]
    fn test_curl_config_flags() {
        let mut sys = MockSys::default();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--version"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_VERSION);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--vernum"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_VERNUM);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--prefix"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_PREFIX);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--exec-prefix"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_PREFIX);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--cflags"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_CFLAGS);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--libs"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_LIBS);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--static-libs"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_STATIC_LIBS);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--features"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_FEATURES);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--protocols"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_PROTOCOLS);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--ca"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_CA);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--cc"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_CC);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--configure"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_CONFIGURE);

        sys.stdout.clear();
        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--help"]), 0);
        assert_eq!(sys.stdout, CURL_CONFIG_HELP);

        assert_eq!(run_curl_config(&mut sys, &[b"curl-config", b"--unknown-flag"]), 1);
    }

    #[test]
    fn test_curl_version_protocols_and_features() {
        let mut sys = MockSys::default();
        assert_eq!(run_curl(&mut sys, &[b"curl", b"-V"]), 0);
        let s = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(s.contains("Protocols: file ftp http https tftp"));
        assert!(s.contains("Features: IPv6 SSL UnixSockets libz"));
    }

    // Mock network harness for end-to-end HTTP, Proxy CONNECT, DNS, FTP, TFTP, and TLS tests
    type TcpHandler = fn(&[u8], usize, &mut Vec<u8>);
    type UdpHandler = fn(&[u8], &[u8], u16) -> Option<(Vec<u8>, u16)>;

    struct SockMock {
        connected_port: u16,
        peer_ip: Vec<u8>,
        rx_buf: Vec<u8>,
        rx_pos: usize,
        tx_buf: Vec<u8>,
        tx_handled: usize,
        handler: Option<TcpHandler>,
    }

    struct NetMockSys {
        inner: MockSys,
        next_sock_fd: i32,
        socks: BTreeMap<i32, SockMock>,
        tcp_servers: BTreeMap<u16, TcpHandler>,
        udp_handlers: BTreeMap<u16, UdpHandler>,
        unix_servers: BTreeMap<Vec<u8>, TcpHandler>,
        connect_fail: bool,
    }

    impl NetMockSys {
        fn new() -> Self {
            Self {
                inner: MockSys::default(),
                next_sock_fd: 1000,
                socks: BTreeMap::new(),
                tcp_servers: BTreeMap::new(),
                udp_handlers: BTreeMap::new(),
                unix_servers: BTreeMap::new(),
                connect_fail: false,
            }
        }
    }

    impl Sys for NetMockSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.inner.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.inner.is_tty(fd) }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.inner.tty_name(fd) }
        fn link(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.inner.link(o, n) }
        fn unlink(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.unlink(p) }
        fn read_file(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_file(p) }
        fn geteuid(&self) -> u32 { self.inner.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.inner.env_vars() }
        fn env_var(&self, n: &[u8]) -> Option<Vec<u8>> { self.inner.env_var(n) }
        fn uname(&self) -> Result<UtsName, i32> { self.inner.uname() }
        fn sethostname(&mut self, n: &[u8]) -> Result<(), i32> { self.inner.sethostname(n) }
        fn get_niceness(&self) -> Result<i32, i32> { self.inner.get_niceness() }
        fn set_niceness(&mut self, v: i32) -> Result<(), i32> { self.inner.set_niceness(v) }
        fn execvp(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.inner.execvp(f, a) }
        fn nproc(&self, all: bool) -> usize { self.inner.nproc(all) }
        fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.readlink(p) }
        fn lstat_kind(&self, p: &[u8]) -> Result<FileKind, i32> { self.inner.lstat_kind(p) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.inner.getcwd() }
        fn nanosleep(&self, s: u64, ns: u32) -> Result<(), i32> { self.inner.nanosleep(s, ns) }
        fn sync_all(&mut self) { self.inner.sync_all() }
        fn sync_file(&mut self, p: &[u8], m: SyncMode) -> Result<(), (SyncStep, i32)> { self.inner.sync_file(p, m) }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.inner.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.inner.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.inner.get_umask() }
        fn mkfifo(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.mkfifo(p, m) }
        fn mknod(&mut self, p: &[u8], km: u32, d: u64) -> Result<(), i32> { self.inner.mknod(p, km, d) }
        fn lchmod(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.lchmod(p, m) }
        fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> { self.inner.read_stdin(buf) }
        fn stat(&self, p: &[u8], f: bool) -> Result<FileStat, i32> { self.inner.stat(p, f) }
        fn statfs_namelen(&self, p: &[u8]) -> Result<usize, i32> { self.inner.statfs_namelen(p) }
        fn getuid(&self) -> u32 { self.inner.getuid() }
        fn getgid(&self) -> u32 { self.inner.getgid() }
        fn getegid(&self) -> u32 { self.inner.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.inner.getgroups() }
        fn getrandom(&mut self, b: &mut [u8]) -> Result<(), i32> { self.inner.getrandom(b) }
        fn create_file_excl(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.create_file_excl(p, m) }
        fn mkdir(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.mkdir(p, m) }
        fn rmdir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.rmdir(p) }
        fn open_truncate_target(&mut self, p: &[u8], nc: bool) -> Result<i32, i32> { self.inner.open_truncate_target(p, nc) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.inner.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, sz: i64) -> Result<(), i32> { self.inner.ftruncate_fd(fd, sz) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            if self.socks.remove(&fd).is_some() {
                return Ok(());
            }
            self.inner.close_fd(fd)
        }
        fn execvp_with_env(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])]) -> i32 { self.inner.execvp_with_env(f, a, e) }
        fn kill_signal(&mut self, p: i32, s: i32) -> Result<(), i32> { self.inner.kill_signal(p, s) }
        fn ignore_signal(&mut self, s: i32) { self.inner.ignore_signal(s) }
        fn open_file_read(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_file_read(p) }
        fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
            if let Some(s) = self.socks.get_mut(&fd) {
                let avail = s.rx_buf.len().saturating_sub(s.rx_pos);
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&s.rx_buf[s.rx_pos..s.rx_pos + n]);
                s.rx_pos += n;
                return Ok(n);
            }
            self.inner.read_fd(fd, buf)
        }
        fn open_write_target(&mut self, p: &[u8], app: bool) -> Result<i32, i32> { self.inner.open_write_target(p, app) }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            if let Some(s) = self.socks.get_mut(&fd) {
                s.tx_buf.extend_from_slice(data);
                if let Some(cb) = s.handler {
                    cb(&s.tx_buf, s.tx_handled, &mut s.rx_buf);
                    s.tx_handled = s.tx_buf.len();
                }
                return Ok(());
            }
            self.inner.write_fd(fd, data)
        }
        fn utimensat_path(&mut self, fd: Option<i32>, p: Option<&[u8]>, t: Option<[(i64, i64); 2]>, nd: bool) -> Result<(), i32> { self.inner.utimensat_path(fd, p, t, nd) }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_boottime_timespec() }
        fn chroot_dir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.chroot_dir(p) }
        fn chdir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.chdir(p) }
        fn setuid(&mut self, u: u32) -> Result<(), i32> { self.inner.setuid(u) }
        fn setgid(&mut self, g: u32) -> Result<(), i32> { self.inner.setgid(g) }
        fn setgroups(&mut self, g: &[u32]) -> Result<(), i32> { self.inner.setgroups(g) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, o: i64) -> Result<i64, i32> { self.inner.lseek_set(fd, o) }
        fn stdout_is_append(&self) -> bool { self.inner.stdout_is_append() }
        fn run_with_timeout(&mut self, c: &[u8], a: &[&[u8]], t: Option<(u64, u32)>, k: Option<(u64, u32)>, s: i32, f: bool, v1: Option<&[u8]>, v2: Option<&[u8]>) -> TimeoutOutcome { self.inner.run_with_timeout(c, a, t, k, s, f, v1, v2) }
        fn linkat_follow(&mut self, o: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.inner.linkat_follow(o, n, f) }
        fn symlink(&mut self, t: &[u8], l: &[u8]) -> Result<(), i32> { self.inner.symlink(t, l) }
        fn rename_noreplace(&mut self, o: &[u8], n: &[u8], nr: bool) -> Result<(), i32> { self.inner.rename_noreplace(o, n, nr) }
        fn euidaccess(&self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.euidaccess(p, m) }
        fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.inner.read_dir(p) }
        fn open_shred_write(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.inner.open_shred_write(p, f) }
        fn open_dir_readonly(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_dir_readonly(p) }
        fn fsync_fd(&mut self, fd: i32, d: bool) -> Result<(), i32> { self.inner.fsync_fd(fd, d) }
        fn statfs_info(&self, p: &[u8]) -> Result<StatFsInfo, i32> { self.inner.statfs_info(p) }
        fn chmod_path(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.chmod_path(p, m) }
        fn open_dd_output(&mut self, p: &[u8], c: bool, e: bool, t: bool, a: bool) -> Result<i32, i32> { self.inner.open_dd_output(p, c, e, t, a) }
        fn run_filter_pipe(&mut self, s: &[u8], f: &[u8], i: &[u8]) -> Result<i32, i32> { self.inner.run_filter_pipe(s, f, i) }
        fn chown_path(&mut self, p: &[u8], u: Option<u32>, g: Option<u32>, d: bool) -> Result<(), i32> { self.inner.chown_path(p, u, g, d) }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_nohup_out(p) }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> { self.inner.dup2_fd(o, n) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.inner.cpu_avx_support() }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.inner.rename_exchange(o, n) }
        fn open_create_mode(&mut self, p: &[u8], m: u32, t: bool, e: bool) -> Result<i32, i32> { self.inner.open_create_mode(p, m, t, e) }
        fn execvp_env_full(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], ds: &[i32], is: &[i32], bs: &[i32]) -> i32 { self.inner.execvp_env_full(f, a, e, ds, is, bs) }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.inner.tcgetattr_fd(fd) }
        fn tcsetattr_fd(&mut self, fd: i32, d: bool, s: &TermiosState) -> Result<(), i32> { self.inner.tcsetattr_fd(fd, d, s) }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.inner.tiocgwinsz_fd(fd) }
        fn tiocswinsz_fd(&mut self, fd: i32, r: u16, c: u16) -> Result<(), i32> { self.inner.tiocswinsz_fd(fd, r, c) }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> { self.inner.fadvise_fd(fd, o, l, a) }
        fn reboot_cad(&mut self, h: bool) -> Result<(), i32> { self.inner.reboot_cad(h) }
        fn setpgid_self(&mut self, f: bool) -> Result<(), (&'static [u8], i32)> { self.inner.setpgid_self(f) }
        fn setsid_exec(&mut self, ff: bool, w: bool, c: bool, f: &[u8], a: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.inner.setsid_exec(ff, w, c, f, a) }
        fn open_file_rdwr(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_file_rdwr(p) }
        fn pread_fd(&mut self, fd: i32, b: &mut [u8], o: i64) -> Result<usize, i32> { self.inner.pread_fd(fd, b, o) }
        fn fchmod_fd(&mut self, fd: i32, m: u32) -> Result<(), i32> { self.inner.fchmod_fd(fd, m) }
        fn pivot_root_paths(&mut self, n: &[u8], p: &[u8]) -> Result<(), i32> { self.inner.pivot_root_paths(n, p) }
        fn blkpg_part(&mut self, fd: i32, op: i32, pno: i32, sb: i64, lb: i64) -> Result<(), i32> { self.inner.blkpg_part(fd, op, pno, sb, lb) }
        fn fsfreeze_fd(&mut self, fd: i32, f: bool) -> Result<(), i32> { self.inner.fsfreeze_fd(fd, f) }
        fn getpriority_who(&self, w: i32, who: u32) -> Result<i32, i32> { self.inner.getpriority_who(w, who) }
        fn setpriority_who(&mut self, w: i32, who: u32, p: i32) -> Result<(), i32> { self.inner.setpriority_who(w, who, p) }
        fn ioprio_get(&self, w: i32, who: i32) -> Result<i32, i32> { self.inner.ioprio_get(w, who) }
        fn ioprio_set(&mut self, w: i32, who: i32, i: i32) -> Result<(), i32> { self.inner.ioprio_set(w, who, i) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.inner.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> { self.inner.mount_move(s, t) }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> { self.inner.umount_flags(t, f) }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.inner.cleanup_old_root_if_initramfs(cfd) }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.inner.execv_direct(f, a) }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> { self.inner.access_exec(p) }
        fn raw_ioctl(&mut self, fd: i32, s: bool, rm: i32, bmj: u64, bmn: u64) -> Result<(u64, u64), i32> { self.inner.raw_ioctl(fd, s, rm, bmj, bmn) }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.inner.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, b: bool) -> Result<(), i32> { self.inner.floppy_format_beg_end(fd, b) }
        fn floppy_format_track(&mut self, fd: i32, h: u32, t: u32) -> Result<(), i32> { self.inner.floppy_format_track(fd, h, t) }
        fn getpid(&self) -> i32 { self.inner.getpid() }
        fn sched_getaffinity_bytes(&self, p: i32, m: &mut [u8]) -> Result<usize, i32> { self.inner.sched_getaffinity_bytes(p, m) }
        fn sched_setaffinity_bytes(&mut self, p: i32, m: &[u8]) -> Result<(), i32> { self.inner.sched_setaffinity_bytes(p, m) }
        fn sched_getattr_pid(&self, p: i32) -> Result<SchedUclampAttr, i32> { self.inner.sched_getattr_pid(p) }
        fn sched_setattr_pid(&mut self, p: i32, a: &SchedUclampAttr) -> Result<(), i32> { self.inner.sched_setattr_pid(p, a) }
        fn pidfd_open_pid(&self, p: i32) -> Result<i32, i32> { self.inner.pidfd_open_pid(p) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.inner.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, p: i32, c: u64) -> Result<i32, i32> { self.inner.pidfd_ns_ioctl(p, c) }
        fn timerfd_open_monotonic(&mut self, s: i64, n: i64) -> Result<i32, (&'static [u8], i32)> { self.inner.timerfd_open_monotonic(s, n) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.inner.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, e: i32, f: i32, t: u64) -> Result<(), i32> { self.inner.epoll_add_in(e, f, t) }
        fn epoll_del_fd(&mut self, e: i32, f: i32) -> Result<(), i32> { self.inner.epoll_del_fd(e, f) }
        fn epoll_wait_one(&mut self, e: i32) -> Result<u64, i32> { self.inner.epoll_wait_one(e) }
        fn sysv_shmget(&mut self, k: i32, s: usize, f: i32) -> Result<i32, i32> { self.inner.sysv_shmget(k, s, f) }
        fn sysv_msgget(&mut self, k: i32, f: i32) -> Result<i32, i32> { self.inner.sysv_msgget(k, f) }
        fn sysv_semget(&mut self, k: i32, n: i32, f: i32) -> Result<i32, i32> { self.inner.sysv_semget(k, n, f) }
        fn posix_mq_create(&mut self, n: &[u8], m: u32) -> Result<(), i32> { self.inner.posix_mq_create(n, m) }
        fn swapoff_path(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.swapoff_path(p) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, sz: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_setsz(fd, sz) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.inner.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.inner.open_blkdiscard_fd(p, f) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.inner.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, a: u8, s: u64, l: u64) -> Result<(), i32> { self.inner.blkdev_discard_range(fd, a, s, l) }
        fn open_tunelp_fd(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_tunelp_fd(p) }
        fn ioctl_int_out(&self, fd: i32, r: u64, i: i32) -> Result<(i32, i32), i32> { self.inner.ioctl_int_out(fd, r, i) }
        fn ioctl_val(&mut self, fd: i32, r: u64, v: i64) -> Result<i32, i32> { self.inner.ioctl_val(fd, r, v) }
        fn faccessat_nofollow(&self, p: &[u8]) -> Result<(), i32> { self.inner.faccessat_nofollow(p) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.inner.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, e: &[u8], a: &[u8], f: &[u8]) -> Result<i32, i32> { self.inner.run_editor_wait(e, a, f) }
        fn run_pty_replay(&mut self, s: &[u8], c: Option<&[u8]>, e: bool, st: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> { self.inner.run_pty_replay(s, c, e, st) }
        fn prctl_sched_core(&mut self, c: i32, p: i32, s: i32) -> Result<u64, i32> { self.inner.prctl_sched_core(c, p, s) }
        fn open_wr_only_existing(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_wr_only_existing(p) }
        fn open_tty_wr_nonblock(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_tty_wr_nonblock(p) }
        fn read_zcat_file(&mut self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_zcat_file(p) }
        fn set_stdin_nonblock(&mut self, e: bool, r: Option<i32>) -> Result<i32, i32> { self.inner.set_stdin_nonblock(e, r) }
        fn blkpr_ioctl(&mut self, fd: i32, c: u8, k: u64, ok: u64, pt: u32, f: u32) -> Result<i32, i32> { self.inner.blkpr_ioctl(fd, c, k, ok, pt, f) }
        fn ldattach_run(&mut self, d: &[u8], l: i32, s: i32, b: u8, p: u8, st: u8, si: u32, ci: u32, i: Option<&[u8]>, ps: u32, gm: u32, db: bool, pn: &[u8]) -> Result<(), (u8, i32)> { self.inner.ldattach_run(d, l, s, b, p, st, si, ci, i, ps, gm, db, pn) }
        fn open_ro_flags(&mut self, p: &[u8], nb: bool) -> Result<i32, i32> { self.inner.open_ro_flags(p, nb) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, k: u8, iv: i64, np: bool) -> Result<u64, i32> { self.inner.blockdev_ioctl_typed(fd, ioc, k, iv, np) }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.inner.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, p: &[u8], mk: u8) -> Result<(i32, u8), i32> { self.inner.open_flock_file(p, mk) }
        fn acquire_file_lock(&mut self, fd: i32, u: bool, op: i32, nb: bool, s: i64, l: i64, t: Option<(i64, i64)>) -> Result<(), i32> { self.inner.acquire_file_lock(fd, u, op, nb, s, l, t) }
        fn fork_exec_wait_flock(&mut self, cf: Option<i32>, c: &[u8], a: &[&[u8]], pn: &[u8]) -> Result<i32, i32> { self.inner.fork_exec_wait_flock(cf, c, a, pn) }
        fn page_size(&self) -> usize { self.inner.page_size() }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> { self.inner.open_fallocate_file(p, c) }
        fn fallocate_fd(&mut self, fd: i32, m: i32, o: i64, l: i64, pm: bool) -> Result<(), i32> { self.inner.fallocate_fd(fd, m, o, l, pm) }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> { self.inner.lseek_whence(fd, o, w) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.inner.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, fs: u64, ps: usize) -> Result<u64, (u8, i32)> { self.inner.mincore_resident_pages(fd, fs, ps) }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> { self.inner.sched_get_prio_range(p) }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> { self.inner.sched_getscheduler_pid(p) }
        fn sched_setscheduler_pid(&mut self, p: i32, po: i32, pr: i32) -> Result<(), i32> { self.inner.sched_setscheduler_pid(p, po, pr) }
        fn open_rfkill(&mut self, r: bool, nb: bool) -> Result<i32, (u8, i32)> { self.inner.open_rfkill(r, nb) }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> { self.inner.personality_syscall(p) }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> { self.inner.open_blkzone_dev(p, w, e) }
        fn blkzone_report_ioctl(&self, fd: i32, s: u64, nz: u32) -> Result<Vec<rustbox_sys::BlkZoneInfo>, i32> { self.inner.blkzone_report_ioctl(fd, s, nz) }
        fn blkzone_range_ioctl(&mut self, fd: i32, o: u8, s: u64, n: u64) -> Result<(), i32> { self.inner.blkzone_range_ioctl(fd, o, s, n) }
        fn sysv_ipc_rmid(&mut self, k: u8, i: i32) -> Result<(), i32> { self.inner.sysv_ipc_rmid(k, i) }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> { self.inner.sysv_ipc_maxid(k) }
        fn sysv_ipc_stat_id(&self, k: u8, i: i32) -> Result<(i32, i32), i32> { self.inner.sysv_ipc_stat_id(k, i) }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> { self.inner.posix_ipc_unlink(k, n) }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, m: u64) -> Result<u64, i32> { self.inner.fitrim_ioctl(fd, s, l, m) }
        fn prlimit64_call(&mut self, p: i32, r: i32, n: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.inner.prlimit64_call(p, r, n) }
        fn rtc_read_time(&self, fd: i32) -> Result<rustbox_sys::RtcDateTime, i32> { self.inner.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<rustbox_sys::RtcWkalm, i32> { self.inner.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, dt: &rustbox_sys::RtcDateTime) -> Result<(), i32> { self.inner.rtc_wkalm_set(fd, e, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &rustbox_sys::RtcDateTime, a: bool) -> Result<(), i32> { self.inner.rtc_alarm_set(fd, dt, a) }
        fn wdctl_read_info(&self, fd: i32) -> Result<rustbox_sys::WatchdogDevInfo, (&'static [u8], i32)> { self.inner.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> { self.inner.wdctl_set_timeout(fd, t) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, p: i32) -> Result<i32, i32> { self.inner.wdctl_set_pretimeout(fd, p) }
        fn wdctl_set_options(&mut self, fd: i32, f: i32) -> Result<(), i32> { self.inner.wdctl_set_options(fd, f) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.inner.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> { self.inner.kill_sigqueue(p, s, v) }
        fn pidfd_send_sig(&mut self, p: i32, s: i32, v: Option<i32>) -> Result<(), i32> { self.inner.pidfd_send_sig(p, s, v) }
        fn enosys_environ_addr(&self) -> u64 { self.inner.enosys_environ_addr() }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) { self.inner.enosys_exec(b, f, a) }
        fn sysv_ipc_ctl_buf(&self, k: u8, i: i32, c: i32) -> Result<(i32, [u8; 256]), i32> { self.inner.sysv_ipc_ctl_buf(k, i, c) }
        fn clock_gettime_id(&self, c: i32) -> Result<(i64, i64), i32> { self.inner.clock_gettime_id(c) }
        fn clock_getres_id(&self, c: i32) -> Result<(i64, i64), i32> { self.inner.clock_getres_id(c) }
        fn unix_stream_call_uuidd(&mut self, s: &[u8], r: &[u8], m: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.inner.unix_stream_call_uuidd(s, r, m) }
        fn tioclinux_ioctl(&mut self, fd: i32, a: &mut [u8]) -> Result<i32, i32> { self.inner.tioclinux_ioctl(fd, a) }
        fn klogctl_call(&mut self, t: i32, l: i32) -> Result<i32, i32> { self.inner.klogctl_call(t, l) }
        fn setns_fd(&mut self, fd: i32, n: i32) -> Result<(), i32> { self.inner.setns_fd(fd, n) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, f: &[u8], a: &[&[u8]], e: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.inner.fork_exec_wait_ns(f, a, e) }
        fn prctl_op(&mut self, o: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<i32, i32> { self.inner.prctl_op(o, a2, a3, a4, a5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.inner.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresgid_ids(r, e, s) }
        fn capget_v3(&self, p: i32) -> Result<[(u32, u32, u32); 2], i32> { self.inner.capget_v3(p) }
        fn capset_v3(&mut self, d: [(u32, u32, u32); 2]) -> Result<(), i32> { self.inner.capset_v3(d) }
        fn mount_fs(&mut self, s: Option<&[u8]>, t: &[u8], ft: Option<&[u8]>, fl: u64, d: Option<&[u8]>) -> Result<(), i32> { self.inner.mount_fs(s, t, ft, fl, d) }
        fn klogctl_read_buf(&mut self, t: i32, b: &mut [u8]) -> Result<usize, i32> { self.inner.klogctl_read_buf(t, b) }
        fn swapon_path(&mut self, p: &[u8], f: i32) -> Result<(), i32> { self.inner.swapon_path(p, f) }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> { self.inner.unshare_flags(f) }
        fn run_pty_script(&mut self, s: &[u8], c: Option<&[u8]>, ea: Option<&[&[u8]]>, e: bool, of: Option<i32>, mb: Option<u64>, fl: bool) -> Result<(i32, bool), (&'static [u8], i32)> { self.inner.run_pty_script(s, c, ea, e, of, mb, fl) }
        fn xattr_list(&self, p: &[u8], f: bool) -> Result<Vec<Vec<u8>>, i32> { self.inner.xattr_list(p, f) }
        fn xattr_get(&self, p: &[u8], n: &[u8], f: bool) -> Result<Vec<u8>, i32> { self.inner.xattr_get(p, n, f) }
        fn xattr_set(&mut self, p: &[u8], n: &[u8], v: &[u8], fl: i32, f: bool) -> Result<(), i32> { self.inner.xattr_set(p, n, v, fl, f) }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.inner.xattr_remove(p, n, f) }
        fn netlink_dump_routes(&self, f: u8) -> Result<Vec<rustbox_sys::NetlinkRoute>, i32> { self.inner.netlink_dump_routes(f) }
        fn fork_exec_capture(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], cs: bool, ss: bool) -> Result<(i32, Vec<u8>), i32> { self.inner.fork_exec_capture(f, a, e, cs, ss) }

        fn unix_socket_connect(&mut self, path: &[u8], _sock_mode: u8) -> Result<i32, i32> {
            let Some(&handler) = self.unix_servers.get(path) else {
                return Err(111);
            };
            let fd = self.next_sock_fd;
            self.next_sock_fd += 1;
            self.socks.insert(
                fd,
                SockMock {
                    connected_port: 0,
                    peer_ip: Vec::new(),
                    rx_buf: Vec::new(),
                    rx_pos: 0,
                    tx_buf: Vec::new(),
                    tx_handled: 0,
                    handler: Some(handler),
                },
            );
            Ok(fd)
        }

        fn net_socket(&mut self, _domain: i32, _sock_type: i32, _protocol: i32) -> Result<i32, i32> {
            let fd = self.next_sock_fd;
            self.next_sock_fd += 1;
            self.socks.insert(
                fd,
                SockMock {
                    connected_port: 0,
                    peer_ip: vec![127, 0, 0, 1],
                    rx_buf: Vec::new(),
                    rx_pos: 0,
                    tx_buf: Vec::new(),
                    tx_handled: 0,
                    handler: None,
                },
            );
            Ok(fd)
        }

        fn net_set_timeout_ms(&mut self, _fd: i32, _recv_ms: u32, _send_ms: u32) -> Result<(), i32> {
            Ok(())
        }

        fn net_shutdown(&mut self, _fd: i32, _how: i32) -> Result<(), i32> {
            Ok(())
        }

        fn net_connect_v4(&mut self, fd: i32, addr: SockAddrIn4, _timeout_ms: u32) -> Result<(), i32> {
            if self.connect_fail {
                return Err(111);
            }
            let Some(&handler) = self.tcp_servers.get(&addr.port) else {
                return Err(111);
            };
            let s = self.socks.get_mut(&fd).ok_or(9)?;
            s.connected_port = addr.port;
            s.peer_ip = addr.ip.to_vec();
            s.handler = Some(handler);
            handler(&[], 0, &mut s.rx_buf);
            Ok(())
        }

        fn net_connect_v6(&mut self, fd: i32, addr: SockAddrIn6, timeout_ms: u32) -> Result<(), i32> {
            self.net_connect_v4(
                fd,
                SockAddrIn4 {
                    ip: [127, 0, 0, 1],
                    port: addr.port,
                },
                timeout_ms,
            )
        }

        fn net_sendto_v4(&mut self, fd: i32, buf: &[u8], _flags: i32, addr: SockAddrIn4) -> Result<usize, i32> {
            let handler = *self.udp_handlers.get(&addr.port).ok_or(111)?;
            let s = self.socks.get_mut(&fd).ok_or(9)?;
            s.connected_port = addr.port;
            s.peer_ip = addr.ip.to_vec();
            if let Some((reply, src_port)) = handler(buf, &addr.ip, addr.port) {
                s.rx_buf.extend_from_slice(&reply);
                s.connected_port = src_port;
            }
            Ok(buf.len())
        }

        fn net_recvfrom(&mut self, fd: i32, buf: &mut [u8], _flags: i32, _timeout_ms: u32) -> Result<(usize, Vec<u8>, u16), i32> {
            let s = self.socks.get_mut(&fd).ok_or(9)?;
            let avail = s.rx_buf.len().saturating_sub(s.rx_pos);
            if avail == 0 {
                return Err(110);
            }
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&s.rx_buf[s.rx_pos..s.rx_pos + n]);
            s.rx_pos += n;
            Ok((n, s.peer_ip.clone(), s.connected_port))
        }
    }

    #[test]
    fn test_dns_hosts_and_resolv_conf() {
        let mut sys = NetMockSys::new();
        sys.inner
            .files
            .insert(b"/etc/hosts".to_vec(), b"10.1.2.3 internal.local\n".to_vec());
        let spec = TransferSpec::default();
        assert_eq!(
            resolve_host(&mut sys, &spec, b"internal.local", 80).unwrap(),
            vec![IpAddr::V4([10, 1, 2, 3])]
        );
        assert_eq!(
            resolve_host(&mut sys, &spec, b"127.0.0.1", 80).unwrap(),
            vec![IpAddr::V4([127, 0, 0, 1])]
        );
        // Unknown host when DNS fails -> exit 6
        assert_eq!(
            resolve_host(&mut sys, &spec, b"nonexistent.invalid", 80),
            Err(CURLE_COULDNT_RESOLVE_HOST)
        );
    }

    #[test]
    fn test_dns_udp_query_via_resolv_conf() {
        fn dns_responder(pkt: &[u8], _ip: &[u8], _port: u16) -> Option<(Vec<u8>, u16)> {
            let mut resp = pkt.to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[7] = 1; // ANCOUNT=1
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&[93, 184, 216, 34]);
            Some((resp, 53))
        }

        let mut sys = NetMockSys::new();
        sys.inner
            .files
            .insert(b"/etc/resolv.conf".to_vec(), b"nameserver 127.0.0.53\n".to_vec());
        sys.udp_handlers.insert(53, dns_responder);
        let spec = TransferSpec::default();
        assert_eq!(
            resolve_host(&mut sys, &spec, b"example.com", 80).unwrap(),
            vec![IpAddr::V4([93, 184, 216, 34])]
        );
    }

    #[test]
    fn test_http_chunked_gzip_redirects_and_fail() {
        fn http_srv(tx: &[u8], handled: usize, rx: &mut Vec<u8>) {
            if tx.is_empty() || handled > 0 || !tx.windows(4).any(|w| w == b"\r\n\r\n") {
                return;
            }
            if tx.starts_with(b"GET /redir ") {
                rx.extend_from_slice(
                    b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n",
                );
            } else if tx.starts_with(b"GET /final ") {
                let gz = crate::gzip_cmd::gzip_compress_bytes(b"final-gz-body", 6);
                rx.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
                );
                rx.extend_from_slice(format!("{:x}\r\n", gz.len()).as_bytes());
                rx.extend_from_slice(&gz);
                rx.extend_from_slice(b"\r\n0\r\n\r\n");
            } else if tx.starts_with(b"GET /err ") {
                rx.extend_from_slice(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot-found",
                );
            } else if tx.starts_with(b"GET /loop ") {
                rx.extend_from_slice(
                    b"HTTP/1.1 301 Moved\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n",
                );
            }
        }

        let mut sys = NetMockSys::new();
        sys.tcp_servers.insert(80, http_srv);

        let rc = run_curl(
            &mut sys,
            &[
                b"curl",
                b"-s",
                b"-L",
                b"--compressed",
                b"-w",
                b"|%{http_code}|%{num_redirects}",
                b"http://127.0.0.1/redir",
            ],
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.inner.stdout, b"final-gz-body|200|1");

        sys.inner.stdout.clear();
        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"-f", b"http://127.0.0.1/err"]);
        assert_eq!(rc, 22);
        assert!(sys.inner.stdout.is_empty());

        sys.inner.stdout.clear();
        let rc = run_curl(
            &mut sys,
            &[b"curl", b"-s", b"--fail-with-body", b"http://127.0.0.1/err"],
        );
        assert_eq!(rc, 22);
        assert_eq!(sys.inner.stdout, b"not-found");

        sys.inner.stdout.clear();
        let rc = run_curl(
            &mut sys,
            &[
                b"curl",
                b"-s",
                b"-L",
                b"--max-redirs",
                b"2",
                b"http://127.0.0.1/loop",
            ],
        );
        assert_eq!(rc, 47);
    }

    #[test]
    fn test_http_proxy_connect_and_unix_socket() {
        fn proxy_srv(tx: &[u8], handled: usize, rx: &mut Vec<u8>) {
            if tx.is_empty() {
                return;
            }
            let new_data = &tx[handled..];
            if new_data.starts_with(b"CONNECT ") {
                rx.extend_from_slice(b"HTTP/1.1 200 Connection Established\r\n\r\n");
            } else if new_data.starts_with(b"GET /proxied ") {
                rx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\ntunneled");
            }
        }
        fn unix_srv(tx: &[u8], handled: usize, rx: &mut Vec<u8>) {
            if tx.is_empty() || handled > 0 {
                return;
            }
            if tx.starts_with(b"GET /info ") {
                rx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nunix");
            }
        }

        let mut sys = NetMockSys::new();
        sys.tcp_servers.insert(3128, proxy_srv);
        sys.unix_servers.insert(b"/var/run/docker.sock".to_vec(), unix_srv);

        let rc = run_curl(
            &mut sys,
            &[
                b"curl",
                b"-s",
                b"-p",
                b"-x",
                b"http://127.0.0.1:3128",
                b"http://example.com/proxied",
            ],
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.inner.stdout, b"tunneled");

        sys.inner.stdout.clear();
        let rc = run_curl(
            &mut sys,
            &[
                b"curl",
                b"-s",
                b"--unix-socket",
                b"/var/run/docker.sock",
                b"http://localhost/info",
            ],
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.inner.stdout, b"unix");
    }

    #[test]
    fn test_ftp_client_retr_nlst_and_error() {
        fn ftp_ctrl(tx: &[u8], handled: usize, rx: &mut Vec<u8>) {
            if tx.is_empty() && handled == 0 {
                rx.extend_from_slice(b"220 Mock FTP ready\r\n");
                return;
            }
            let cmd = &tx[handled..];
            if cmd.starts_with(b"USER ") {
                rx.extend_from_slice(b"331 Password required\r\n");
            } else if cmd.starts_with(b"PASS ") {
                rx.extend_from_slice(b"230 Logged in\r\n");
            } else if cmd.starts_with(b"TYPE ") {
                rx.extend_from_slice(b"200 Type set\r\n");
            } else if cmd.starts_with(b"EPSV") {
                rx.extend_from_slice(b"229 Entering Extended Passive Mode (|||2020|)\r\n");
            } else if cmd.starts_with(b"RETR missing") {
                rx.extend_from_slice(b"550 File not found\r\n");
            } else if cmd.starts_with(b"RETR ") {
                rx.extend_from_slice(b"150 Opening data connection\r\n226 Transfer complete\r\n");
            } else if cmd.starts_with(b"NLST") {
                rx.extend_from_slice(b"150 Listing\r\n226 Done\r\n");
            } else if cmd.starts_with(b"QUIT") {
                rx.extend_from_slice(b"221 Bye\r\n");
            }
        }
        fn ftp_data(tx: &[u8], handled: usize, rx: &mut Vec<u8>) {
            if tx.is_empty() && handled == 0 {
                rx.extend_from_slice(b"ftp-payload");
            }
        }

        let mut sys = NetMockSys::new();
        sys.tcp_servers.insert(21, ftp_ctrl);
        sys.tcp_servers.insert(2020, ftp_data);

        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"ftp://user:pass@127.0.0.1/file.bin"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.inner.stdout, b"ftp-payload");

        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"ftp://127.0.0.1/missing"]);
        assert_eq!(rc, 19);
    }

    #[test]
    fn test_tftp_client_rrq_oack_and_error() {
        fn tftp_srv(pkt: &[u8], _ip: &[u8], _port: u16) -> Option<(Vec<u8>, u16)> {
            let op = u16::from_be_bytes([pkt[0], pkt[1]]);
            if op == TFTP_RRQ {
                if pkt[2..].starts_with(b"missing\0") {
                    let mut err = Vec::new();
                    err.extend_from_slice(&TFTP_ERROR.to_be_bytes());
                    err.extend_from_slice(&1u16.to_be_bytes());
                    err.extend_from_slice(b"File not found\0");
                    return Some((err, 45001));
                }
                if pkt.windows(8).any(|w| w == b"blksize\0") {
                    let mut oack = Vec::new();
                    oack.extend_from_slice(&TFTP_OACK.to_be_bytes());
                    oack.extend_from_slice(b"blksize\01024\0");
                    return Some((oack, 45001));
                }
                let mut data = Vec::new();
                data.extend_from_slice(&TFTP_DATA.to_be_bytes());
                data.extend_from_slice(&1u16.to_be_bytes());
                data.extend_from_slice(b"tftp-ok");
                return Some((data, 45001));
            }
            if op == TFTP_ACK && u16::from_be_bytes([pkt[2], pkt[3]]) == 0 {
                let mut data = Vec::new();
                data.extend_from_slice(&TFTP_DATA.to_be_bytes());
                data.extend_from_slice(&1u16.to_be_bytes());
                data.extend_from_slice(b"tftp-oack-ok");
                return Some((data, 45001));
            }
            None
        }

        let mut sys = NetMockSys::new();
        sys.udp_handlers.insert(69, tftp_srv);
        sys.udp_handlers.insert(45001, tftp_srv);

        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"tftp://127.0.0.1/hello.txt"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.inner.stdout, b"tftp-ok");

        sys.inner.stdout.clear();
        let rc = run_curl(
            &mut sys,
            &[
                b"curl",
                b"-s",
                b"--tftp-blksize",
                b"1024",
                b"tftp://127.0.0.1/big.txt",
            ],
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.inner.stdout, b"tftp-oack-ok");

        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"tftp://127.0.0.1/missing"]);
        assert_eq!(rc, 78);
    }

    #[test]
    fn test_https_ca_bundle_priority_and_tls_errors() {
        let mut sys = NetMockSys::new();
        sys.inner
            .files
            .insert(b"/etc/ssl/certs/ca-certificates.crt".to_vec(), b"DEFAULT1".to_vec());
        sys.inner
            .files
            .insert(b"/env_ssl.pem".to_vec(), b"ENV_SSL".to_vec());
        sys.inner
            .files
            .insert(b"/env_curl.pem".to_vec(), b"ENV_CURL".to_vec());
        sys.inner
            .files
            .insert(b"/cli_ca.pem".to_vec(), b"CLI_CA".to_vec());

        let mut spec = TransferSpec::default();
        assert_eq!(
            load_ca_pem(&sys, &spec).unwrap(),
            b"DEFAULT1"
        );
        sys.inner
            .env
            .push((b"SSL_CERT_FILE".to_vec(), b"/env_ssl.pem".to_vec()));
        assert_eq!(load_ca_pem(&sys, &spec).unwrap(), b"ENV_SSL");
        sys.inner
            .env
            .push((b"CURL_CA_BUNDLE".to_vec(), b"/env_curl.pem".to_vec()));
        assert_eq!(load_ca_pem(&sys, &spec).unwrap(), b"ENV_CURL");
        spec.cacert = Some(b"/cli_ca.pem".to_vec());
        assert_eq!(load_ca_pem(&sys, &spec).unwrap(), b"CLI_CA");
        spec.insecure = true;
        assert!(load_ca_pem(&sys, &spec).unwrap().is_empty());

        assert_eq!(
            map_tls_error(TlsError::Certificate("untrusted")),
            CURLE_PEER_FAILED_VERIFICATION
        );
        assert_eq!(
            map_tls_error(TlsError::Protocol("bad handshake")),
            CURLE_SSL_CONNECT_ERROR
        );

        // Plain non-TLS reply on port 443 -> TLS handshake error exit 35
        fn bad_tls_srv(tx: &[u8], handled: usize, rx: &mut Vec<u8>) {
            if !tx.is_empty() && handled == 0 {
                rx.extend_from_slice(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        }
        sys.tcp_servers.insert(443, bad_tls_srv);
        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"-k", b"https://127.0.0.1/"]);
        assert_eq!(rc, CURLE_SSL_CONNECT_ERROR);
    }
}
