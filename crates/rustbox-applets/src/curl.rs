// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustbox_core::archive_net_awk::http_range_end;
use rustbox_core::base64::{decode_sextet, encode_raw as base64_encode};
use rustbox_core::dns::{
    DnsAnswer, IpAddr, QTYPE_A, QTYPE_AAAA, decode_dns_response_checked, encode_dns_query,
    lookup_etc_hosts, parse_ipv4, parse_ipv6, parse_resolv_conf,
};
use rustbox_core::tls13::{Tls13ClientStream, TlsConfig, TlsError, TlsIo};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{SockAddrIn4, SockAddrIn6, Sys};

use crate::common::{emit_stderr, finish_stdout, read_input_or_stdin, write_stdout_checked};
use crate::curl_proto::{
    CookieStore, ImapSession, LibcurlDumpOpts, LibcurlMimeField, LibcurlMimeSubPart, ProtoIo,
    SocksKind, apply_glob_vars, build_digest_header, build_libcurl_c, expand_url_glob,
    guess_mime_type, imap_logout, load_netrc_credentials, parse_digest_challenge,
    parse_http_date_secs, rewrite_ipfs_url, run_dict, run_gopher, run_imap_session, run_mqtt,
    run_pop3, run_rtsp, run_smtp, run_telnet, run_ws, socks_handshake, validate_glob_vars,
    validate_sasl_login_options,
};
use crate::wave28_catalog::{
    CURL_CONFIG_BUILT_SHARED, CURL_CONFIG_CA, CURL_CONFIG_CC, CURL_CONFIG_CFLAGS,
    CURL_CONFIG_CONFIGURE, CURL_CONFIG_FEATURES, CURL_CONFIG_HELP, CURL_CONFIG_LIBS,
    CURL_CONFIG_PREFIX, CURL_CONFIG_PROTOCOLS, CURL_CONFIG_STATIC_LIBS, CURL_CONFIG_VERNUM,
    CURL_CONFIG_VERSION, CURL_HELP_ALL_LEN, CURL_HELP_ALL_ZLIB, CURL_HELP_ENTRIES, CURL_HELP_LEN,
    CURL_HELP_ZLIB, CURL_MANUAL_LEN, CURL_MANUAL_ZLIB,
};

// Linux socket constants matching rustbox-sys
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SHUT_RDWR: i32 = 2;
const EAGAIN: i32 = 11;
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
const CURLE_FTP_ACCEPT_FAILED: i32 = 10;
const CURLE_FTP_WEIRD_PASS_REPLY: i32 = 11;
const CURLE_FTP_WEIRD_PASV_REPLY: i32 = 13;
const CURLE_FTP_WEIRD_227_FORMAT: i32 = 14;
const CURLE_FTP_COULDNT_SET_TYPE: i32 = 17;
const CURLE_PARTIAL_FILE: i32 = 18;
const CURLE_FTP_COULDNT_RETR_FILE: i32 = 19;
const CURLE_QUOT_ERROR: i32 = 21;
const CURLE_HTTP_RETURNED_ERROR: i32 = 22;
const CURLE_WRITE_ERROR: i32 = 23;
const CURLE_UPLOAD_FAILED: i32 = 25;
const CURLE_READ_ERROR: i32 = 26;
const CURLE_OPERATION_TIMEDOUT: i32 = 28;
const CURLE_FTP_PORT_FAILED: i32 = 30;
const CURLE_RANGE_ERROR: i32 = 33;
const CURLE_SSL_CONNECT_ERROR: i32 = 35;
const CURLE_BAD_DOWNLOAD_RESUME: i32 = 36;
const CURLE_FILE_COULDNT_READ_FILE: i32 = 37;
const CURLE_BAD_FUNCTION_ARGUMENT: i32 = 43;
const CURLE_INTERFACE_FAILED: i32 = 45;
const CURLE_TOO_MANY_REDIRECTS: i32 = 47;
const CURLE_SETOPT_OPTION_SYNTAX: i32 = 49;
const CURLE_GOT_NOTHING: i32 = 52;
const CURLE_SEND_ERROR: i32 = 55;
const CURLE_RECV_ERROR: i32 = 56;
const CURLE_PEER_FAILED_VERIFICATION: i32 = 60;
const CURLE_BAD_CONTENT_ENCODING: i32 = 61;
const CURLE_FILESIZE_EXCEEDED: i32 = 63;
const CURLE_USE_SSL_FAILED: i32 = 64;
const CURLE_LOGIN_DENIED: i32 = 67;
const CURLE_TFTP_PERM: i32 = 69;
const CURLE_REMOTE_DISK_FULL: i32 = 70;
const CURLE_TFTP_ILLEGAL: i32 = 71;
const CURLE_SSL_CACERT_BADFILE: i32 = 77;
const CURLE_REMOTE_FILE_NOT_FOUND: i32 = 78;
const CURLE_FTP_PRET_FAILED: i32 = 84;
const CURLE_PROXY: i32 = 97;
const CURLE_TOO_LARGE: i32 = 100;

const CURL_VERSION_OUTPUT: &[u8] = concat!(
    "curl 8.23.0 (x86_64-pc-linux-gnu) libcurl/8.23.0 rustbox-tls/1.3 zlib/rustbox\n",
    "Release-Date: 2026-10-14\n",
    "Protocols: dict file ftp gopher http https imap ipfs ipns mqtt pop3 rtsp smtp telnet tftp ws\n",
    "Features: alt-svc AsynchDNS IPv6 Largefile SSL threadsafe UnixSockets libz\n",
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpReqKind {
    Unset,
    Head,
    Post,
    Form,
    Upload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OutputSlot {
    File(Vec<u8>),
    RemoteName,
    Null,
    Stdout,
}

#[derive(Clone, Debug)]
struct TransferSpec {
    silent: bool,
    show_error: bool,
    verbose: bool,
    head: bool,
    req_kind: HttpReqKind,
    explicit_req_arg: bool,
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
    explicit_basic: bool,
    explicit_no_basic: bool,
    digest: bool,
    anyauth: bool,
    proxy_digest: bool,
    proxy_anyauth: bool,
    netrc: bool,
    netrc_optional: bool,
    netrc_file: Option<Vec<u8>>,
    range: Option<ByteRange>,
    raw_range: Option<Vec<u8>>,
    continue_at: Option<u64>,
    continue_auto: bool,
    use_resume: bool,
    compressed: bool,
    tr_encoding: bool,
    raw: bool,
    ignore_content_length: bool,
    data_items: Vec<DataItem>,
    form_items: Vec<FormItem>,
    form_escape: bool,
    upload_file: Option<Vec<u8>>,
    upload_files: Vec<Vec<u8>>,
    upload_flags: Option<Vec<u8>>,
    append: bool,
    crlf: bool,
    url_queries: Vec<Vec<u8>>,
    path_as_is: bool,
    location: bool,
    follow: bool,
    follow_overrode_location: bool,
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
    outputs: Vec<Vec<u8>>,
    output_slots: Vec<OutputSlot>,
    output_dir: Option<Vec<u8>>,
    remote_name: bool,
    remote_name_all: bool,
    remote_header_name: bool,
    out_null: bool,
    create_dirs: bool,
    no_clobber: bool,
    explicit_clobber: bool,
    skip_existing: bool,
    remove_on_error: bool,
    remote_time: bool,
    progress_bar: bool,
    write_out: Option<Vec<u8>>,
    proxy: Option<Vec<u8>>,
    proxy10: Option<Vec<u8>>,
    proxy_tunnel: bool,
    proxy_user: Option<Vec<u8>>,
    proxy_service_name: Option<Vec<u8>>,
    proxy_headers: Vec<Vec<u8>>,
    noproxy: Option<Vec<u8>>,
    suppress_connect_headers: bool,
    socks_proxy: Option<(SocksKind, Vec<u8>)>,
    unix_socket: Option<Vec<u8>>,
    abstract_unix_socket: Option<Vec<u8>>,
    interface_spec: Option<Vec<u8>>,
    no_keepalive: bool,
    ipv4_only: bool,
    ipv6_only: bool,
    resolve_entries: Vec<Vec<u8>>,
    connect_to_entries: Vec<Vec<u8>>,
    dns_servers: Option<Vec<u8>>,
    connect_timeout_ms: u32,
    max_time_ms: u32,
    expect100_timeout_ms: u32,
    haproxy_protocol: bool,
    haproxy_clientip: Option<Vec<u8>>,
    cacert: Option<Vec<u8>>,
    capath: Option<Vec<u8>>,
    insecure: bool,
    proxy_cacert: Option<Vec<u8>>,
    proxy_capath: Option<Vec<u8>>,
    proxy_insecure: bool,
    no_alpn: bool,
    ssl_version: Option<Vec<u8>>,
    ssl_max_version: Option<Vec<u8>>,
    proxy_ssl_version: Option<Vec<u8>>,
    ssl_try: bool,
    ssl_reqd: bool,
    ftp_ssl_control: bool,
    list_only: bool,
    use_ascii: bool,
    disable_eprt: bool,
    disable_epsv: bool,
    ftp_pret: bool,
    ftp_skip_pasv_ip: bool,
    ftp_create_dirs: bool,
    ftp_account: Option<Vec<u8>>,
    ftp_alt_to_user: Option<Vec<u8>>,
    ftp_method: Option<Vec<u8>>,
    ftp_port: Option<Vec<u8>>,
    quote_cmds: Vec<Vec<u8>>,
    tftp_blksize: usize,
    tftp_no_options: bool,
    mail_from: Option<Vec<u8>>,
    mail_rcpt: Vec<Vec<u8>>,
    mail_rcpt_allowfails: bool,
    login_options: Option<Vec<u8>>,
    sasl_authzid: Option<Vec<u8>>,
    sasl_ir: bool,
    trace_enabled: bool,
    telnet_options: Vec<Vec<u8>>,
    ipfs_gateway: Option<Vec<u8>>,
    libcurl_path: Option<Vec<u8>>,
    time_cond_raw: Option<Vec<u8>>,
    retry: u32,
    retry_delay_ms: u64,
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
            req_kind: HttpReqKind::Unset,
            explicit_req_arg: false,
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
            explicit_basic: false,
            explicit_no_basic: false,
            digest: false,
            anyauth: false,
            proxy_digest: false,
            proxy_anyauth: false,
            netrc: false,
            netrc_optional: false,
            netrc_file: None,
            range: None,
            raw_range: None,
            continue_at: None,
            continue_auto: false,
            use_resume: false,
            compressed: false,
            tr_encoding: false,
            raw: false,
            ignore_content_length: false,
            data_items: Vec::new(),
            form_items: Vec::new(),
            form_escape: false,
            upload_file: None,
            upload_files: Vec::new(),
            upload_flags: None,
            append: false,
            crlf: false,
            url_queries: Vec::new(),
            path_as_is: false,
            location: false,
            follow: false,
            follow_overrode_location: false,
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
            outputs: Vec::new(),
            output_slots: Vec::new(),
            output_dir: None,
            remote_name: false,
            remote_name_all: false,
            remote_header_name: false,
            out_null: false,
            create_dirs: false,
            no_clobber: false,
            explicit_clobber: false,
            skip_existing: false,
            remove_on_error: false,
            remote_time: false,
            progress_bar: false,
            write_out: None,
            proxy: None,
            proxy10: None,
            proxy_tunnel: false,
            proxy_user: None,
            proxy_service_name: None,
            proxy_headers: Vec::new(),
            noproxy: None,
            suppress_connect_headers: false,
            socks_proxy: None,
            unix_socket: None,
            abstract_unix_socket: None,
            interface_spec: None,
            no_keepalive: false,
            ipv4_only: false,
            ipv6_only: false,
            resolve_entries: Vec::new(),
            connect_to_entries: Vec::new(),
            dns_servers: None,
            connect_timeout_ms: 300_000,
            max_time_ms: 0,
            expect100_timeout_ms: 1000,
            haproxy_protocol: false,
            haproxy_clientip: None,
            cacert: None,
            capath: None,
            insecure: false,
            proxy_cacert: None,
            proxy_capath: None,
            proxy_insecure: false,
            no_alpn: false,
            ssl_version: None,
            ssl_max_version: None,
            proxy_ssl_version: None,
            ssl_try: false,
            ssl_reqd: false,
            ftp_ssl_control: false,
            list_only: false,
            use_ascii: false,
            disable_eprt: false,
            disable_epsv: false,
            ftp_pret: false,
            ftp_skip_pasv_ip: true,
            ftp_create_dirs: false,
            ftp_account: None,
            ftp_alt_to_user: None,
            ftp_method: None,
            ftp_port: None,
            quote_cmds: Vec::new(),
            tftp_blksize: 512,
            tftp_no_options: false,
            mail_from: None,
            mail_rcpt: Vec::new(),
            mail_rcpt_allowfails: false,
            login_options: None,
            sasl_authzid: None,
            sasl_ir: false,
            trace_enabled: false,
            telnet_options: Vec::new(),
            ipfs_gateway: None,
            libcurl_path: None,
            time_cond_raw: None,
            retry: 0,
            retry_delay_ms: 0,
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
    auth_param: Option<Vec<u8>>,
    host: Vec<u8>,
    is_ipv6: bool,
    port: u16,
    port_explicit: bool,
    path: Vec<u8>,
    query: Option<Vec<u8>>,
    fragment: Option<Vec<u8>>,
    ftp_type: Option<u8>,
    ftp_type_raw: Option<u8>,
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
            let bare_v6 = match self.host.iter().position(|&b| b == b'%') {
                Some(z) => &self.host[..z],
                None => &self.host,
            };
            h.extend_from_slice(bare_v6);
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
    size_delivered: usize,
    size_upload: usize,
    size_header: usize,
    size_request: usize,
    num_headers: usize,
    url_effective: Vec<u8>,
    url: Vec<u8>,
    urlnum: usize,
    redirect_url: Vec<u8>,
    referer: Vec<u8>,
    effective_method: Vec<u8>,
    content_type: Vec<u8>,
    scheme: Vec<u8>,
    remote_ip: Vec<u8>,
    remote_port: u16,
    local_ip: Vec<u8>,
    local_port: u16,
    http_version: &'static [u8],
    time_connect_us: u64,
    num_redirects: u32,
    num_connects: u32,
    num_retries: u32,
    remote_mtime: Option<i64>,
    ftp_transient: bool,
    retry_after_secs: Option<u64>,
    filename_effective: Vec<u8>,
    errormsg: Vec<u8>,
    resp_headers: Vec<(Vec<u8>, Vec<u8>)>,
    all_resp_headers: Vec<(Vec<u8>, Vec<u8>)>,
    partial_headers: Vec<u8>,
    partial_body: Vec<u8>,
    dump_only_headers: Vec<u8>,
    trailers: Vec<u8>,
    timecond_unmet: bool,
    unmet_is_304: bool,
    wrote_file: bool,
    wrote_file_body: bool,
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

fn parse_seconds_to_u64_ms(s: &[u8]) -> Option<u64> {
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
    let mut ms = whole.checked_mul(1000)?;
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
            ms = ms.checked_add(frac_ms)?;
        }
    }
    if ms > i64::MAX as u64 {
        return None;
    }
    Some(ms)
}

fn parse_seconds_to_ms(s: &[u8]) -> Option<u32> {
    parse_seconds_to_u64_ms(s).map(|ms| ms.min(u32::MAX as u64) as u32)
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

fn percent_encode_form_urlencode(input: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        if b == b' ' {
            out.push(b'+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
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

fn emit_curl_warnf(sys: &mut dyn Sys, spec: &TransferSpec, msg: &[u8]) {
    if spec.silent {
        return;
    }
    let termw = sys
        .env_var(b"COLUMNS")
        .and_then(|v| parse_u64_ascii(&v))
        .map(|n| n as usize)
        .filter(|&n| n > 9)
        .unwrap_or(79);
    let prefix = b"Warning: ";
    let width = termw.saturating_sub(prefix.len());
    let mut out = Vec::with_capacity(msg.len() + 32);
    let mut rem = msg;
    while !rem.is_empty() {
        out.extend_from_slice(prefix);
        if width > 0 && rem.len() > width {
            let mut cut = width - 1;
            while cut > 0 && rem[cut] != b' ' && rem[cut] != b'\t' {
                cut -= 1;
            }
            if cut == 0 {
                cut = width - 1;
            }
            out.extend_from_slice(&rem[..=cut]);
            out.push(b'\n');
            rem = &rem[cut + 1..];
        } else {
            out.extend_from_slice(rem);
            out.push(b'\n');
            break;
        }
    }
    emit_diag(sys, spec.stderr_path.as_deref(), &out);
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

fn write_fd_all_and_close(sys: &mut dyn Sys, fd: i32, data: &[u8]) -> Result<(), i32> {
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(65536);
        if let Err(e) = sys.write_fd(fd, &data[off..off + chunk]) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
        off += chunk;
    }
    sys.close_fd(fd)
}

fn write_file_trunc(sys: &mut dyn Sys, path: &[u8], data: &[u8], create_dirs: bool) -> Result<(), i32> {
    if create_dirs {
        ensure_parent_dirs(sys, path);
    }
    let fd = sys.open_create_mode(path, 0o666, true, false)?;
    write_fd_all_and_close(sys, fd, data)
}

fn write_file_append(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_write_target(path, true)?;
    write_fd_all_and_close(sys, fd, data)
}

// ---------------------------------------------------------------------------
// URL Parser & Normalizer
// ---------------------------------------------------------------------------

fn default_port_for_scheme(scheme: &[u8]) -> Option<u16> {
    match scheme {
        b"dict" => Some(2628),
        b"file" => Some(0),
        b"ftp" => Some(21),
        b"ftps" => Some(990),
        b"gopher" => Some(70),
        b"http" | b"ipfs" | b"ipns" | b"ws" => Some(80),
        b"https" | b"wss" => Some(443),
        b"imap" => Some(143),
        b"imaps" => Some(993),
        b"mqtt" => Some(1883),
        b"pop3" => Some(110),
        b"pop3s" => Some(995),
        b"rtsp" => Some(554),
        b"smtp" => Some(25),
        b"smtps" => Some(465),
        b"telnet" => Some(23),
        b"tftp" => Some(69),
        _ => None,
    }
}

fn is_supported_scheme(scheme: &[u8]) -> bool {
    matches!(
        scheme,
        b"dict"
            | b"file"
            | b"ftp"
            | b"ftps"
            | b"gopher"
            | b"http"
            | b"https"
            | b"imap"
            | b"imaps"
            | b"ipfs"
            | b"ipns"
            | b"mqtt"
            | b"pop3"
            | b"pop3s"
            | b"rtsp"
            | b"smtp"
            | b"smtps"
            | b"telnet"
            | b"tftp"
            | b"ws"
            | b"wss"
    )
}

const ALL_SUPPORTED_SCHEMES: &[&[u8]] = &[
    b"dict", b"file", b"ftp", b"ftps", b"gopher", b"http", b"https", b"imap", b"imaps", b"ipfs",
    b"ipns", b"mqtt", b"pop3", b"pop3s", b"rtsp", b"smtp", b"smtps", b"telnet", b"tftp", b"ws",
    b"wss",
];

fn parse_proto_spec_strict(proto_spec: &[u8]) -> Result<(), Vec<u8>> {
    for raw_tok in proto_spec.split(|&b| b == b',') {
        let tok = trim_ascii(raw_tok);
        if tok.is_empty() {
            continue;
        }
        let name = if let Some(rest) = tok.strip_prefix(b"+") {
            rest
        } else if let Some(rest) = tok.strip_prefix(b"-") {
            rest
        } else if let Some(rest) = tok.strip_prefix(b"=") {
            rest
        } else {
            tok
        };
        if !name.eq_ignore_ascii_case(b"all") && !is_supported_scheme(name) {
            return Err(name.to_vec());
        }
    }
    if ALL_SUPPORTED_SCHEMES
        .iter()
        .any(|s| protocol_allowed(s, Some(proto_spec)))
    {
        Ok(())
    } else {
        Err(proto_spec.to_vec())
    }
}

fn infer_default_scheme(raw: &[u8], explicit_default: Option<&[u8]>) -> Vec<u8> {
    if let Some(d) = explicit_default {
        return ascii_lower(d);
    }
    let host_part = raw.split(|&b| matches!(b, b'/' | b'?' | b'#' | b':')).next().unwrap_or(raw);
    let host_only = host_part.rsplit(|&b| b == b'@').next().unwrap_or(host_part);
    if host_only.len() >= 4 && host_only[..4].eq_ignore_ascii_case(b"ftp.") {
        return b"ftp".to_vec();
    }
    b"http".to_vec()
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

fn is_allowed_redirect_scheme(
    scheme: &[u8],
    proto_spec: Option<&[u8]>,
    proto_redir_spec: Option<&[u8]>,
) -> bool {
    let default_redir = b"-all,+http,+https,+ftp,+ftps";
    let base_allowed = match proto_spec {
        Some(ps) => {
            if !protocol_allowed(scheme, Some(ps)) {
                return false;
            }
            true
        }
        None => true,
    };
    if !base_allowed {
        return false;
    }
    match proto_redir_spec {
        Some(rs) => protocol_allowed(scheme, Some(rs)),
        None => {
            if proto_spec.is_some() {
                protocol_allowed(scheme, proto_spec) && protocol_allowed(scheme, Some(default_redir))
            } else {
                protocol_allowed(scheme, Some(default_redir))
            }
        }
    }
}

fn normalize_url_path(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b"/".to_vec();
    }
    let body = path.strip_prefix(b"/").unwrap_or(path);
    let raw_segs: Vec<&[u8]> = body.split(|&b| b == b'/').collect();
    let mut segs: Vec<&[u8]> = Vec::new();
    let last_idx = raw_segs.len().saturating_sub(1);
    let mut ended_with_dot = false;
    for (idx, &seg) in raw_segs.iter().enumerate() {
        if seg == b"." {
            if idx == last_idx {
                ended_with_dot = true;
            }
            continue;
        }
        if seg == b".." {
            segs.pop();
            if idx == last_idx {
                ended_with_dot = true;
            }
            continue;
        }
        segs.push(seg);
        ended_with_dot = false;
    }
    if ended_with_dot && !segs.is_empty() && segs.last() != Some(&b"".as_slice()) {
        segs.push(b"");
    }
    let mut out = Vec::with_capacity(path.len() + 1);
    for s in segs {
        out.push(b'/');
        out.extend_from_slice(s);
    }
    if out.is_empty() {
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

    let (scheme, rest) = if let Some(after_file) = raw.strip_prefix(b"file:") {
        if let Some(r) = after_file.strip_prefix(b"//") {
            (b"file".to_vec(), r)
        } else if after_file.starts_with(b"/") {
            (b"file".to_vec(), after_file)
        } else {
            return Err(CURLE_URL_MALFORMAT);
        }
    } else if raw.len() >= 5 && raw[..5].eq_ignore_ascii_case(b"file:") {
        let after_file = &raw[5..];
        if let Some(r) = after_file.strip_prefix(b"//") {
            (b"file".to_vec(), r)
        } else if after_file.starts_with(b"/") {
            (b"file".to_vec(), after_file)
        } else {
            return Err(CURLE_URL_MALFORMAT);
        }
    } else if let Some(pos) = raw.windows(3).position(|w| w == b"://") {
        let sch = &raw[..pos];
        if sch.is_empty()
            || !sch[0].is_ascii_alphabetic()
            || !sch
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(CURLE_URL_MALFORMAT);
        }
        let low_sch = ascii_lower(sch);
        let mut r = &raw[pos + 3..];
        if matches!(low_sch.as_slice(), b"http" | b"https") {
            if r.starts_with(b"//") {
                return Err(CURLE_URL_MALFORMAT);
            }
            if let Some(stripped) = r.strip_prefix(b"/") {
                r = stripped;
            }
        }
        (low_sch, r)
    } else if let Some(colon) = raw.iter().position(|&b| b == b':') {
        let sch = &raw[..colon];
        if raw.get(colon + 1) == Some(&b'/')
            && !sch.is_empty()
            && (sch.eq_ignore_ascii_case(b"http") || sch.eq_ignore_ascii_case(b"https"))
        {
            let mut r = &raw[colon + 1..];
            while r.starts_with(b"/") {
                r = &r[1..];
            }
            (ascii_lower(sch), r)
        } else {
            (infer_default_scheme(raw, default_scheme), raw)
        }
    } else {
        (infer_default_scheme(raw, default_scheme), raw)
    };

    if !is_supported_scheme(&scheme) {
        return Err(CURLE_UNSUPPORTED_PROTOCOL);
    }

    if scheme == b"file" {
        let path_part = if let Some(after_lh) = rest.strip_prefix(b"localhost") {
            if after_lh.is_empty() || after_lh.starts_with(b"/") {
                after_lh
            } else {
                return Err(CURLE_URL_MALFORMAT);
            }
        } else if !rest.starts_with(b"/") {
            // Only empty, localhost, or 127.0.0.1 hosts are accepted for file://
            if let Some(slash) = rest.iter().position(|&b| b == b'/') {
                let host = &rest[..slash];
                if !host.is_empty()
                    && !host.eq_ignore_ascii_case(b"localhost")
                    && host != b"127.0.0.1"
                {
                    return Err(CURLE_URL_MALFORMAT);
                }
                &rest[slash..]
            } else {
                return Err(CURLE_URL_MALFORMAT);
            }
        } else {
            rest
        };
        if path_part.is_empty() {
            return Err(CURLE_URL_MALFORMAT);
        }
        let no_frag = match path_part.iter().position(|&b| b == b'#') {
            Some(p) => &path_part[..p],
            None => path_part,
        };
        let clean_path = match no_frag.iter().position(|&b| b == b'?') {
            Some(p) => &no_frag[..p],
            None => no_frag,
        };
        return Ok(ParsedUrl {
            scheme,
            username: None,
            password: None,
            auth_param: None,
            host: b"localhost".to_vec(),
            is_ipv6: false,
            port: 0,
            port_explicit: false,
            path: clean_path.to_vec(),
            query: None,
            fragment: None,
            ftp_type: None,
            ftp_type_raw: None,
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
            return Err(CURLE_LOGIN_DENIED);
        }
        if authority[..at_pos].contains(&b'@') {
            return Err(CURLE_URL_MALFORMAT);
        }
        (Some(&authority[..at_pos]), &authority[at_pos + 1..])
    } else {
        (None, authority)
    };

    let split_auth_opts = matches!(
        scheme.as_slice(),
        b"imap" | b"imaps" | b"pop3" | b"pop3s" | b"smtp" | b"smtps"
    );
    let mut url_auth_param: Option<Vec<u8>> = None;
    let (username, password) = if let Some(ui) = userinfo {
        let (user_slice, pass_slice) = if let Some(colon) = ui.iter().position(|&b| b == b':') {
            (&ui[..colon], Some(&ui[colon + 1..]))
        } else {
            (ui, None)
        };
        let clean_user = if split_auth_opts {
            if let Some(semi) = user_slice.iter().position(|&b| b == b';') {
                url_auth_param = Some(percent_decode(&user_slice[semi + 1..]));
                &user_slice[..semi]
            } else {
                user_slice
            }
        } else {
            user_slice
        };
        let clean_pass = pass_slice.map(|ps| {
            if split_auth_opts {
                if let Some(semi) = ps.iter().position(|&b| b == b';') {
                    if url_auth_param.is_none() {
                        url_auth_param = Some(percent_decode(&ps[semi + 1..]));
                    }
                    percent_decode(&ps[..semi])
                } else {
                    percent_decode(ps)
                }
            } else {
                percent_decode(ps)
            }
        });
        (Some(percent_decode(clean_user)), clean_pass)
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

    if host.is_empty()
        || host.len() > 65535
        || host.iter().any(|&b| matches!(b, b'\\' | b'/' | b'?' | b'#'))
    {
        return Err(CURLE_URL_MALFORMAT);
    }

    // Split fragment, query, path
    let (before_frag, fragment) = if let Some(hash) = tail.iter().position(|&b| b == b'#') {
        (&tail[..hash], Some(tail[hash + 1..].to_vec()))
    } else {
        (tail, None)
    };
    let (raw_path, raw_query) = if let Some(qpos) = before_frag.iter().position(|&b| b == b'?') {
        (&before_frag[..qpos], Some(&before_frag[qpos + 1..]))
    } else {
        (before_frag, None)
    };

    let norm_url_part = |src: &[u8]| -> Vec<u8> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = Vec::with_capacity(src.len());
        let mut i = 0usize;
        while i < src.len() {
            if src[i] == b'%' && i + 2 < src.len() {
                let h1 = src[i + 1];
                let h2 = src[i + 2];
                if let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2)) {
                    let dec = (v1 << 4) | v2;
                    if dec.is_ascii_alphanumeric() || matches!(dec, b'-' | b'.' | b'_' | b'~') {
                        out.push(dec);
                    } else {
                        out.push(b'%');
                        out.push(h1.to_ascii_uppercase());
                        out.push(h2.to_ascii_uppercase());
                    }
                    i += 3;
                    continue;
                }
            }
            let b = src[i];
            if b >= 0x7f || b <= 0x20 {
                out.push(b'%');
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0x0f) as usize]);
            } else {
                out.push(b);
            }
            i += 1;
        }
        out
    };

    let query = raw_query.map(|q| if path_as_is { q.to_vec() } else { norm_url_part(q) });

    let mut path_vec = if raw_path.is_empty() {
        b"/".to_vec()
    } else if path_as_is {
        raw_path.to_vec()
    } else if scheme == b"ftp" && raw_path.starts_with(b"//") {
        let mut p = b"/".to_vec();
        p.extend_from_slice(&normalize_url_path(&raw_path[1..]));
        p
    } else {
        norm_url_part(&normalize_url_path(raw_path))
    };

    let mut ftp_type = None;
    let mut ftp_type_raw = None;
    let mut tftp_mode = None;
    if scheme == b"ftp" {
        if let Some(semi) = path_vec.windows(6).rposition(|w| w.eq_ignore_ascii_case(b";type=")) {
            if semi + 7 == path_vec.len() {
                let raw_t = path_vec[semi + 6];
                let t = raw_t.to_ascii_uppercase();
                if matches!(t, b'A' | b'I' | b'D') {
                    ftp_type = Some(t);
                    ftp_type_raw = Some(raw_t);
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

    if matches!(
        scheme.as_slice(),
        b"gopher" | b"gophers" | b"ftp" | b"pop3" | b"pop3s" | b"imap" | b"imaps" | b"smtp" | b"smtps"
    ) {
        let dec_path = percent_decode(&path_vec);
        let dec_q = query.as_deref().map(percent_decode).unwrap_or_default();
        let bad_user = username
            .as_deref()
            .map(|u| u.iter().any(|&b| b == b'\r' || b == b'\n'))
            .unwrap_or(false);
        let bad_pass = password
            .as_deref()
            .map(|p| p.iter().any(|&b| b == b'\r' || b == b'\n'))
            .unwrap_or(false);
        if bad_user
            || bad_pass
            || dec_path.iter().any(|&b| b == b'\r' || b == b'\n')
            || dec_q.iter().any(|&b| b == b'\r' || b == b'\n')
        {
            return Err(CURLE_URL_MALFORMAT);
        }
    }

    Ok(ParsedUrl {
        scheme,
        username,
        password,
        auth_param: url_auth_param,
        host,
        is_ipv6,
        port,
        port_explicit,
        path: path_vec,
        query,
        fragment,
        ftp_type,
        ftp_type_raw,
        tftp_mode,
    })
}

fn escape_redirect_spaces(loc: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(loc.len() + 8);
    let mut in_query = false;
    let mut in_frag = false;
    for &b in loc {
        if b == b'?' && !in_frag {
            in_query = true;
            out.push(b);
        } else if b == b'#' {
            in_frag = true;
            in_query = false;
            out.push(b);
        } else if b == b' ' {
            if in_query {
                out.push(b'+');
            } else {
                out.extend_from_slice(b"%20");
            }
        } else {
            out.push(b);
        }
    }
    out
}

fn has_valid_scheme_prefix(loc: &[u8]) -> bool {
    if let Some(pos) = loc.windows(3).position(|w| w == b"://") {
        let sch = &loc[..pos];
        return !sch.is_empty()
            && sch[0].is_ascii_alphabetic()
            && sch
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    }
    if let Some(colon) = loc.iter().position(|&b| b == b':') {
        let sch = &loc[..colon];
        return loc.get(colon + 1) == Some(&b'/')
            && (sch.eq_ignore_ascii_case(b"http") || sch.eq_ignore_ascii_case(b"https"));
    }
    false
}

fn resolve_redirect_url(base: &ParsedUrl, location: &[u8], _path_as_is: bool) -> Result<ParsedUrl, i32> {
    let loc_raw = trim_ascii(location);
    let loc_esc = escape_redirect_spaces(loc_raw);
    let loc = loc_esc.as_slice();
    if has_valid_scheme_prefix(loc) {
        return parse_url(loc, None, false, false);
    }
    let mut combined = Vec::new();
    combined.extend_from_slice(&base.scheme);
    combined.extend_from_slice(b"://");
    if let Some(rest) = loc.strip_prefix(b"//") {
        combined.extend_from_slice(rest);
        return parse_url(&combined, None, false, false);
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
        let dir_end = base
            .path
            .iter()
            .rposition(|&b| b == b'/')
            .map(|p| p + 1)
            .unwrap_or(1);
        combined.extend_from_slice(&base.path[..dir_end]);
        combined.extend_from_slice(loc);
    }
    parse_url(&combined, None, false, false)
}

fn uppercase_percent_hex(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && raw[i + 1].is_ascii_hexdigit()
            && raw[i + 2].is_ascii_hexdigit()
        {
            out.push(b'%');
            out.push(raw[i + 1].to_ascii_uppercase());
            out.push(raw[i + 2].to_ascii_uppercase());
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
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
        q.extend_from_slice(&uppercase_percent_hex(item));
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

fn split_host_port_entry_colons(entry: &[u8]) -> Option<Vec<&[u8]>> {
    let mut fields = Vec::new();
    let mut start = 0usize;
    let mut in_bracket = false;
    for (i, &b) in entry.iter().enumerate() {
        if b == b'[' {
            in_bracket = true;
        } else if b == b']' {
            in_bracket = false;
        } else if b == b':' && !in_bracket {
            fields.push(&entry[start..i]);
            start = i + 1;
        }
    }
    if in_bracket {
        return None;
    }
    fields.push(&entry[start..]);
    Some(fields)
}

fn validate_resolve_entry(entry: &[u8]) -> bool {
    let e = entry
        .strip_prefix(b"+")
        .or_else(|| entry.strip_prefix(b"-"))
        .unwrap_or(entry);
    let Some(parts) = split_host_port_entry_colons(e) else {
        return false;
    };
    if entry.starts_with(b"-") && parts.len() == 2 {
        return !parts[0].is_empty() && (parts[1] == b"*" || parse_port_u16(parts[1]).is_some());
    }
    if parts.len() != 3 {
        return false;
    }
    let (eh, ep, addrs_part) = (parts[0], parts[1], parts[2]);
    if eh.is_empty() || (ep != b"*" && parse_port_u16(ep).is_none()) || addrs_part.is_empty() {
        return false;
    }
    let mut any_addr = false;
    for raw_addr in addrs_part.split(|&b| b == b',') {
        let a = trim_ascii(raw_addr);
        let clean = a
            .strip_prefix(b"[")
            .and_then(|x| x.strip_suffix(b"]"))
            .unwrap_or(a);
        if clean.is_empty() || (parse_ipv4(clean).is_none() && parse_ipv6(clean).is_none()) {
            return false;
        }
        any_addr = true;
    }
    any_addr
}

fn validate_connect_to_entry(entry: &[u8]) -> bool {
    let Some(parts) = split_host_port_entry_colons(entry) else {
        return false;
    };
    if parts.len() != 4 {
        return false;
    }
    let (p1, p2) = (parts[1], parts[3]);
    if !p1.is_empty() && parse_port_u16(p1).is_none() {
        return false;
    }
    if !p2.is_empty() && parse_port_u16(p2).is_none() {
        return false;
    }
    true
}

fn check_resolve_override(
    entries: &[Vec<u8>],
    host: &[u8],
    port: u16,
) -> Option<Vec<IpAddr>> {
    for entry in entries {
        let e = entry.strip_prefix(b"+").unwrap_or(entry.as_slice());
        // Format: host:port:addr[,addr]...
        let Some(parts) = split_host_port_entry_colons(e) else {
            continue;
        };
        if parts.len() != 3 {
            continue;
        }
        let eh = parts[0];
        let ep_bytes = parts[1];
        let addrs_part = parts[2];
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
    if sys.getrandom(&mut rnd).is_err() {
        let _ = sys.close_fd(fd);
        return Vec::new();
    }
    let txid = u16::from_be_bytes(rnd);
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
    let mut res = Vec::new();
    for _ in 0..4 {
        match sys.net_recvfrom(fd, &mut resp, 0, timeout_ms) {
            Ok((n, peer_ip, peer_port)) => {
                let ip_match = match ns {
                    IpAddr::V4(ip) => peer_ip.as_slice() == ip.as_slice(),
                    IpAddr::V6(ip) => peer_ip.as_slice() == ip.as_slice() || peer_ip.as_slice() == [127, 0, 0, 1],
                };
                if peer_port != ns_port || !ip_match {
                    continue;
                }
                res = decode_dns_response_checked(&resp[..n], txid, qname, qtype).unwrap_or_default();
                break;
            }
            Err(_) => break,
        }
    }
    let _ = sys.close_fd(fd);
    res
}

fn is_onion_host(host: &[u8]) -> bool {
    let h = host
        .strip_prefix(b"[")
        .and_then(|s| s.strip_suffix(b"]"))
        .unwrap_or(host);
    let bare = h.strip_suffix(b".").unwrap_or(h);
    bare.eq_ignore_ascii_case(b"onion")
        || (bare.len() > 6 && bare[bare.len() - 6..].eq_ignore_ascii_case(b".onion"))
}

fn resolve_host(
    sys: &mut dyn Sys,
    spec: &TransferSpec,
    host: &[u8],
    port: u16,
) -> Result<Vec<IpAddr>, i32> {
    if is_onion_host(host) {
        return Err(CURLE_COULDNT_RESOLVE_HOST);
    }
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
        // HOST1:PORT1:HOST2:PORT2 (handling [ipv6] brackets)
        if let Some(parts) = split_host_port_entry_colons(entry) {
            if parts.len() == 4 {
                let h1 = parts[0]
                    .strip_prefix(b"[")
                    .and_then(|x| x.strip_suffix(b"]"))
                    .unwrap_or(parts[0]);
                let p1 = parts[1];
                let h2 = parts[2]
                    .strip_prefix(b"[")
                    .and_then(|x| x.strip_suffix(b"]"))
                    .unwrap_or(parts[2]);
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
    Closed,
    Plain(SocketIo<'a, 's>),
    Tls(Tls13ClientStream<SocketIo<'a, 's>>),
    TunnelTls(Tls13ClientStream<Box<Transport<'a, 's>>>),
}

impl TlsIo for Box<Transport<'_, '_>> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        (**self).read(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        (**self).write_all(buf)
    }
}

impl<'a, 's> Transport<'a, 's> {
    fn raw_fd(&self) -> Option<i32> {
        match self {
            Transport::Closed => None,
            Transport::Plain(io) => (io.fd >= 0).then_some(io.fd),
            Transport::Tls(tls) => {
                let fd = tls.get_ref().fd;
                (fd >= 0).then_some(fd)
            }
            Transport::TunnelTls(tls) => tls.get_ref().raw_fd(),
        }
    }

    fn upgrade_to_tls(
        &mut self,
        sys_cell: &'a RefCell<&'s mut dyn Sys>,
        server_name: &[u8],
        spec: &TransferSpec,
        is_proxy: bool,
        offer_http_alpn: bool,
    ) -> Result<(), i32> {
        let prev = core::mem::replace(self, Transport::Closed);
        match prev {
            Transport::Plain(sock) => {
                let fd = sock.fd;
                let tls = wrap_tls_generic(
                    sys_cell,
                    Some(fd),
                    sock,
                    server_name,
                    spec,
                    is_proxy,
                    offer_http_alpn,
                )?;
                *self = Transport::Tls(tls);
                Ok(())
            }
            Transport::Tls(_) | Transport::TunnelTls(_) => {
                let fd_opt = prev.raw_fd();
                let tls = wrap_tls_generic(
                    sys_cell,
                    fd_opt,
                    Box::new(prev),
                    server_name,
                    spec,
                    is_proxy,
                    offer_http_alpn,
                )?;
                *self = Transport::TunnelTls(tls);
                Ok(())
            }
            Transport::Closed => Err(CURLE_SSL_CONNECT_ERROR),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        match self {
            Transport::Closed => Err(5),
            Transport::Plain(io) => io.read(buf),
            Transport::Tls(tls) => match tls.read(buf) {
                Ok(n) => Ok(n),
                Err(TlsError::Io(e)) => Err(e),
                Err(_) => Err(5), // EIO
            },
            Transport::TunnelTls(tls) => match tls.read(buf) {
                Ok(n) => Ok(n),
                Err(TlsError::Io(e)) => Err(e),
                Err(_) => Err(5),
            },
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        match self {
            Transport::Closed => Err(5),
            Transport::Plain(io) => io.write_all(buf),
            Transport::Tls(tls) => match tls.write_all(buf) {
                Ok(()) => Ok(()),
                Err(TlsError::Io(e)) => Err(e),
                Err(_) => Err(5),
            },
            Transport::TunnelTls(tls) => match tls.write_all(buf) {
                Ok(()) => Ok(()),
                Err(TlsError::Io(e)) => Err(e),
                Err(_) => Err(5),
            },
        }
    }

    fn close_cleanly(&mut self) {
        match self {
            Transport::Tls(tls) => {
                let _ = tls.close_notify();
            }
            Transport::TunnelTls(tls) => {
                let _ = tls.close_notify();
            }
            Transport::Plain(_) | Transport::Closed => {}
        }
    }

    fn poll_readable(&mut self, timeout_ms: i32) -> bool {
        match self {
            Transport::Plain(io) => {
                let mut fds = [(io.fd, 1i16, 0i16)];
                match io.sys.borrow_mut().net_poll_fds(&mut fds, timeout_ms) {
                    Ok(n) => n > 0 && (fds[0].2 & (1 | 16 | 8)) != 0,
                    Err(_) => false,
                }
            }
            Transport::Tls(_) | Transport::TunnelTls(_) | Transport::Closed => false,
        }
    }
}

fn resolve_interface_local_addrs(
    sys: &mut dyn Sys,
    spec: &TransferSpec,
    iface_raw: &[u8],
    want_v6: bool,
) -> Result<Vec<IpAddr>, i32> {
    let (if_only, host_only, target) = if let Some(rest) = iface_raw.strip_prefix(b"if!") {
        (true, false, rest)
    } else if let Some(rest) = iface_raw.strip_prefix(b"host!") {
        (false, true, rest)
    } else {
        (false, false, iface_raw)
    };
    let mut cands: Vec<IpAddr> = Vec::new();
    if !host_only {
        if let Ok(ifaces) = sys.net_list_ifaces() {
            for iface in ifaces {
                if iface.name == target {
                    if let Some(ip4) = iface.ipv4 {
                        cands.push(IpAddr::V4(ip4));
                    }
                }
            }
        }
    }
    if !if_only {
        let bare = target
            .strip_prefix(b"[")
            .and_then(|s| s.strip_suffix(b"]"))
            .unwrap_or(target);
        if let Some(v4) = parse_ipv4(bare) {
            cands.push(IpAddr::V4(v4));
        } else if let Some(v6) = parse_ipv6(bare) {
            cands.push(IpAddr::V6(v6));
        } else if cands.is_empty() {
            let mut rspec = spec.clone();
            rspec.ipv4_only = !want_v6;
            rspec.ipv6_only = want_v6;
            if let Ok(addrs) = resolve_host(sys, &rspec, bare, 0) {
                cands.extend(addrs);
            }
        }
    }
    let filtered: Vec<IpAddr> = cands
        .into_iter()
        .filter(|a| matches!(a, IpAddr::V6(_)) == want_v6)
        .collect();
    if filtered.is_empty() {
        Err(CURLE_INTERFACE_FAILED)
    } else {
        Ok(filtered)
    }
}

fn connect_tcp_addrs_spec(
    sys: &mut dyn Sys,
    spec: Option<&TransferSpec>,
    addrs: &[IpAddr],
    port: u16,
    timeout_ms: u32,
    io_timeout_ms: u32,
) -> Result<(i32, IpAddr), i32> {
    let iface_spec = spec.and_then(|s| s.interface_spec.as_deref());
    let mut last_err = CURLE_COULDNT_CONNECT;
    for &addr in addrs {
        let want_v6 = matches!(addr, IpAddr::V6(_));
        let domain = if want_v6 { AF_INET6 } else { AF_INET };
        let local_binds: Option<Vec<IpAddr>> = if let Some(if_raw) = iface_spec {
            let Some(s) = spec else {
                return Err(CURLE_INTERFACE_FAILED);
            };
            match resolve_interface_local_addrs(sys, s, if_raw, want_v6) {
                Ok(b) => Some(b),
                Err(e) => {
                    last_err = e;
                    continue;
                }
            }
        } else {
            None
        };
        let fd = match sys.net_socket(domain, SOCK_STREAM, 0) {
            Ok(fd) => fd,
            Err(_) => continue,
        };
        if let Some(binds) = local_binds {
            let mut bound_ok = false;
            for lip in binds {
                let bres = match lip {
                    IpAddr::V4(ip) => sys.net_bind_v4(fd, SockAddrIn4 { ip, port: 0 }),
                    IpAddr::V6(ip) => sys.net_bind_v6(
                        fd,
                        SockAddrIn6 {
                            ip,
                            port: 0,
                            flowinfo: 0,
                            scope_id: 0,
                        },
                    ),
                };
                if bres.is_ok() {
                    bound_ok = true;
                    break;
                }
            }
            if !bound_ok {
                let _ = sys.close_fd(fd);
                last_err = CURLE_INTERFACE_FAILED;
                continue;
            }
        }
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

fn load_ca_pem_for(
    sys: &dyn Sys,
    insecure: bool,
    cacert: Option<&[u8]>,
    capath: Option<&[u8]>,
) -> Result<Vec<u8>, i32> {
    if insecure {
        return Ok(Vec::new());
    }
    if let Some(path) = cacert {
        return sys.read_file(path).map_err(|_| CURLE_SSL_CACERT_BADFILE);
    }
    if let Some(dir) = capath {
        if let Ok(entries) = sys.read_dir(dir) {
            let mut combined = Vec::new();
            for (name, _) in entries {
                let mut p = dir.to_vec();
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

#[cfg(test)]
fn load_ca_pem(sys: &dyn Sys, spec: &TransferSpec) -> Result<Vec<u8>, i32> {
    load_ca_pem_for(sys, spec.insecure, spec.cacert.as_deref(), spec.capath.as_deref())
}

fn effective_io_timeout_ms(spec: &TransferSpec) -> u32 {
    if spec.max_time_ms > 0 {
        spec.max_time_ms
    } else {
        15_000
    }
}

fn map_tls_error(err: TlsError) -> i32 {
    match err {
        TlsError::Certificate(_) => CURLE_PEER_FAILED_VERIFICATION,
        TlsError::Alert(_, code) if (42..=49).contains(&code) => CURLE_PEER_FAILED_VERIFICATION,
        TlsError::Io(e) if e == EAGAIN || e == ETIMEDOUT => CURLE_OPERATION_TIMEDOUT,
        _ => CURLE_SSL_CONNECT_ERROR,
    }
}

fn wrap_tls_generic<'a, 's, S: TlsIo>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    fd_opt: Option<i32>,
    io: S,
    server_name: &[u8],
    spec: &TransferSpec,
    is_proxy: bool,
    offer_http_alpn: bool,
) -> Result<Tls13ClientStream<S>, i32> {
    let hs_timeout = effective_io_timeout_ms_for_connect(spec);
    let insecure = if is_proxy { spec.proxy_insecure } else { spec.insecure };
    let cacert = if is_proxy {
        spec.proxy_cacert.as_deref()
    } else {
        spec.cacert.as_deref()
    };
    let capath = if is_proxy {
        spec.proxy_capath.as_deref()
    } else {
        spec.capath.as_deref()
    };
    let (ca_pem, now_sec, rand64) = {
        let mut sys = sys_cell.borrow_mut();
        if let Some(fd) = fd_opt {
            if hs_timeout > 0 {
                let _ = sys.net_set_timeout_ms(fd, hs_timeout, hs_timeout);
            }
        }
        let ca_pem = load_ca_pem_for(*sys, insecure, cacert, capath)?;
        let now_sec = sys.clock_realtime_sec().unwrap_or(0);
        let mut rand64 = [0u8; 64];
        if sys.getrandom(&mut rand64).is_err() {
            return Err(CURLE_SSL_CONNECT_ERROR);
        }
        (ca_pem, now_sec, rand64)
    };
    let alpn = if !offer_http_alpn || spec.no_alpn {
        Vec::new()
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let cfg = TlsConfig {
        server_name: server_name.to_vec(),
        ca_pem,
        insecure,
        alpn,
        now_unix_sec: now_sec,
    };
    let tls = Tls13ClientStream::connect(io, &cfg, &rand64).map_err(map_tls_error)?;
    let io_to = effective_io_timeout_ms(spec);
    if let Some(fd) = fd_opt {
        if io_to != hs_timeout {
            let _ = sys_cell.borrow_mut().net_set_timeout_ms(fd, io_to, io_to);
        }
    }
    Ok(tls)
}

fn wrap_tls<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    io: SocketIo<'a, 's>,
    server_name: &[u8],
    spec: &TransferSpec,
    offer_http_alpn: bool,
) -> Result<Tls13ClientStream<SocketIo<'a, 's>>, i32> {
    let fd = io.fd;
    wrap_tls_generic(sys_cell, Some(fd), io, server_name, spec, false, offer_http_alpn)
}

fn effective_io_timeout_ms_for_connect(spec: &TransferSpec) -> u32 {
    if spec.max_time_ms > 0 {
        spec.max_time_ms
    } else if spec.connect_timeout_ms > 0 {
        spec.connect_timeout_ms
    } else {
        15_000
    }
}

struct TransportProtoAdapter<'t, 'a, 's> {
    transport: &'t mut Transport<'a, 's>,
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    spec: &'t TransferSpec,
}

impl ProtoIo for TransportProtoAdapter<'_, '_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.transport.read(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.transport.write_all(buf)
    }

    fn log_verbose(&mut self, msg: &[u8]) {
        if self.spec.verbose {
            if let Ok(mut s) = self.sys_cell.try_borrow_mut() {
                emit_verbose(*s, self.spec, msg);
            }
        }
    }

    fn upgrade_tls(&mut self, server_name: &[u8]) -> Result<(), i32> {
        self.transport
            .upgrade_to_tls(self.sys_cell, server_name, self.spec, false, false)
            .map_err(|e| {
                if e == CURLE_PEER_FAILED_VERIFICATION {
                    e
                } else {
                    CURLE_USE_SSL_FAILED
                }
            })
    }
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

const DEFAULT_MAX_BODY_MEM: usize = 64 * 1024 * 1024;
const HARD_MAX_BODY_MEM: usize = 256 * 1024 * 1024;

fn effective_body_budget(max_filesize: Option<u64>) -> (usize, bool) {
    match max_filesize {
        Some(m) => ((m.min(HARD_MAX_BODY_MEM as u64)) as usize, true),
        None => (DEFAULT_MAX_BODY_MEM, false),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeflateErr {
    Corrupt,
    TooLarge,
}

fn raw_deflate_decompress_with_consumed(
    src: &[u8],
    max_out: usize,
) -> Result<(Vec<u8>, usize), DeflateErr> {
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
        let bfinal = br.read_bits(1).map_err(|_| DeflateErr::Corrupt)?;
        let btype = br.read_bits(2).map_err(|_| DeflateErr::Corrupt)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_aligned_u16().map_err(|_| DeflateErr::Corrupt)? as usize;
                let nlen = br.read_aligned_u16().map_err(|_| DeflateErr::Corrupt)?;
                if (len as u16) ^ nlen != 0xffff {
                    return Err(DeflateErr::Corrupt);
                }
                if out.len().saturating_add(len) > max_out {
                    return Err(DeflateErr::TooLarge);
                }
                for _ in 0..len {
                    out.push(br.read_aligned_byte().map_err(|_| DeflateErr::Corrupt)?);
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
                    (
                        RawHuffTree::from_lengths(&ll).map_err(|_| DeflateErr::Corrupt)?,
                        RawHuffTree::from_lengths(&dl).map_err(|_| DeflateErr::Corrupt)?,
                    )
                } else {
                    let hlit = br.read_bits(5).map_err(|_| DeflateErr::Corrupt)? as usize + 257;
                    let hdist = br.read_bits(5).map_err(|_| DeflateErr::Corrupt)? as usize + 1;
                    let hclen = br.read_bits(4).map_err(|_| DeflateErr::Corrupt)? as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        cl_lens[CL_ORDER[i]] =
                            br.read_bits(3).map_err(|_| DeflateErr::Corrupt)? as u8;
                    }
                    let cl_tree =
                        RawHuffTree::from_lengths(&cl_lens).map_err(|_| DeflateErr::Corrupt)?;
                    let total = hlit + hdist;
                    let mut lens = Vec::with_capacity(total);
                    while lens.len() < total {
                        let sym = cl_tree.decode(&mut br).map_err(|_| DeflateErr::Corrupt)?;
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let prev = *lens.last().ok_or(DeflateErr::Corrupt)?;
                                let rep =
                                    br.read_bits(2).map_err(|_| DeflateErr::Corrupt)? as usize + 3;
                                for _ in 0..rep {
                                    lens.push(prev);
                                }
                            }
                            17 => {
                                let rep =
                                    br.read_bits(3).map_err(|_| DeflateErr::Corrupt)? as usize + 3;
                                for _ in 0..rep {
                                    lens.push(0);
                                }
                            }
                            18 => {
                                let rep =
                                    br.read_bits(7).map_err(|_| DeflateErr::Corrupt)? as usize + 11;
                                for _ in 0..rep {
                                    lens.push(0);
                                }
                            }
                            _ => return Err(DeflateErr::Corrupt),
                        }
                    }
                    if lens.len() != total {
                        return Err(DeflateErr::Corrupt);
                    }
                    (
                        RawHuffTree::from_lengths(&lens[..hlit]).map_err(|_| DeflateErr::Corrupt)?,
                        RawHuffTree::from_lengths(&lens[hlit..]).map_err(|_| DeflateErr::Corrupt)?,
                    )
                };
                loop {
                    let sym = lit_tree.decode(&mut br).map_err(|_| DeflateErr::Corrupt)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(DeflateErr::TooLarge);
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = (sym as usize).checked_sub(257).ok_or(DeflateErr::Corrupt)?;
                        if lidx >= LEN_BASE.len() {
                            return Err(DeflateErr::Corrupt);
                        }
                        let length = LEN_BASE[lidx] as usize
                            + br.read_bits(LEN_EXTRA[lidx]).map_err(|_| DeflateErr::Corrupt)?
                                as usize;
                        let dsym = dist_tree.decode(&mut br).map_err(|_| DeflateErr::Corrupt)? as usize;
                        if dsym >= DIST_BASE.len() {
                            return Err(DeflateErr::Corrupt);
                        }
                        let dist = DIST_BASE[dsym] as usize
                            + br.read_bits(DIST_EXTRA[dsym]).map_err(|_| DeflateErr::Corrupt)?
                                as usize;
                        if dist == 0 || dist > out.len() {
                            return Err(DeflateErr::Corrupt);
                        }
                        if out.len().saturating_add(length) > max_out {
                            return Err(DeflateErr::TooLarge);
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err(DeflateErr::Corrupt),
        }
        if bfinal != 0 {
            break;
        }
    }
    br.align_byte();
    let consumed = br.pos.saturating_sub((br.bitcnt / 8) as usize);
    Ok((out, consumed))
}

fn gzip_single_member_decompress(
    src: &[u8],
    max_out: usize,
    explicit_limit: bool,
) -> Result<Vec<u8>, (i32, Vec<u8>)> {
    if src.len() < 18 || src[0] != 0x1f || src[1] != 0x8b || src[2] != 8 {
        return Err((
            CURLE_BAD_CONTENT_ENCODING,
            b"Error while processing content unencoding: invalid gzip header".to_vec(),
        ));
    }
    let flg = src[3];
    let mut off = 10usize;
    if (flg & 4) != 0 {
        if off + 2 > src.len() {
            return Err((
                CURLE_BAD_CONTENT_ENCODING,
                b"Error while processing content unencoding: invalid gzip header".to_vec(),
            ));
        }
        let xlen = u16::from_le_bytes([src[off], src[off + 1]]) as usize;
        off += 2 + xlen;
    }
    if (flg & 8) != 0 {
        while off < src.len() && src[off] != 0 {
            off += 1;
        }
        off += 1;
    }
    if (flg & 16) != 0 {
        while off < src.len() && src[off] != 0 {
            off += 1;
        }
        off += 1;
    }
    if (flg & 2) != 0 {
        off += 2;
    }
    if off >= src.len() {
        return Err((
            CURLE_BAD_CONTENT_ENCODING,
            b"Error while processing content unencoding: invalid gzip header".to_vec(),
        ));
    }
    let (out, consumed) = raw_deflate_decompress_with_consumed(&src[off..], max_out).map_err(|e| {
        match e {
            DeflateErr::TooLarge if explicit_limit => (
                CURLE_FILESIZE_EXCEEDED,
                b"Maximum file size exceeded".to_vec(),
            ),
            DeflateErr::TooLarge => (
                CURLE_TOO_LARGE,
                b"Decompressed response exceeds client memory budget".to_vec(),
            ),
            DeflateErr::Corrupt => (
                CURLE_BAD_CONTENT_ENCODING,
                b"Error while processing content unencoding: invalid distance too far back"
                    .to_vec(),
            ),
        }
    })?;
    let end_pos = off + consumed + 8;
    if end_pos > src.len() {
        return Err((
            CURLE_BAD_CONTENT_ENCODING,
            b"Error while processing content unencoding: truncated gzip trailer".to_vec(),
        ));
    }
    if end_pos < src.len() && src[end_pos..].starts_with(b"\x1f\x8b") {
        return Err((
            CURLE_WRITE_ERROR,
            b"Multi-member gzip response not supported".to_vec(),
        ));
    }
    Ok(out)
}

fn decompress_http_body_detailed(
    body: &[u8],
    encoding: &[u8],
    max_filesize: Option<u64>,
) -> Result<Vec<u8>, (i32, Vec<u8>)> {
    let (max_out, explicit_limit) = effective_body_budget(max_filesize);
    let mut cur = body.to_vec();
    for raw_tok in encoding.rsplit(|&b| b == b',') {
        let enc = ascii_lower(trim_ascii(raw_tok));
        if enc.is_empty() || enc == b"identity" || enc == b"none" {
            continue;
        }
        if enc == b"gzip" || enc == b"x-gzip" {
            cur = gzip_single_member_decompress(&cur, max_out, explicit_limit)?;
        } else if enc == b"deflate" {
            if let Ok(dec) = zlib_decompress(&cur, max_out) {
                cur = dec;
            } else {
                let raw_slice = if cur.len() >= 6
                    && (cur[0] & 0x0f) == 8
                    && ((u16::from(cur[0]) << 8) | u16::from(cur[1])) % 31 == 0
                {
                    let start = if (cur[1] & 0x20) != 0 { 6 } else { 2 };
                    &cur[start.min(cur.len())..]
                } else {
                    cur.as_slice()
                };
                cur = raw_deflate_decompress_with_consumed(raw_slice, max_out)
                    .map(|(v, _)| v)
                    .map_err(|e| match e {
                        DeflateErr::TooLarge if explicit_limit => (
                            CURLE_FILESIZE_EXCEEDED,
                            b"Maximum file size exceeded".to_vec(),
                        ),
                        DeflateErr::TooLarge => (
                            CURLE_TOO_LARGE,
                            b"Decompressed response exceeds client memory budget".to_vec(),
                        ),
                        DeflateErr::Corrupt => (
                            CURLE_BAD_CONTENT_ENCODING,
                            b"Error while processing content unencoding: invalid stored block lengths"
                                .to_vec(),
                        ),
                    })?;
            }
        }
    }
    Ok(cur)
}

#[cfg(test)]
fn decompress_http_body(body: &[u8], encoding: &[u8]) -> Result<Vec<u8>, i32> {
    decompress_http_body_detailed(body, encoding, None).map_err(|(c, _)| c)
}

// ---------------------------------------------------------------------------
// HTTP Request / Response / Chunked / Proxy / Cookie / Redirects
// ---------------------------------------------------------------------------

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if i + 3 < buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i + 4, 4));
        }
        if i + 2 < buf.len() && (&buf[i..i + 3] == b"\n\r\n" || &buf[i..i + 3] == b"\r\n\n") {
            return Some((i + 3, 3));
        }
        if &buf[i..i + 2] == b"\n\n" {
            return Some((i + 2, 2));
        }
        i += 1;
    }
    None
}

fn has_invalid_deflate_header(body: &[u8], headers: &[(Vec<u8>, Vec<u8>)]) -> bool {
    if body.len() < 5 {
        return false;
    }
    let Some(ce) = header_get(headers, b"content-encoding") else {
        return false;
    };
    let last_enc = ce
        .rsplit(|&b| b == b',')
        .map(|s| ascii_lower(trim_ascii(s)))
        .find(|e| !e.is_empty() && e != b"identity" && e != b"none");
    if last_enc.as_deref() != Some(b"deflate") {
        return false;
    }
    let valid_zlib = (body[0] & 0x0f) == 8
        && (body[0] >> 4) <= 7
        && (((body[0] as u16) * 256 + body[1] as u16) % 31) == 0;
    if valid_zlib {
        return false;
    }
    let btype = (body[0] >> 1) & 0x03;
    if btype == 3 {
        return true;
    }
    if btype == 0 {
        let len = u16::from_le_bytes([body[1], body[2]]);
        let nlen = u16::from_le_bytes([body[3], body[4]]);
        return (len ^ nlen) != 0xffff;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedCl {
    Exact(u64),
    Overflow,
}

fn parse_u64_cl_item(s: &[u8]) -> Option<ParsedCl> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(v) = parse_u64_ascii(s) {
        Some(ParsedCl::Exact(v))
    } else {
        Some(ParsedCl::Overflow)
    }
}

fn parse_content_length_list_ex(val: &[u8]) -> Option<ParsedCl> {
    let mut first: Option<ParsedCl> = None;
    for part in val.split(|&b| b == b',') {
        let p = trim_ascii(part);
        if p.is_empty() {
            return None;
        }
        let n = parse_u64_cl_item(p)?;
        if let Some(f) = first {
            if n != f {
                return None;
            }
        } else {
            first = Some(n);
        }
    }
    first
}

fn unfold_http_headers(raw: &[u8]) -> Vec<u8> {
    let mut lines: Vec<(Vec<u8>, &'static [u8])> = Vec::new();
    let mut off = 0usize;
    let mut saw_status = false;
    let mut has_fold = false;
    while off < raw.len() {
        let rel_nl = raw[off..].iter().position(|&b| b == b'\n');
        let line_end = rel_nl.map(|r| off + r).unwrap_or(raw.len());
        let next_off = rel_nl.map(|r| off + r + 1).unwrap_or(raw.len());
        let has_nl = rel_nl.is_some();
        let raw_slice = &raw[off..line_end];
        let eol: &'static [u8] = if !has_nl {
            b""
        } else if raw_slice.ends_with(b"\r") {
            b"\r\n"
        } else {
            b"\n"
        };
        let line = raw_slice.strip_suffix(b"\r").unwrap_or(raw_slice);
        off = next_off;
        if line.is_empty() && has_nl {
            lines.push((Vec::new(), eol));
            break;
        }
        if !saw_status {
            saw_status = true;
            lines.push((line.to_vec(), eol));
            continue;
        }
        if (line.starts_with(b" ") || line.starts_with(b"\t")) && lines.len() > 1 {
            has_fold = true;
            if let Some((prev, _)) = lines.last_mut() {
                while prev.last().is_some_and(|&b| b == b' ' || b == b'\t') {
                    prev.pop();
                }
                let cont = line.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(line.len());
                if cont < line.len() {
                    prev.push(b' ');
                    prev.extend_from_slice(&line[cont..]);
                }
            }
        } else {
            lines.push((line.to_vec(), eol));
        }
    }
    if !has_fold {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len());
    for (l, eol) in lines {
        out.extend_from_slice(&l);
        out.extend_from_slice(eol);
    }
    out
}

fn parse_http_headers_detailed(
    raw: &[u8],
) -> Result<(u16, bool, Vec<(Vec<u8>, Vec<u8>)>), (i32, usize)> {
    let first_end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
    let first_raw = &raw[..first_end];
    if first_raw.contains(&0) {
        return Err((CURLE_WEIRD_SERVER_REPLY, 0));
    }
    let first = first_raw.strip_suffix(b"\r").unwrap_or(first_raw);
    if first.contains(&b'\r') {
        return Err((CURLE_WEIRD_SERVER_REPLY, 0));
    }
    if !first.starts_with(b"HTTP/") {
        return Err((CURLE_WEIRD_SERVER_REPLY, 0));
    }
    let ver_end = first
        .iter()
        .position(|&b| b == b' ')
        .ok_or((CURLE_WEIRD_SERVER_REPLY, 0))?;
    let ver = &first[5..ver_end];
    let is_http10 = match ver {
        b"1.0" => true,
        b"1.1" | b"2" | b"2.0" => false,
        _ => return Err((CURLE_UNSUPPORTED_PROTOCOL, 0)),
    };
    let after_ver = trim_ascii(&first[ver_end + 1..]);
    let code_end = after_ver
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(after_ver.len());
    if code_end != 3 {
        return Err((CURLE_UNSUPPORTED_PROTOCOL, 0));
    }
    let status = parse_u64_ascii(&after_ver[..3]).ok_or((CURLE_UNSUPPORTED_PROTOCOL, 0))? as u16;
    let mut off = if first_end < raw.len() { first_end + 1 } else { raw.len() };

    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut seen_cl: Option<ParsedCl> = None;
    let mut seen_loc: Option<Vec<u8>> = None;
    while off < raw.len() {
        let line_start = off;
        let rel_nl = raw[off..].iter().position(|&b| b == b'\n');
        let line_end = rel_nl.map(|r| off + r).unwrap_or(raw.len());
        let next_off = rel_nl.map(|r| off + r + 1).unwrap_or(raw.len());
        let raw_line = &raw[line_start..line_end];
        if raw_line.contains(&0) {
            return Err((CURLE_WEIRD_SERVER_REPLY, line_start));
        }
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.contains(&b'\r') {
            return Err((CURLE_WEIRD_SERVER_REPLY, line_start));
        }
        off = next_off;
        if line.is_empty() {
            break;
        }
        if line.len() > 102_400 {
            return Err((CURLE_TOO_LARGE, line_start));
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = ascii_lower(trim_ascii(&line[..colon]));
            if name.is_empty() {
                return Err((CURLE_WEIRD_SERVER_REPLY, line_start));
            }
            let val = trim_ascii(&line[colon + 1..]).to_vec();
            if name == b"content-length" {
                let parsed = parse_content_length_list_ex(&val)
                    .ok_or((CURLE_WEIRD_SERVER_REPLY, line_start))?;
                if seen_cl.is_some() && seen_cl != Some(parsed) {
                    return Err((CURLE_WEIRD_SERVER_REPLY, line_start));
                }
                seen_cl = Some(parsed);
            } else if name == b"location" {
                if let Some(prev) = &seen_loc {
                    if prev != &val {
                        return Err((CURLE_WEIRD_SERVER_REPLY, line_start));
                    }
                } else {
                    seen_loc = Some(val.clone());
                }
            }
            if headers.len() >= 5000 {
                return Err((CURLE_TOO_LARGE, line_start));
            }
            headers.push((name, val));
        } else {
            return Err((CURLE_WEIRD_SERVER_REPLY, line_start));
        }
    }
    Ok((status, is_http10, headers))
}

fn parse_http_headers(raw: &[u8]) -> Result<(u16, bool, Vec<(Vec<u8>, Vec<u8>)>), i32> {
    parse_http_headers_detailed(raw).map_err(|(e, _)| e)
}

fn header_get<'a>(headers: &'a [(Vec<u8>, Vec<u8>)], name: &[u8]) -> Option<&'a [u8]> {
    let lower = ascii_lower(name);
    headers
        .iter()
        .rfind(|(k, _)| k == &lower)
        .map(|(_, v)| v.as_slice())
}

fn header_has_token(headers: &[(Vec<u8>, Vec<u8>)], name: &[u8], token: &[u8]) -> bool {
    let lower = ascii_lower(name);
    for (k, v) in headers {
        if k == &lower {
            for part in v.split(|&b| b == b',') {
                if trim_ascii(part).eq_ignore_ascii_case(token) {
                    return true;
                }
            }
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkedState {
    ReadSizeLine,
    ReadData { remaining: usize },
    ExpectCrLf,
    ReadTrailers,
    Done,
}

struct IncrementalChunkedDecoder {
    state: ChunkedState,
    inbuf: Vec<u8>,
    in_pos: usize,
    decoded: Vec<u8>,
    capture_decoded: bool,
    max_decoded: usize,
    explicit_max: bool,
}

impl IncrementalChunkedDecoder {
    fn new(
        initial: Vec<u8>,
        capture_decoded: bool,
        max_decoded: usize,
        explicit_max: bool,
    ) -> Self {
        Self {
            state: ChunkedState::ReadSizeLine,
            inbuf: initial,
            in_pos: 0,
            decoded: Vec::new(),
            capture_decoded,
            max_decoded,
            explicit_max,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.inbuf.extend_from_slice(bytes);
    }

    fn compact(&mut self) {
        if self.in_pos > 0 && (self.in_pos >= 4096 || self.in_pos == self.inbuf.len()) {
            self.inbuf.drain(..self.in_pos);
            self.in_pos = 0;
        }
    }

    fn has_trailing_unconsumed(&self) -> bool {
        self.in_pos < self.inbuf.len()
    }

    /// Advances the chunked state machine over buffered input in O(n) total work.
    /// Returns `Ok(Some(raw_trailers))` when the terminating chunk + trailers are complete,
    /// `Ok(None)` when more bytes are needed, or `Err(curl_err)` on framing or size error.
    fn step(&mut self) -> Result<Option<Vec<u8>>, i32> {
        loop {
            match self.state {
                ChunkedState::Done => return Ok(Some(Vec::new())),
                ChunkedState::ReadSizeLine => {
                    let rem = &self.inbuf[self.in_pos..];
                    let Some(line_rel) = rem.iter().position(|&b| b == b'\n') else {
                        if rem.len() > 65_536 {
                            return Err(CURLE_TOO_LARGE);
                        }
                        self.compact();
                        return Ok(None);
                    };
                    let mut line = &rem[..line_rel];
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
                        let Some(d) = hex_val(b) else {
                            return Err(CURLE_RECV_ERROR);
                        };
                        let Some(next) = chunk_size
                            .checked_mul(16)
                            .and_then(|v| v.checked_add(d as usize))
                        else {
                            return Err(CURLE_RECV_ERROR);
                        };
                        chunk_size = next;
                    }
                    self.in_pos += line_rel + 1;
                    if chunk_size == 0 {
                        self.state = ChunkedState::ReadTrailers;
                    } else {
                        self.state = ChunkedState::ReadData {
                            remaining: chunk_size,
                        };
                    }
                }
                ChunkedState::ReadData { remaining } => {
                    let avail = self.inbuf.len().saturating_sub(self.in_pos);
                    if avail == 0 {
                        self.compact();
                        return Ok(None);
                    }
                    let take = avail.min(remaining);
                    if self.capture_decoded {
                        let new_len = self.decoded.len().saturating_add(take);
                        if new_len > self.max_decoded {
                            let room = self.max_decoded.saturating_sub(self.decoded.len());
                            if room > 0 {
                                self.decoded
                                    .extend_from_slice(&self.inbuf[self.in_pos..self.in_pos + room]);
                            }
                            return Err(if self.explicit_max {
                                CURLE_FILESIZE_EXCEEDED
                            } else {
                                CURLE_TOO_LARGE
                            });
                        }
                        self.decoded
                            .extend_from_slice(&self.inbuf[self.in_pos..self.in_pos + take]);
                    }
                    self.in_pos += take;
                    if take == remaining {
                        self.state = ChunkedState::ExpectCrLf;
                    } else {
                        self.state = ChunkedState::ReadData {
                            remaining: remaining - take,
                        };
                        self.compact();
                        return Ok(None);
                    }
                }
                ChunkedState::ExpectCrLf => {
                    let rem = &self.inbuf[self.in_pos..];
                    if rem.is_empty() {
                        self.compact();
                        return Ok(None);
                    }
                    if rem.starts_with(b"\r\n") {
                        self.in_pos += 2;
                        self.state = ChunkedState::ReadSizeLine;
                    } else if rem.starts_with(b"\n") {
                        self.in_pos += 1;
                        self.state = ChunkedState::ReadSizeLine;
                    } else if rem == b"\r" {
                        self.compact();
                        return Ok(None);
                    } else {
                        return Err(CURLE_RECV_ERROR);
                    }
                }
                ChunkedState::ReadTrailers => {
                    let rem = &self.inbuf[self.in_pos..];
                    if rem.is_empty() {
                        self.compact();
                        return Ok(None);
                    }
                    if rem.starts_with(b"\r\n") {
                        self.in_pos += 2;
                        self.state = ChunkedState::Done;
                        return Ok(Some(Vec::new()));
                    }
                    if rem.starts_with(b"\n") {
                        self.in_pos += 1;
                        self.state = ChunkedState::Done;
                        return Ok(Some(Vec::new()));
                    }
                    if let Some((end, sep_len)) = find_header_end(rem) {
                        let trailer_end = end - sep_len;
                        let mut tr = rem[..trailer_end].to_vec();
                        if tr.contains(&0) {
                            return Err(CURLE_WEIRD_SERVER_REPLY);
                        }
                        if !tr.is_empty() && !tr.ends_with(b"\n") {
                            tr.extend_from_slice(b"\r\n");
                        }
                        self.in_pos += end;
                        self.state = ChunkedState::Done;
                        return Ok(Some(tr));
                    }
                    if rem.len() > 307_200 {
                        return Err(CURLE_TOO_LARGE);
                    }
                    self.compact();
                    return Ok(None);
                }
            }
        }
    }
}

fn decode_chunked_partial_with_trailers(
    data: &[u8],
) -> Result<(Vec<u8>, Option<(usize, Vec<u8>)>), (i32, Vec<u8>)> {
    let mut dec = IncrementalChunkedDecoder::new(data.to_vec(), true, HARD_MAX_BODY_MEM, false);
    match dec.step() {
        Ok(Some(tr)) => Ok((dec.decoded, Some((dec.in_pos, tr)))),
        Ok(None) => Ok((dec.decoded, None)),
        Err(e) => Err((e, dec.decoded)),
    }
}

fn decode_chunked_body(data: &[u8]) -> Result<(Vec<u8>, Option<usize>), i32> {
    decode_chunked_partial_with_trailers(data)
        .map(|(v, o)| (v, o.map(|(n, _)| n)))
        .map_err(|(e, _)| e)
}

#[derive(Clone, Debug)]
struct HttpResponse {
    status_code: u16,
    http_version: &'static [u8],
    raw_headers: Vec<u8>,
    trailers: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
    wire_body_len: usize,
    reusable: bool,
}

fn map_sock_err(e: i32) -> i32 {
    if e == EAGAIN || e == ETIMEDOUT {
        CURLE_OPERATION_TIMEDOUT
    } else {
        CURLE_RECV_ERROR
    }
}

fn truncate_before_header(raw_headers: &[u8], hdr_name_lower: &[u8]) -> Vec<u8> {
    let mut pos = 0usize;
    let last_status_start = {
        let mut s = 0usize;
        let mut cur = 0usize;
        for line in raw_headers.split_inclusive(|&b| b == b'\n') {
            if line.starts_with(b"HTTP/") {
                s = cur;
            }
            cur += line.len();
        }
        s
    };
    for line in raw_headers.split_inclusive(|&b| b == b'\n') {
        if pos >= last_status_start {
            if let Some(col) = line.iter().position(|&b| b == b':') {
                if trim_ascii(&line[..col]).eq_ignore_ascii_case(hdr_name_lower) {
                    return raw_headers[..pos].to_vec();
                }
            }
        }
        pos += line.len();
    }
    raw_headers.to_vec()
}

fn read_http_response(
    transport: &mut Transport<'_, '_>,
    is_head: bool,
    allow_http09: bool,
    reused_conn: bool,
    ignore_content_length: bool,
    raw_mode: bool,
    compressed_active: bool,
    tr_encoding: bool,
    max_filesize: Option<u64>,
    abort_fail_on_err: bool,
    follow_redirects: bool,
    try_auth_retry: bool,
    resume_offset: Option<u64>,
    initial_buf: Vec<u8>,
    out_partial_hdrs: &mut Vec<u8>,
    out_partial_body: &mut Vec<u8>,
    out_err_msg: &mut Vec<u8>,
) -> Result<HttpResponse, i32> {
    let abort_non206_resume = resume_offset.is_some();
    let mut buf = initial_buf;
    let mut chunk = [0u8; 8192];
    let mut interim_hdrs = Vec::new();
    let mut accum_hdr_bytes = 0usize;

    let (status_code, is_http10, raw_headers, headers, mut leftover) = loop {
        if !buf.is_empty() && !allow_http09 {
            let cmp_len = buf.len().min(5);
            if !buf[..cmp_len].eq_ignore_ascii_case(&b"HTTP/"[..cmp_len]) {
                return Err(if reused_conn || !interim_hdrs.is_empty() {
                    CURLE_WEIRD_SERVER_REPLY
                } else {
                    CURLE_UNSUPPORTED_PROTOCOL
                });
            }
        }
        if !buf.is_empty() && reused_conn {
            let cmp_len = buf.len().min(5);
            if !buf[..cmp_len].eq_ignore_ascii_case(&b"HTTP/"[..cmp_len]) {
                return Err(CURLE_WEIRD_SERVER_REPLY);
            }
        }
        if let Some((hdr_end, _)) = find_header_end(&buf) {
            if buf.len() >= 5 && buf[..5].eq_ignore_ascii_case(b"HTTP/") {
                let block = if raw_mode {
                    buf[..hdr_end].to_vec()
                } else {
                    unfold_http_headers(&buf[..hdr_end])
                };
                accum_hdr_bytes = accum_hdr_bytes.saturating_add(block.len());
                if accum_hdr_bytes > 307_200 {
                    return Err(CURLE_RECV_ERROR);
                }
                let (code, is_10, hdrs) = match parse_http_headers_detailed(&block) {
                    Ok(v) => v,
                    Err((e, valid_prefix_len)) => {
                        let mut partial = interim_hdrs;
                        partial.extend_from_slice(&block[..valid_prefix_len]);
                        *out_partial_hdrs = partial;
                        return Err(e);
                    }
                };
                if (100..200).contains(&code) && code != 101 {
                    interim_hdrs.extend_from_slice(&block);
                    *out_partial_hdrs = interim_hdrs.clone();
                    buf.drain(..hdr_end);
                    continue;
                }
                let mut raw_hdrs = core::mem::take(&mut interim_hdrs);
                raw_hdrs.extend_from_slice(&block);
                let rem = buf[hdr_end..].to_vec();
                break (code, is_10, raw_hdrs, hdrs, rem);
            } else if allow_http09 && !is_head && !reused_conn && interim_hdrs.is_empty() {
                let (h09_budget, h09_explicit) = effective_body_budget(max_filesize);
                let mut rest = buf;
                if rest.len() > h09_budget {
                    rest.truncate(h09_budget);
                    *out_partial_body = rest;
                    return Err(if h09_explicit {
                        CURLE_FILESIZE_EXCEEDED
                    } else {
                        CURLE_TOO_LARGE
                    });
                }
                loop {
                    match transport.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            if rest.len().saturating_add(n) > h09_budget {
                                let room = h09_budget.saturating_sub(rest.len());
                                rest.extend_from_slice(&chunk[..room]);
                                *out_partial_body = rest;
                                return Err(if h09_explicit {
                                    CURLE_FILESIZE_EXCEEDED
                                } else {
                                    CURLE_TOO_LARGE
                                });
                            }
                            rest.extend_from_slice(&chunk[..n]);
                        }
                        Err(e) => return Err(map_sock_err(e)),
                    }
                }
                let blen = rest.len();
                return Ok(HttpResponse {
                    status_code: 200,
                    http_version: b"0.9",
                    raw_headers: Vec::new(),
                    trailers: Vec::new(),
                    headers: Vec::new(),
                    body: rest,
                    wire_body_len: blen,
                    reusable: false,
                });
            } else {
                return Err(if reused_conn || !interim_hdrs.is_empty() || allow_http09 {
                    CURLE_WEIRD_SERVER_REPLY
                } else {
                    CURLE_UNSUPPORTED_PROTOCOL
                });
            }
        }
        let line_cur_len = buf
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|p| buf.len() - (p + 1))
            .unwrap_or(buf.len());
        if line_cur_len > 102_400 {
            return Err(CURLE_TOO_LARGE);
        }
        if accum_hdr_bytes.saturating_add(buf.len()) > 307_200 {
            return Err(CURLE_RECV_ERROR);
        }
        match transport.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    *out_partial_hdrs = interim_hdrs;
                    return Err(CURLE_GOT_NOTHING);
                }
                if buf.starts_with(b"HTTP/") {
                    let block = if raw_mode {
                        buf.clone()
                    } else {
                        unfold_http_headers(&buf)
                    };
                    if let Ok((code, _is10, hdrs)) = parse_http_headers_detailed(&block) {
                        let mut partial = interim_hdrs;
                        partial.extend_from_slice(&block);
                        *out_partial_hdrs = partial.clone();
                        let cl = if ignore_content_length {
                            None
                        } else {
                            header_get(&hdrs, b"content-length")
                                .and_then(parse_content_length_list_ex)
                        };
                        let has_te = header_get(&hdrs, b"transfer-encoding").is_some();
                        if matches!(cl, Some(ParsedCl::Exact(n)) if n > 0)
                            || matches!(cl, Some(ParsedCl::Overflow))
                            || has_te
                        {
                            return Err(CURLE_PARTIAL_FILE);
                        }
                        return Ok(HttpResponse {
                            status_code: code,
                            http_version: if _is10 { b"1.0" } else { b"1.1" },
                            raw_headers: partial,
                            trailers: Vec::new(),
                            headers: hdrs,
                            body: Vec::new(),
                            wire_body_len: 0,
                            reusable: false,
                        });
                    }
                    return Err(CURLE_WEIRD_SERVER_REPLY);
                }
                if allow_http09 && !is_head && !reused_conn && interim_hdrs.is_empty() && !buf.starts_with(b"HTTP/") {
                    let (h09_budget, h09_explicit) = effective_body_budget(max_filesize);
                    if buf.len() > h09_budget {
                        buf.truncate(h09_budget);
                        *out_partial_body = buf;
                        return Err(if h09_explicit {
                            CURLE_FILESIZE_EXCEEDED
                        } else {
                            CURLE_TOO_LARGE
                        });
                    }
                    let blen = buf.len();
                    return Ok(HttpResponse {
                        status_code: 200,
                        http_version: b"0.9",
                        raw_headers: Vec::new(),
                        trailers: Vec::new(),
                        headers: Vec::new(),
                        body: buf,
                        wire_body_len: blen,
                        reusable: false,
                    });
                }
                return Err(if reused_conn || !interim_hdrs.is_empty() || allow_http09 {
                    CURLE_WEIRD_SERVER_REPLY
                } else {
                    CURLE_UNSUPPORTED_PROTOCOL
                });
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(map_sock_err(e)),
        }
    };

    *out_partial_hdrs = raw_headers.clone();

    let conn_close = header_has_token(&headers, b"connection", b"close")
        || header_has_token(&headers, b"proxy-connection", b"close")
        || (is_http10
            && !header_has_token(&headers, b"connection", b"keep-alive")
            && !header_has_token(&headers, b"proxy-connection", b"keep-alive"));

    if is_head || status_code == 204 || status_code == 304 {
        return Ok(HttpResponse {
            status_code,
            http_version: if is_http10 { b"1.0" } else { b"1.1" },
            raw_headers,
            trailers: Vec::new(),
            headers,
            body: Vec::new(),
            wire_body_len: 0,
            reusable: !conn_close && leftover.is_empty(),
        });
    }

    let mut te_tokens: Vec<Vec<u8>> = Vec::new();
    for (hk, hv) in &headers {
        if hk == b"transfer-encoding" {
            for tok in hv.split(|&b| b == b',') {
                let lt = ascii_lower(trim_ascii(tok));
                if !lt.is_empty() {
                    te_tokens.push(lt);
                }
            }
        }
    }
    if !raw_mode && te_tokens.len() > 5 {
        *out_partial_hdrs = truncate_before_header(&raw_headers, b"transfer-encoding");
        *out_err_msg = b"Reject response exceeding limit of 5 transfer encodings".to_vec();
        return Err(CURLE_BAD_CONTENT_ENCODING);
    }
    let has_te = !te_tokens.is_empty() || header_get(&headers, b"transfer-encoding").is_some();
    let is_chunked_wire = te_tokens.last().map(|t| t == b"chunked").unwrap_or(false);
    if !raw_mode && has_te {
        for (idx, t) in te_tokens.iter().enumerate() {
            if t == b"chunked" {
                if te_tokens[idx + 1..].iter().any(|n| n != b"chunked") {
                    *out_partial_hdrs = truncate_before_header(&raw_headers, b"transfer-encoding");
                    return Err(CURLE_BAD_CONTENT_ENCODING);
                }
            } else if matches!(t.as_slice(), b"gzip" | b"x-gzip" | b"deflate" | b"compress") {
                if !tr_encoding {
                    *out_partial_hdrs = truncate_before_header(&raw_headers, b"transfer-encoding");
                    return Err(CURLE_BAD_CONTENT_ENCODING);
                }
            } else if t.starts_with(b"identity") && t != b"identity" {
                *out_partial_hdrs = truncate_before_header(&raw_headers, b"transfer-encoding");
                *out_err_msg =
                    format!("Unsolicited Transfer-Encoding ({}) found", StringLossy(t))
                        .into_bytes();
                return Err(CURLE_BAD_CONTENT_ENCODING);
            } else if t != b"identity" {
                *out_partial_hdrs = truncate_before_header(&raw_headers, b"transfer-encoding");
                return Err(CURLE_BAD_CONTENT_ENCODING);
            }
        }
    }
    let is_chunked = !raw_mode && is_chunked_wire;

    let content_length_ex = if has_te || ignore_content_length {
        None
    } else if let Some(cl_val) = header_get(&headers, b"content-length") {
        let parsed = parse_content_length_list_ex(cl_val).ok_or(CURLE_WEIRD_SERVER_REPLY)?;
        Some(parsed)
    } else {
        None
    };
    let content_length: Option<u64> = match content_length_ex {
        Some(ParsedCl::Exact(n)) => Some(n),
        _ => None,
    };

    let is_unframed = !is_chunked_wire && content_length_ex.is_none();
    let is_auth_status = try_auth_retry && (status_code == 401 || status_code == 407);
    let will_redirect = follow_redirects
        && matches!(status_code, 301 | 302 | 303 | 307 | 308)
        && header_get(&headers, b"location")
            .map(|l| !trim_ascii(l).is_empty())
            .unwrap_or(false);
    let has_content_range = header_get(&headers, b"content-range").is_some();
    let range_416_ok = status_code == 416 && abort_non206_resume;
    let will_abort_fail = abort_fail_on_err && status_code >= 400 && !is_auth_status && !range_416_ok;
    let will_abort_resume = abort_non206_resume
        && status_code != 206
        && status_code != 416
        && !has_content_range
        && !is_auth_status
        && !will_redirect;

    let resume_exact_eof =
        resume_offset.is_some() && status_code == 200 && content_length == resume_offset;

    if will_abort_resume
        || resume_exact_eof
        || will_abort_fail
        || (is_unframed && will_redirect)
        || (will_redirect && conn_close)
    {
        return Ok(HttpResponse {
            status_code,
            http_version: if is_http10 { b"1.0" } else { b"1.1" },
            raw_headers,
            trailers: Vec::new(),
            headers,
            body: Vec::new(),
            wire_body_len: 0,
            reusable: false,
        });
    }

    let (body_budget, explicit_budget) = effective_body_budget(if will_redirect {
        None
    } else {
        max_filesize
    });
    if !will_redirect {
        match content_length_ex {
            Some(ParsedCl::Overflow) => {
                return Err(if explicit_budget {
                    CURLE_FILESIZE_EXCEEDED
                } else {
                    CURLE_TOO_LARGE
                });
            }
            Some(ParsedCl::Exact(cl)) if cl > body_budget as u64 => {
                return Err(if explicit_budget {
                    CURLE_FILESIZE_EXCEEDED
                } else {
                    CURLE_TOO_LARGE
                });
            }
            _ => {}
        }
    }

    let (mut body, wire_len, reusable, trailers) = if is_chunked {
        let mut dec = IncrementalChunkedDecoder::new(
            leftover,
            true,
            body_budget,
            explicit_budget,
        );
        loop {
            match dec.step() {
                Ok(Some(raw_trailers)) => {
                    let clean = !conn_close && !dec.has_trailing_unconsumed();
                    let decoded = dec.decoded;
                    let dlen = decoded.len();
                    let norm_trailers = if raw_trailers.is_empty() {
                        Vec::new()
                    } else {
                        let mut nt = Vec::new();
                        for raw_l in raw_trailers.split(|&b| b == b'\n') {
                            let line = raw_l.strip_suffix(b"\r").unwrap_or(raw_l);
                            if !line.is_empty() {
                                nt.extend_from_slice(line);
                                nt.extend_from_slice(b"\r\n");
                            }
                        }
                        nt
                    };
                    break (decoded, dlen, clean, norm_trailers);
                }
                Ok(None) => match transport.read(&mut chunk) {
                    Ok(0) => {
                        *out_partial_body = dec.decoded;
                        return Err(CURLE_PARTIAL_FILE);
                    }
                    Ok(n) => dec.feed(&chunk[..n]),
                    Err(e) => {
                        *out_partial_body = dec.decoded;
                        return Err(map_sock_err(e));
                    }
                },
                Err(e) => {
                    *out_partial_body = dec.decoded;
                    return Err(e);
                }
            }
        }
    } else if raw_mode && is_chunked_wire {
        let mut raw_body = leftover.clone();
        if raw_body.len() > body_budget {
            *out_partial_body = raw_body[..body_budget].to_vec();
            return Err(if explicit_budget {
                CURLE_FILESIZE_EXCEEDED
            } else {
                CURLE_TOO_LARGE
            });
        }
        let mut dec = IncrementalChunkedDecoder::new(leftover, false, body_budget, explicit_budget);
        loop {
            match dec.step() {
                Ok(Some(_)) => {
                    let blen = raw_body.len();
                    let clean = !conn_close && !dec.has_trailing_unconsumed();
                    break (raw_body, blen, clean, Vec::new());
                }
                Ok(None) => match transport.read(&mut chunk) {
                    Ok(0) => {
                        let blen = raw_body.len();
                        break (raw_body, blen, false, Vec::new());
                    }
                    Ok(n) => {
                        if raw_body.len().saturating_add(n) > body_budget {
                            *out_partial_body = raw_body;
                            return Err(if explicit_budget {
                                CURLE_FILESIZE_EXCEEDED
                            } else {
                                CURLE_TOO_LARGE
                            });
                        }
                        raw_body.extend_from_slice(&chunk[..n]);
                        dec.feed(&chunk[..n]);
                    }
                    Err(e) => {
                        *out_partial_body = raw_body;
                        return Err(map_sock_err(e));
                    }
                },
                Err(_) => {
                    // In --raw mode, pass malformed wire data through until EOF within budget.
                    match transport.read(&mut chunk) {
                        Ok(0) => {
                            let blen = raw_body.len();
                            break (raw_body, blen, false, Vec::new());
                        }
                        Ok(n) => {
                            if raw_body.len().saturating_add(n) > body_budget {
                                *out_partial_body = raw_body;
                                return Err(if explicit_budget {
                                    CURLE_FILESIZE_EXCEEDED
                                } else {
                                    CURLE_TOO_LARGE
                                });
                            }
                            raw_body.extend_from_slice(&chunk[..n]);
                        }
                        Err(e) => {
                            *out_partial_body = raw_body;
                            return Err(map_sock_err(e));
                        }
                    }
                }
            }
        }
    } else if let Some(cl) = content_length {
        let target = cl as usize;
        if target > body_budget {
            return Err(if explicit_budget {
                CURLE_FILESIZE_EXCEEDED
            } else {
                CURLE_TOO_LARGE
            });
        }
        if compressed_active && !raw_mode && has_invalid_deflate_header(&leftover, &headers) {
            return Err(CURLE_BAD_CONTENT_ENCODING);
        }
        while leftover.len() < target {
            match transport.read(&mut chunk) {
                Ok(0) => {
                    *out_partial_body = leftover;
                    return Err(CURLE_PARTIAL_FILE);
                }
                Ok(n) => {
                    leftover.extend_from_slice(&chunk[..n]);
                    if compressed_active && !raw_mode && has_invalid_deflate_header(&leftover, &headers) {
                        return Err(CURLE_BAD_CONTENT_ENCODING);
                    }
                    if leftover.len() > body_budget {
                        *out_partial_body = leftover;
                        return Err(if explicit_budget {
                            CURLE_FILESIZE_EXCEEDED
                        } else {
                            CURLE_TOO_LARGE
                        });
                    }
                }
                Err(e) => {
                    *out_partial_body = leftover;
                    return Err(map_sock_err(e));
                }
            }
        }
        let exact = leftover.len() == target;
        leftover.truncate(target);
        (leftover, target, !conn_close && exact, Vec::new())
    } else {
        loop {
            if leftover.len() > body_budget {
                *out_partial_body = leftover;
                return Err(if explicit_budget {
                    CURLE_FILESIZE_EXCEEDED
                } else {
                    CURLE_TOO_LARGE
                });
            }
            match transport.read(&mut chunk) {
                Ok(0) => {
                    let blen = leftover.len();
                    break (leftover, blen, false, Vec::new());
                }
                Ok(n) => {
                    if leftover.len().saturating_add(n) > body_budget {
                        let room = body_budget.saturating_sub(leftover.len());
                        leftover.extend_from_slice(&chunk[..room]);
                        *out_partial_body = leftover;
                        return Err(if explicit_budget {
                            CURLE_FILESIZE_EXCEEDED
                        } else {
                            CURLE_TOO_LARGE
                        });
                    }
                    leftover.extend_from_slice(&chunk[..n]);
                }
                Err(e) => {
                    if e == EAGAIN && is_unframed && will_abort_fail {
                        return Ok(HttpResponse {
                            status_code,
                            http_version: if is_http10 { b"1.0" } else { b"1.1" },
                            raw_headers,
                            trailers: Vec::new(),
                            headers,
                            body: Vec::new(),
                            wire_body_len: 0,
                            reusable: false,
                        });
                    }
                    *out_partial_body = leftover;
                    return Err(map_sock_err(e));
                }
            }
        }
    };

    if !raw_mode && tr_encoding && !body.is_empty() {
        for tok in te_tokens.iter().rev() {
            if matches!(tok.as_slice(), b"gzip" | b"x-gzip" | b"deflate") {
                match decompress_http_body_detailed(&body, tok, if will_redirect { None } else { max_filesize }) {
                    Ok(dec) => body = dec,
                    Err((e, msg)) => {
                        *out_err_msg = msg;
                        return Err(e);
                    }
                }
            }
        }
    }

    Ok(HttpResponse {
        status_code,
        http_version: if is_http10 { b"1.0" } else { b"1.1" },
        raw_headers,
        trailers,
        headers,
        body,
        wire_body_len: wire_len,
        reusable,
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
                    .filter(|&b| b != b'\r' && b != b'\n' && b != 0)
                    .collect();
                Ok(filtered)
            } else {
                Ok(item.val.clone())
            }
        }
        DataKind::UrlEncode => {
            let raw = &item.val;
            if let Some(eq_pos) = raw.iter().position(|&b| b == b'=') {
                let name = &raw[..eq_pos];
                let val = &raw[eq_pos + 1..];
                let enc = percent_encode_form_urlencode(val);
                if name.is_empty() {
                    Ok(enc)
                } else {
                    let mut out = name.to_vec();
                    out.push(b'=');
                    out.extend_from_slice(&enc);
                    Ok(out)
                }
            } else if let Some(at_pos) = raw.iter().position(|&b| b == b'@') {
                let name = &raw[..at_pos];
                let path = &raw[at_pos + 1..];
                let file_bytes = read_input_or_stdin(path, sys).map_err(|_| CURLE_READ_ERROR)?;
                let enc = percent_encode_form_urlencode(&file_bytes);
                if name.is_empty() {
                    Ok(enc)
                } else {
                    let mut out = name.to_vec();
                    out.push(b'=');
                    out.extend_from_slice(&enc);
                    Ok(out)
                }
            } else {
                Ok(percent_encode_form_urlencode(raw))
            }
        }
    }
}

fn split_form_params(val: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quote = false;
    let mut i = 0usize;
    while i < val.len() {
        if in_quote && val[i] == b'\\' && i + 1 < val.len() {
            i += 2;
            continue;
        }
        if val[i] == b'"' {
            in_quote = !in_quote;
        } else if val[i] == b';' && !in_quote {
            parts.push(&val[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&val[start..]);
    parts
}

fn unquote_form_val(raw: &[u8]) -> Vec<u8> {
    let t = trim_ascii(raw);
    if t.len() >= 2 && t[0] == b'"' && t[t.len() - 1] == b'"' {
        let inner = &t[1..t.len() - 1];
        let mut out = Vec::with_capacity(inner.len());
        let mut i = 0usize;
        while i < inner.len() {
            if inner[i] == b'\\' && i + 1 < inner.len() && (inner[i + 1] == b'"' || inner[i + 1] == b'\\') {
                out.push(inner[i + 1]);
                i += 2;
            } else {
                out.push(inner[i]);
                i += 1;
            }
        }
        out
    } else {
        t.to_vec()
    }
}

fn escape_mime_filename(fname: &[u8], form_escape: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(fname.len() + 8);
    for &b in fname {
        if form_escape {
            if b == b'\\' || b == b'"' {
                out.push(b'\\');
            }
            out.push(b);
        } else if b == b'"' {
            out.extend_from_slice(b"%22");
        } else if b == b'\r' {
            out.extend_from_slice(b"%0D");
        } else if b == b'\n' {
            out.extend_from_slice(b"%0A");
        } else {
            out.push(b);
        }
    }
    out
}

fn gen_mime_boundary(sys: &mut dyn Sys) -> Vec<u8> {
    let mut rnd = [0u8; 11];
    let _ = sys.getrandom(&mut rnd);
    let mut boundary = b"------------------------".to_vec();
    for b in rnd {
        boundary.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    boundary
}

fn parse_mime_headers_file_bytes(raw: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for raw_line in raw.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if let Some((_, last_val)) = hdrs.last_mut() {
                last_val.push(b' ');
                last_val.extend_from_slice(trim_ascii(line));
            }
            continue;
        }
        if let Some(col) = line.iter().position(|&b| b == b':') {
            let name = trim_ascii(&line[..col]).to_vec();
            let val = trim_ascii(&line[col + 1..]).to_vec();
            hdrs.push((name, val));
        }
    }
    hdrs
}

struct MimeNode {
    boundary: Vec<u8>,
    sub_type: Vec<u8>,
    parts: Vec<MimeItem>,
}

enum MimeItem {
    Sub(MimeNode),
    Leaf {
        headers: Vec<(Vec<u8>, Vec<u8>)>,
        body: Vec<u8>,
    },
}

fn parse_form_kv_params<'a>(parts: &[&'a [u8]]) -> (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>, Vec<&'a [u8]>) {
    let mut ctype: Option<Vec<u8>> = None;
    let mut custom_fname: Option<Vec<u8>> = None;
    let mut encoder: Option<Vec<u8>> = None;
    let mut headers_specs: Vec<&'a [u8]> = Vec::new();
    let mut in_type = false;

    for &raw_p in parts {
        let p = trim_ascii(raw_p);
        if let Some(t) = p.strip_prefix(b"type=") {
            ctype = Some(unquote_form_val(t));
            in_type = true;
        } else if let Some(f) = p.strip_prefix(b"filename=") {
            in_type = false;
            custom_fname = Some(unquote_form_val(f));
        } else if let Some(e) = p.strip_prefix(b"encoder=") {
            in_type = false;
            encoder = Some(ascii_lower(&unquote_form_val(e)));
        } else if let Some(h) = p.strip_prefix(b"headers=") {
            in_type = false;
            headers_specs.push(h);
        } else if in_type && !p.is_empty() {
            if let Some(ref mut ct) = ctype {
                let has_lead_ws = raw_p.first().is_some_and(|&b| b.is_ascii_whitespace());
                ct.extend_from_slice(if has_lead_ws { b"; " } else { b";" });
                ct.extend_from_slice(&unquote_form_val(p));
            }
        } else {
            in_type = false;
        }
    }
    (ctype, custom_fname, encoder, headers_specs)
}

fn encode_base64_mime_76(raw: &[u8]) -> Vec<u8> {
    let b64 = base64_encode(raw);
    let mut out = Vec::with_capacity(b64.len() + (b64.len() / 76) * 2 + 2);
    for chunk in b64.chunks(76) {
        if !out.is_empty() {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(chunk);
    }
    out
}

fn encode_quoted_printable(raw: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 8);
    let mut col = 0usize;
    let push_soft_break = |out: &mut Vec<u8>, col: &mut usize| {
        out.extend_from_slice(b"=\r\n");
        *col = 0;
    };
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n' {
            out.extend_from_slice(b"\r\n");
            col = 0;
            i += 2;
            continue;
        }
        if b == b'\n' {
            out.push(b'\n');
            col = 0;
            i += 1;
            continue;
        }
        let trailing_blank = (b == b' ' || b == b'\t')
            && (i + 1 == raw.len() || raw[i + 1] == b'\r' || raw[i + 1] == b'\n');
        let needs_enc = trailing_blank || b == b'=' || b < 0x20 && b != b'\t' || b >= 0x7f;
        let tok_len = if needs_enc { 3 } else { 1 };
        if col + tok_len >= 76 {
            push_soft_break(&mut out, &mut col);
        }
        if needs_enc {
            out.push(b'=');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        } else {
            out.push(b);
        }
        col += tok_len;
        i += 1;
    }
    out
}

fn build_smtp_imap_mime_body(
    sys: &mut dyn Sys,
    items: &[FormItem],
    top_headers: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<(Vec<u8>, Option<i32>), i32> {
    let mut stack = vec![MimeNode {
        boundary: gen_mime_boundary(sys),
        sub_type: b"multipart/mixed".to_vec(),
        parts: Vec::new(),
    }];
    let mut deferred_err: Option<i32> = None;

    for item in items {
        let eq = item.spec.iter().position(|&b| b == b'=').ok_or(CURLE_FAILED_INIT)?;
        let raw_val = &item.spec[eq + 1..];
        let parts = split_form_params(raw_val);
        let head = unquote_form_val(parts[0]);

        if !item.literal && head == b"(" {
            let mut st = b"multipart/mixed".to_vec();
            for raw_p in &parts[1..] {
                let p = trim_ascii(raw_p);
                if let Some(t) = p.strip_prefix(b"type=") {
                    st = unquote_form_val(t);
                }
            }
            stack.push(MimeNode {
                boundary: gen_mime_boundary(sys),
                sub_type: st,
                parts: Vec::new(),
            });
            continue;
        }
        if !item.literal && head == b")" {
            if stack.len() > 1 {
                let finished = stack.pop().unwrap();
                if let Some(parent) = stack.last_mut() {
                    parent.parts.push(MimeItem::Sub(finished));
                }
            }
            continue;
        }

        let mut is_file_ref = false;
        let mut content = head.clone();
        let (ctype, mut custom_fname, encoder, headers_specs) = parse_form_kv_params(&parts[1..]);
        let mut extra_hdrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if !item.literal && (raw_val.starts_with(b"@") || raw_val.starts_with(b"<")) {
            is_file_ref = raw_val.starts_with(b"@");
            let file_path = unquote_form_val(&parts[0][1..]);
            content = read_input_or_stdin(&file_path, sys).map_err(|_| CURLE_READ_ERROR)?;
            if is_file_ref && custom_fname.is_none() {
                let fname = file_path
                    .rsplit(|&b| b == b'/' || b == b'\\')
                    .next()
                    .unwrap_or(&file_path)
                    .to_vec();
                custom_fname = Some(fname);
            }
        }
        for h_raw in headers_specs {
            let h = unquote_form_val(h_raw);
            if let Some(hp) = h.strip_prefix(b"@").or_else(|| h.strip_prefix(b"<")) {
                let hbytes = read_input_or_stdin(trim_ascii(hp), sys).map_err(|_| CURLE_READ_ERROR)?;
                extra_hdrs.extend(parse_mime_headers_file_bytes(&hbytes));
            } else if let Some(col) = h.iter().position(|&b| b == b':') {
                extra_hdrs.push((
                    trim_ascii(&h[..col]).to_vec(),
                    trim_ascii(&h[col + 1..]).to_vec(),
                ));
            }
        }

        if let Some(ref enc) = encoder {
            match enc.as_slice() {
                b"base64" => content = encode_base64_mime_76(&content),
                b"quoted-printable" => content = encode_quoted_printable(&content),
                b"7bit" => {
                    if content.iter().any(|&b| b == 0 || b >= 0x80) {
                        deferred_err = Some(CURLE_READ_ERROR);
                    }
                }
                b"8bit" | b"binary" => {}
                _ => {}
            }
        }

        let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if is_file_ref || custom_fname.is_some() {
            let fname = custom_fname.unwrap_or_default();
            hdrs.push((
                b"Content-Disposition".to_vec(),
                [b"attachment; filename=\"", escape_mime_filename(&fname, true).as_slice(), b"\""].concat(),
            ));
        }
        if let Some(ref enc) = encoder {
            hdrs.push((b"Content-Transfer-Encoding".to_vec(), enc.clone()));
            if let Some(ct) = ctype {
                hdrs.push((b"Content-Type".to_vec(), ct));
            }
            if !is_file_ref && !extra_hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(b"content-disposition")) {
                hdrs.push((b"Content-disposition".to_vec(), b"\"inline\"".to_vec()));
            }
        } else if let Some(ct) = ctype {
            hdrs.push((b"Content-Type".to_vec(), ct));
            if !is_file_ref {
                hdrs.push((b"Content-Transfer-Encoding".to_vec(), b"8bit".to_vec()));
            }
        }
        hdrs.extend(extra_hdrs);

        if let Some(cur_node) = stack.last_mut() {
            cur_node.parts.push(MimeItem::Leaf {
                headers: hdrs,
                body: content,
            });
        }
    }
    while stack.len() > 1 {
        let finished = stack.pop().unwrap();
        if let Some(parent) = stack.last_mut() {
            parent.parts.push(MimeItem::Sub(finished));
        }
    }

    fn render_node(node: &MimeNode, top_headers: Option<&[(Vec<u8>, Option<Vec<u8>>)]>, out: &mut Vec<u8>) {
        out.extend_from_slice(b"Content-Type: ");
        out.extend_from_slice(&node.sub_type);
        out.extend_from_slice(b"; boundary=");
        out.extend_from_slice(&node.boundary);
        out.extend_from_slice(b"\r\n");
        if let Some(th) = top_headers {
            out.extend_from_slice(b"Mime-Version: 1.0\r\n");
            for (k, vopt) in th {
                if let Some(v) = vopt {
                    out.extend_from_slice(k);
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(v);
                    out.extend_from_slice(b"\r\n");
                }
            }
        }
        out.extend_from_slice(b"\r\n");
        for item in &node.parts {
            out.extend_from_slice(b"--");
            out.extend_from_slice(&node.boundary);
            out.extend_from_slice(b"\r\n");
            match item {
                MimeItem::Sub(sub) => {
                    render_node(sub, None, out);
                    out.extend_from_slice(b"\r\n");
                }
                MimeItem::Leaf { headers, body } => {
                    for (k, v) in headers {
                        out.extend_from_slice(k);
                        out.extend_from_slice(b": ");
                        out.extend_from_slice(v);
                        out.extend_from_slice(b"\r\n");
                    }
                    out.extend_from_slice(b"\r\n");
                    out.extend_from_slice(body);
                    out.extend_from_slice(b"\r\n");
                }
            }
        }
        out.extend_from_slice(b"--");
        out.extend_from_slice(&node.boundary);
        out.extend_from_slice(b"--\r\n");
    }

    let mut out = Vec::new();
    render_node(&stack[0], Some(top_headers), &mut out);
    Ok((out, deferred_err))
}

fn split_form_commas_outside_quotes(val: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quote = false;
    let mut i = 0usize;
    while i < val.len() {
        if in_quote && val[i] == b'\\' && i + 1 < val.len() {
            i += 2;
            continue;
        }
        if val[i] == b'"' {
            in_quote = !in_quote;
        } else if val[i] == b',' && !in_quote {
            parts.push(&val[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&val[start..]);
    parts
}

fn append_form_headers_and_encode(
    sys: &mut dyn Sys,
    body: &mut Vec<u8>,
    content: Vec<u8>,
    encoder: Option<&[u8]>,
    headers_specs: &[&[u8]],
) -> Result<(), i32> {
    let mut encoded = content;
    if let Some(enc) = encoder {
        body.extend_from_slice(b"Content-Transfer-Encoding: ");
        body.extend_from_slice(enc);
        body.extend_from_slice(b"\r\n");
        if enc == b"base64" {
            encoded = encode_base64_mime_76(&encoded);
        } else if enc == b"quoted-printable" {
            encoded = encode_quoted_printable(&encoded);
        }
    }
    for hs in headers_specs {
        let u = unquote_form_val(hs);
        if let Some(p) = u.strip_prefix(b"@") {
            let hdr_bytes = read_input_or_stdin(p, sys).map_err(|_| CURLE_READ_ERROR)?;
            for (hn, hv) in parse_mime_headers_file_bytes(&hdr_bytes) {
                body.extend_from_slice(&hn);
                body.extend_from_slice(b": ");
                body.extend_from_slice(&hv);
                body.extend_from_slice(b"\r\n");
            }
        } else if let Some(col) = u.iter().position(|&b| b == b':') {
            let hn = trim_ascii(&u[..col]);
            let hv = u[col + 1..].strip_prefix(b" ").unwrap_or(&u[col + 1..]);
            body.extend_from_slice(hn);
            body.extend_from_slice(b": ");
            body.extend_from_slice(hv);
            body.extend_from_slice(b"\r\n");
        }
    }
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(&encoded);
    body.extend_from_slice(b"\r\n");
    Ok(())
}

fn build_multipart_body(
    sys: &mut dyn Sys,
    items: &[FormItem],
    custom_disp: &[u8],
    form_escape: bool,
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let boundary = gen_mime_boundary(sys);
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
        body.extend_from_slice(b"\r\nContent-Disposition: ");
        body.extend_from_slice(custom_disp);
        if !name.is_empty() {
            body.extend_from_slice(b"; name=\"");
            body.extend_from_slice(&escape_mime_filename(name, form_escape));
            body.push(b'"');
        }

        if !item.literal && (val.starts_with(b"@") || val.starts_with(b"<")) {
            let is_file_upload = val.starts_with(b"@");
            val = &val[1..];
            let multi_files = if is_file_upload {
                split_form_commas_outside_quotes(val)
            } else {
                vec![val]
            };
            if is_file_upload && multi_files.len() > 1 {
                let mixed_boundary = gen_mime_boundary(sys);
                body.extend_from_slice(b"\r\nContent-Type: multipart/mixed; boundary=");
                body.extend_from_slice(&mixed_boundary);
                body.extend_from_slice(b"\r\n\r\n");
                for sub_spec in multi_files {
                    let parts = split_form_params(sub_spec);
                    let path = unquote_form_val(parts[0]);
                    let (ctype, custom_fname, encoder, headers_specs) =
                        parse_form_kv_params(&parts[1..]);
                    let content =
                        read_input_or_stdin(&path, sys).map_err(|_| CURLE_READ_ERROR)?;
                    let fname_owned = custom_fname.unwrap_or_else(|| {
                        path.rsplit(|&b| b == b'/' || b == b'\\')
                            .next()
                            .unwrap_or(&path)
                            .to_vec()
                    });
                    body.extend_from_slice(b"--");
                    body.extend_from_slice(&mixed_boundary);
                    body.extend_from_slice(b"\r\nContent-Disposition: attachment; filename=\"");
                    body.extend_from_slice(&escape_mime_filename(&fname_owned, form_escape));
                    body.extend_from_slice(b"\"\r\n");
                    if let Some(ct) = &ctype {
                        body.extend_from_slice(b"Content-Type: ");
                        body.extend_from_slice(ct);
                        body.extend_from_slice(b"\r\n");
                    } else {
                        body.extend_from_slice(b"Content-Type: ");
                        body.extend_from_slice(guess_mime_type(&path));
                        body.extend_from_slice(b"\r\n");
                    }
                    append_form_headers_and_encode(
                        sys,
                        &mut body,
                        content,
                        encoder.as_deref(),
                        &headers_specs,
                    )?;
                }
                body.extend_from_slice(b"--");
                body.extend_from_slice(&mixed_boundary);
                body.extend_from_slice(b"--\r\n\r\n");
            } else {
                let parts = split_form_params(val);
                let path = unquote_form_val(parts[0]);
                let (ctype, custom_fname, encoder, headers_specs) =
                    parse_form_kv_params(&parts[1..]);
                let content = read_input_or_stdin(&path, sys).map_err(|_| CURLE_READ_ERROR)?;
                let fname_owned = custom_fname.unwrap_or_else(|| {
                    path.rsplit(|&b| b == b'/' || b == b'\\')
                        .next()
                        .unwrap_or(&path)
                        .to_vec()
                });
                if is_file_upload {
                    body.extend_from_slice(b"; filename=\"");
                    body.extend_from_slice(&escape_mime_filename(&fname_owned, form_escape));
                    body.push(b'"');
                }
                body.extend_from_slice(b"\r\n");
                if let Some(ct) = &ctype {
                    body.extend_from_slice(b"Content-Type: ");
                    body.extend_from_slice(ct);
                    body.extend_from_slice(b"\r\n");
                } else if is_file_upload {
                    body.extend_from_slice(b"Content-Type: ");
                    body.extend_from_slice(guess_mime_type(&path));
                    body.extend_from_slice(b"\r\n");
                }
                append_form_headers_and_encode(
                    sys,
                    &mut body,
                    content,
                    encoder.as_deref(),
                    &headers_specs,
                )?;
            }
        } else if !item.literal {
            let parts = split_form_params(val);
            let field_val = unquote_form_val(parts[0]);
            let (ctype, custom_fname, encoder, headers_specs) = parse_form_kv_params(&parts[1..]);
            if let Some(cf) = &custom_fname {
                body.extend_from_slice(b"; filename=\"");
                body.extend_from_slice(&escape_mime_filename(cf, form_escape));
                body.push(b'"');
            }
            body.extend_from_slice(b"\r\n");
            if let Some(ct) = &ctype {
                body.extend_from_slice(b"Content-Type: ");
                body.extend_from_slice(ct);
                body.extend_from_slice(b"\r\n");
            } else if let Some(cf) = &custom_fname {
                let mt = guess_mime_type(cf);
                if mt != b"application/octet-stream" {
                    body.extend_from_slice(b"Content-Type: ");
                    body.extend_from_slice(mt);
                    body.extend_from_slice(b"\r\n");
                }
            }
            append_form_headers_and_encode(
                sys,
                &mut body,
                field_val,
                encoder.as_deref(),
                &headers_specs,
            )?;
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

fn is_socks_proxy_url(p: &[u8]) -> Option<SocksKind> {
    let low = ascii_lower(p);
    if low.starts_with(b"socks5h://") {
        Some(SocksKind::Socks5Hostname)
    } else if low.starts_with(b"socks5://") {
        Some(SocksKind::Socks5)
    } else if low.starts_with(b"socks4a://") {
        Some(SocksKind::Socks4a)
    } else if low.starts_with(b"socks4://") {
        Some(SocksKind::Socks4)
    } else {
        None
    }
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
        if p.is_empty() || is_socks_proxy_url(p).is_some() {
            return None;
        }
        return Some((p.clone(), true));
    }
    if let Some(p) = &spec.proxy {
        if p.is_empty() || is_socks_proxy_url(p).is_some() {
            return None;
        }
        return Some((p.clone(), false));
    }
    let env_proxy = if target.scheme == b"https" || target.scheme == b"ftps" {
        sys.env_var(b"https_proxy").or_else(|| sys.env_var(b"HTTPS_PROXY"))
    } else if target.scheme == b"ftp" {
        sys.env_var(b"ftp_proxy").or_else(|| sys.env_var(b"FTP_PROXY"))
    } else {
        sys.env_var(b"http_proxy").or_else(|| sys.env_var(b"HTTP_PROXY"))
    }
    .or_else(|| sys.env_var(b"all_proxy"))
    .or_else(|| sys.env_var(b"ALL_PROXY"));
    env_proxy
        .filter(|p| !p.is_empty() && is_socks_proxy_url(p).is_none())
        .map(|p| (p, false))
}

fn parse_proxy_url(raw: &[u8]) -> Result<ParsedUrl, i32> {
    if let Some(pos) = raw.windows(3).position(|w| w == b"://") {
        let sch = ascii_lower(&raw[..pos]);
        if !matches!(
            sch.as_slice(),
            b"http" | b"https" | b"socks4" | b"socks4a" | b"socks5" | b"socks5h"
        ) {
            return Err(CURLE_COULDNT_CONNECT);
        }
    }
    let mut url = parse_url(raw, Some(b"http"), true, false).map_err(|e| {
        if e == CURLE_UNSUPPORTED_PROTOCOL {
            CURLE_COULDNT_CONNECT
        } else {
            CURLE_COULDNT_RESOLVE_PROXY
        }
    })?;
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
        let name = if trim_ascii(&h[..colon]).is_empty() {
            Vec::new()
        } else {
            h[..colon].to_vec()
        };
        let raw_val = &h[colon + 1..];
        if trim_ascii(raw_val).is_empty() {
            // Suppress internal header
            out.push((name, None));
        } else {
            // Preserve trailing whitespace on header values, trim only leading SP/HTAB
            let start = raw_val
                .iter()
                .position(|&b| b != b' ' && b != b'\t')
                .unwrap_or(raw_val.len());
            out.push((name, Some(raw_val[start..].to_vec())));
        }
    } else if let Some(name) = h.strip_suffix(b";") {
        // curl "-H 'Header;'" sends empty header value "Header:"
        let n = trim_ascii(name).to_vec();
        if !n.is_empty() {
            out.push((n, Some(Vec::new())));
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConnKey {
    scheme: Vec<u8>,
    host: Vec<u8>,
    port: u16,
    via_plain_proxy: bool,
    unix_path: Vec<u8>,
    tls_insecure: bool,
    tls_cacert: Option<Vec<u8>>,
    tls_capath: Option<Vec<u8>>,
    tls_ssl_version: Option<Vec<u8>>,
    tls_no_alpn: bool,
    ssl_policy: u8,
    proxy_url: Option<Vec<u8>>,
    proxy_user: Option<Vec<u8>>,
    proxy_insecure: bool,
    proxy_cacert: Option<Vec<u8>>,
    proxy_capath: Option<Vec<u8>>,
    proxy_ssl_version: Option<Vec<u8>>,
    interface_spec: Option<Vec<u8>>,
    resolve_entries: Vec<Vec<u8>>,
    auth_identity: Option<Vec<u8>>,
}

fn make_conn_key(
    spec: &TransferSpec,
    scheme: Vec<u8>,
    host: Vec<u8>,
    port: u16,
    via_plain_proxy: bool,
    unix_path: Vec<u8>,
    proxy_url: Option<Vec<u8>>,
    auth_identity: Option<Vec<u8>>,
) -> ConnKey {
    let ssl_policy = (spec.ssl_try as u8)
        | ((spec.ssl_reqd as u8) << 1)
        | ((spec.ftp_ssl_control as u8) << 2);
    ConnKey {
        scheme,
        host,
        port,
        via_plain_proxy,
        unix_path,
        tls_insecure: spec.insecure,
        tls_cacert: spec.cacert.clone(),
        tls_capath: spec.capath.clone(),
        tls_ssl_version: spec.ssl_version.clone(),
        tls_no_alpn: spec.no_alpn,
        ssl_policy,
        proxy_url,
        proxy_user: spec.proxy_user.clone(),
        proxy_insecure: spec.proxy_insecure,
        proxy_cacert: spec.proxy_cacert.clone(),
        proxy_capath: spec.proxy_capath.clone(),
        proxy_ssl_version: spec.proxy_ssl_version.clone(),
        interface_spec: spec.interface_spec.clone(),
        resolve_entries: spec.resolve_entries.clone(),
        auth_identity,
    }
}

struct RawTransportIo<'t, 'a, 's>(&'t mut Transport<'a, 's>);

impl ProtoIo for RawTransportIo<'_, '_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.0.read(buf).map_err(|_| CURLE_RECV_ERROR)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.0.write_all(buf).map_err(|_| CURLE_SEND_ERROR)
    }

    fn log_verbose(&mut self, _msg: &[u8]) {}
}

#[derive(Clone, Debug)]
struct FtpSession {
    entry_dir: Vec<u8>,
    cur_dir: Vec<u8>,
    ctrl_ip: IpAddr,
    ctrl_buf: Vec<u8>,
    creds: Vec<u8>,
    last_type: Option<u8>,
    epsv_supported: bool,
    eprt_supported: bool,
    has_cwdd: bool,
    data_tls: bool,
}

struct ActiveConn<'a, 's> {
    key: ConnKey,
    transport: Transport<'a, 's>,
    peer_ip: Vec<u8>,
    peer_port: u16,
    local_ip: Vec<u8>,
    local_port: u16,
    peer_http_10: bool,
    imap_state: Option<ImapSession>,
    ftp_state: Option<FtpSession>,
}

impl ActiveConn<'_, '_> {
    fn close_cleanly(&mut self) {
        if let Some(mut sess) = self.imap_state.take() {
            let mut io = RawTransportIo(&mut self.transport);
            imap_logout(&mut io, &mut sess);
        }
        if self.ftp_state.take().is_some() {
            let _ = self.transport.write_all(b"QUIT\r\n");
            let mut sink = [0u8; 256];
            let _ = self.transport.read(&mut sink);
        }
        self.transport.close_cleanly();
    }
}

fn take_matching_conn<'a, 's>(
    pool: &mut Vec<ActiveConn<'a, 's>>,
    key: &ConnKey,
    req_imap: bool,
    ftp_creds: Option<&[u8]>,
) -> Option<ActiveConn<'a, 's>> {
    let pos = pool.iter().position(|ac| {
        &ac.key == key
            && (!req_imap || ac.imap_state.is_some())
            && match ftp_creds {
                Some(c) => ac.ftp_state.as_ref().map(|fs| fs.creds.as_slice() == c).unwrap_or(false),
                None => ac.ftp_state.is_none(),
            }
    })?;
    Some(pool.remove(pos))
}

fn store_conn<'a, 's>(pool: &mut Vec<ActiveConn<'a, 's>>, conn: ActiveConn<'a, 's>) {
    if pool.len() >= 8 {
        let mut old = pool.remove(0);
        old.close_cleanly();
    }
    pool.push(conn);
}

fn extract_content_disposition_filename(headers: &[(Vec<u8>, Vec<u8>)]) -> Option<Vec<u8>> {
    let val = header_get(headers, b"content-disposition")?;
    for part in split_form_params(val) {
        let p = trim_ascii(part);
        if p.len() >= 9 && p[..9].eq_ignore_ascii_case(b"filename=") {
            let mut fname = trim_ascii(&p[9..]);
            if let Some(&q) = fname.first() {
                if q == b'"' || q == b'\'' {
                    fname = &fname[1..];
                    if fname.ends_with(&[q]) && !fname.is_empty() {
                        fname = &fname[..fname.len() - 1];
                    }
                }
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

fn validate_netrc_creds(url: &ParsedUrl, u: &[u8], p: &[u8]) -> Result<(), i32> {
    let allow_ctrl = matches!(url.scheme.as_slice(), b"http" | b"https" | b"ws" | b"wss");
    if !allow_ctrl
        && (u.iter().any(|&b| b < 0x20 || b == 0x7f) || p.iter().any(|&b| b < 0x20 || b == 0x7f))
    {
        return Err(CURLE_READ_ERROR);
    }
    Ok(())
}

fn resolve_user_creds(
    sys: &dyn Sys,
    spec: &TransferSpec,
    url: &ParsedUrl,
) -> Result<Option<Vec<u8>>, i32> {
    if let Some(up) = &spec.user_pass {
        return Ok(Some(up.clone()));
    }
    if spec.netrc && !spec.netrc_optional {
        if let Some((u, p)) = load_netrc_credentials(
            sys,
            spec.netrc_file.as_deref(),
            &url.host,
            url.username.as_deref(),
            true,
        )? {
            validate_netrc_creds(url, &u, &p)?;
            let mut c = u;
            c.push(b':');
            c.extend_from_slice(&p);
            return Ok(Some(c));
        }
    }
    if let Some(u) = &url.username {
        let mut c = u.clone();
        c.push(b':');
        if let Some(p) = &url.password {
            c.extend_from_slice(p);
        } else if spec.netrc || spec.netrc_optional {
            if let Some((_, np)) = load_netrc_credentials(
                sys,
                spec.netrc_file.as_deref(),
                &url.host,
                Some(u.as_slice()),
                spec.netrc && !spec.netrc_optional,
            )? {
                validate_netrc_creds(url, u, &np)?;
                c.extend_from_slice(&np);
            }
        }
        return Ok(Some(c));
    }
    if spec.netrc || spec.netrc_optional {
        if let Some((u, p)) = load_netrc_credentials(
            sys,
            spec.netrc_file.as_deref(),
            &url.host,
            None,
            spec.netrc && !spec.netrc_optional,
        )? {
            validate_netrc_creds(url, &u, &p)?;
            let mut c = u;
            c.push(b':');
            c.extend_from_slice(&p);
            return Ok(Some(c));
        }
    }
    Ok(None)
}

fn select_socks_proxy<'a>(
    sys: &dyn Sys,
    spec: &'a TransferSpec,
    target: &ParsedUrl,
) -> Option<(SocksKind, Vec<u8>)> {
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
    if let Some((k, p)) = &spec.socks_proxy {
        if !p.is_empty() {
            return Some((*k, p.clone()));
        }
    }
    if let Some(p) = &spec.proxy {
        if let Some(kind) = is_socks_proxy_url(p) {
            return Some((kind, p.clone()));
        }
    }
    let env_proxy = if target.scheme == b"https" {
        sys.env_var(b"https_proxy").or_else(|| sys.env_var(b"HTTPS_PROXY"))
    } else if target.scheme == b"ftp" {
        sys.env_var(b"ftp_proxy").or_else(|| sys.env_var(b"FTP_PROXY"))
    } else {
        sys.env_var(b"http_proxy").or_else(|| sys.env_var(b"HTTP_PROXY"))
    }
    .or_else(|| sys.env_var(b"all_proxy"))
    .or_else(|| sys.env_var(b"ALL_PROXY"));
    if let Some(p) = env_proxy.filter(|p| !p.is_empty()) {
        if let Some(kind) = is_socks_proxy_url(&p) {
            return Some((kind, p));
        }
    }
    None
}

fn parse_proxy_url_with_default_port(raw: &[u8], default_port: u16) -> Result<ParsedUrl, i32> {
    let mut url = parse_url(raw, Some(b"http"), true, false).map_err(|_| CURLE_COULDNT_RESOLVE_PROXY)?;
    if !url.port_explicit {
        let after_scheme = raw
            .windows(3)
            .position(|w| w == b"://")
            .map(|p| &raw[p + 3..])
            .unwrap_or(raw);
        if after_scheme.contains(&b':') && !after_scheme.starts_with(b"[") {
            // port was explicit or host:port
        } else if !raw.windows(3).any(|w| w == b"://") || default_port != 80 {
            url.port = default_port;
        }
    }
    Ok(url)
}

fn connect_raw_transport<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    spec: &TransferSpec,
    url: &ParsedUrl,
    is_https: bool,
    res: &mut TransferResult,
    connect_headers_dump: &mut Vec<u8>,
) -> Result<(ConnKey, Transport<'a, 's>, Vec<u8>, u16, bool, bool, Option<ParsedUrl>), i32> {
    let io_timeout = effective_io_timeout_ms(spec);
    let t0 = now_us(*sys_cell.borrow());

    // SOCKS proxy path (direct TCP or --unix-socket SOCKS5)
    let socks_opt = {
        let s = sys_cell.borrow();
        select_socks_proxy(*s, spec, url)
    };
    if let Some((skind, sraw)) = socks_opt {
        let sdefault_port = 1080u16;
        let uds_from_socks = sraw
            .windows(3)
            .position(|w| w == b"://")
            .map(|p| &sraw[p + 3..])
            .unwrap_or(sraw.as_slice())
            .strip_prefix(b"localhost/")
            .map(|sub| {
                let mut p = vec![b'/'];
                p.extend_from_slice(sub);
                p
            });
        let (purl, socks_uds_path) = if let Some(uds_path) = spec.unix_socket.as_ref().or(uds_from_socks.as_ref()) {
            let mut u = ParsedUrl {
                scheme: b"socks5".to_vec(),
                username: None,
                password: None,
                auth_param: None,
                host: uds_path.clone(),
                is_ipv6: false,
                port: 0,
                port_explicit: false,
                path: b"/".to_vec(),
                query: None,
                fragment: None,
                ftp_type: None,
                ftp_type_raw: None,
                tftp_mode: None,
            };
            if let Some(up) = &spec.proxy_user {
                if let Some(c) = up.iter().position(|&b| b == b':') {
                    u.username = Some(up[..c].to_vec());
                    u.password = Some(up[c + 1..].to_vec());
                } else {
                    u.username = Some(up.clone());
                }
            }
            (u, Some(uds_path.clone()))
        } else {
            let stripped = sraw
                .windows(3)
                .position(|w| w == b"://")
                .map(|p| &sraw[p + 3..])
                .unwrap_or(&sraw);
            let mut dummy = b"http://".to_vec();
            dummy.extend_from_slice(stripped);
            (parse_proxy_url_with_default_port(&dummy, sdefault_port)?, None)
        };
        let (target_host, target_port) =
            apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
        if matches!(skind, SocksKind::Socks5Hostname)
            && target_host.len() > 255
            && parse_ipv4(&target_host).is_none()
            && parse_ipv6(&target_host).is_none()
        {
            res.errormsg =
                b"SOCKS5: the destination hostname is too long to be resolved remotely by the proxy."
                    .to_vec();
            return Err(CURLE_PROXY);
        }
        let fd = if let Some(unix_path) = socks_uds_path.as_deref() {
            connect_unix(*sys_cell.borrow_mut(), unix_path, io_timeout)?
        } else {
            let addrs = resolve_host(*sys_cell.borrow_mut(), spec, &purl.host, purl.port)
                .map_err(|_| CURLE_COULDNT_RESOLVE_PROXY)?;
            let (fd, _) = connect_tcp_addrs_spec(
                *sys_cell.borrow_mut(),
                Some(spec),
                &addrs,
                purl.port,
                spec.connect_timeout_ms,
                io_timeout,
            )?;
            fd
        };
        let target_ip = match skind {
            SocksKind::Socks4a | SocksKind::Socks5Hostname => None,
            SocksKind::Socks4 | SocksKind::Socks5 => {
                resolve_host(*sys_cell.borrow_mut(), spec, &target_host, target_port)
                    .ok()
                    .and_then(|v| v.first().copied())
            }
        };
        let pcred = spec.proxy_user.as_deref().map(|up| {
            if let Some(c) = up.iter().position(|&b| b == b':') {
                (&up[..c], &up[c + 1..])
            } else {
                (up, b"".as_slice())
            }
        });
        let (su, sp) = if let Some((u, p)) = pcred {
            (Some(u), Some(p))
        } else if let Some(u) = &purl.username {
            (Some(u.as_slice()), purl.password.as_deref())
        } else {
            (None, None)
        };
        let sock_io = SocketIo::new(sys_cell, fd);
        let mut transport = Transport::Plain(sock_io);
        {
            let mut adapter = TransportProtoAdapter {
                transport: &mut transport,
                sys_cell,
                spec,
            };
            socks_handshake(
                &mut adapter,
                skind,
                &target_host,
                target_port,
                target_ip,
                su,
                sp,
            )?;
        }
        let offer_http_alpn = matches!(url.scheme.as_slice(), b"https" | b"wss");
        let Transport::Plain(sock_back) = transport else {
            unreachable!();
        };
        let final_t = if is_https {
            Transport::Tls(wrap_tls(sys_cell, sock_back, &url.host, spec, offer_http_alpn)?)
        } else {
            Transport::Plain(sock_back)
        };
        res.time_connect_us = now_us(*sys_cell.borrow()).saturating_sub(t0);
        res.num_connects += 1;
        res.local_ip = b"127.0.0.1".to_vec();
        let key = make_conn_key(
            spec,
            ascii_lower(&url.scheme),
            ascii_lower(&url.host),
            url.port,
            false,
            Vec::new(),
            Some(sraw),
            None,
        );
        return Ok((key, final_t, purl.host, purl.port, false, false, None));
    }

    let offer_http_alpn = matches!(url.scheme.as_slice(), b"https" | b"wss");
    let proxy_opt = {
        let s = sys_cell.borrow();
        select_proxy(*s, spec, url)
    };

    if let Some((proxy_raw, p10)) = proxy_opt {
        let purl = parse_proxy_url(&proxy_raw)?;
        let proxy_is_https = purl.scheme == b"https";
        let (thost, tport) = apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
        let need_tunnel = is_https
            || spec.proxy_tunnel
            || thost != url.host
            || tport != url.port;
        let conn_host = purl.host.clone();
        let conn_port = purl.port;
        let addrs = resolve_host(*sys_cell.borrow_mut(), spec, &conn_host, conn_port)
            .map_err(|_| CURLE_COULDNT_RESOLVE_PROXY)?;

        if !need_tunnel {
            let (fd, chosen_ip) = connect_tcp_addrs_spec(
                *sys_cell.borrow_mut(),
                Some(spec),
                &addrs,
                conn_port,
                spec.connect_timeout_ms,
                io_timeout,
            )?;
            res.time_connect_us = now_us(*sys_cell.borrow()).saturating_sub(t0);
            res.num_connects += 1;
            res.local_ip = b"127.0.0.1".to_vec();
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
            let mut transport = Transport::Plain(SocketIo::new(sys_cell, fd));
            if proxy_is_https {
                transport.upgrade_to_tls(sys_cell, &purl.host, spec, true, true)?;
            }
            let key = make_conn_key(
                spec,
                ascii_lower(&purl.scheme),
                ascii_lower(&purl.host),
                conn_port,
                true,
                Vec::new(),
                Some(proxy_raw),
                None,
            );
            return Ok((key, transport, ip_s, conn_port, true, p10, Some(purl)));
        }

        // HTTP CONNECT tunnel with optional 407 Digest/Basic negotiation
        let pcred_opt = spec.proxy_user.clone().or_else(|| {
            purl.username.as_ref().map(|u| {
                let mut c = u.clone();
                c.push(b':');
                if let Some(p) = &purl.password {
                    c.extend_from_slice(p);
                }
                c
            })
        });
        let mut connect_auth: Option<Vec<u8>> = if !spec.proxy_digest && !spec.proxy_anyauth {
            pcred_opt.as_ref().map(|c| {
                let mut v = b"Basic ".to_vec();
                v.extend_from_slice(&base64_encode(c));
                v
            })
        } else {
            None
        };
        let mut tried_basic = connect_auth.is_some();
        let mut tried_digest = false;
        let mut opt_conn: Option<(Transport<'a, 's>, Vec<u8>)> = None;

        for _attempt in 0..4 {
            let (mut proxy_io, ip_s) = if let Some(pair) = opt_conn.take() {
                pair
            } else {
                let (fd, chosen_ip) = connect_tcp_addrs_spec(
                    *sys_cell.borrow_mut(),
                    Some(spec),
                    &addrs,
                    conn_port,
                    spec.connect_timeout_ms,
                    io_timeout,
                )?;
                let ip_s = format_ip(chosen_ip);
                res.time_connect_us = now_us(*sys_cell.borrow()).saturating_sub(t0);
                res.num_connects += 1;
                res.local_ip = b"127.0.0.1".to_vec();
                let mut t = Transport::Plain(SocketIo::new(sys_cell, fd));
                if proxy_is_https {
                    t.upgrade_to_tls(sys_cell, &purl.host, spec, true, true)?;
                }
                (t, ip_s)
            };

            let (thost, tport) = apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
            let target_hp = if thost.contains(&b':') && !thost.starts_with(b"[") {
                [b"[", thost.as_slice(), b"]:", format!("{tport}").as_bytes()].concat()
            } else {
                [thost.as_slice(), b":", format!("{tport}").as_bytes()].concat()
            };
            let proxy_has_hdr = |needle: &[u8]| {
                spec.proxy_headers.iter().any(|ph| {
                    let k = ph
                        .split(|&b| b == b':' || b == b';')
                        .next()
                        .unwrap_or(b"");
                    trim_ascii(k).eq_ignore_ascii_case(needle)
                })
            };
            let cver = if p10 { b"HTTP/1.0" } else { b"HTTP/1.1" };
            let mut creq = Vec::new();
            creq.extend_from_slice(b"CONNECT ");
            creq.extend_from_slice(&target_hp);
            creq.push(b' ');
            creq.extend_from_slice(cver);
            creq.extend_from_slice(b"\r\n");
            if !proxy_has_hdr(b"host") {
                creq.extend_from_slice(b"Host: ");
                creq.extend_from_slice(&target_hp);
                creq.extend_from_slice(b"\r\n");
            }
            if let Some(auth) = &connect_auth {
                creq.extend_from_slice(b"Proxy-Authorization: ");
                creq.extend_from_slice(auth);
                creq.extend_from_slice(b"\r\n");
            }
            if !proxy_has_hdr(b"user-agent") {
                let ua = spec
                    .user_agent
                    .clone()
                    .unwrap_or_else(|| b"curl/8.23.0".to_vec());
                if !ua.is_empty() {
                    creq.extend_from_slice(b"User-Agent: ");
                    creq.extend_from_slice(&ua);
                    creq.extend_from_slice(b"\r\n");
                }
            }
            if !proxy_has_hdr(b"proxy-connection") {
                creq.extend_from_slice(b"Proxy-Connection: Keep-Alive\r\n");
            }
            for ph in &spec.proxy_headers {
                if let Some(colon) = ph.iter().position(|&b| b == b':') {
                    let hname = trim_ascii(&ph[..colon]);
                    let hval = ph[colon + 1..].strip_prefix(b" ").unwrap_or(&ph[colon + 1..]);
                    if !hname.is_empty() && !hval.is_empty() {
                        creq.extend_from_slice(hname);
                        creq.extend_from_slice(b": ");
                        creq.extend_from_slice(hval);
                        creq.extend_from_slice(b"\r\n");
                    }
                } else if !ph.ends_with(b";") && !trim_ascii(ph).is_empty() {
                    creq.extend_from_slice(ph);
                    creq.extend_from_slice(b"\r\n");
                }
            }
            creq.extend_from_slice(b"\r\n");

            proxy_io.write_all(&creq).map_err(|_| CURLE_SEND_ERROR)?;
            let mut cbuf = Vec::new();
            let mut tmp = [0u8; 4096];
            let hdr_end = loop {
                if let Some((end, _)) = find_header_end(&cbuf) {
                    break end;
                }
                if cbuf.len() > 65536 {
                    return Err(CURLE_WEIRD_SERVER_REPLY);
                }
                match proxy_io.read(&mut tmp) {
                    Ok(0) => {
                        return Err(if !cbuf.is_empty() && !cbuf.starts_with(b"HTTP/") {
                            CURLE_WEIRD_SERVER_REPLY
                        } else {
                            CURLE_RECV_ERROR
                        });
                    }
                    Ok(n) => cbuf.extend_from_slice(&tmp[..n]),
                    Err(e) => return Err(map_sock_err(e)),
                }
            };
            let (ccode, is_c10, chdrs) = parse_http_headers_detailed(&cbuf[..hdr_end]).map_err(|(e, _)| e)?;
            res.http_connect = ccode;
            res.size_header += hdr_end;
            if (200..300).contains(&ccode) && spec.verbose {
                for (hk, _) in &chdrs {
                    if hk == b"content-length" {
                        let m = format!("* Ignoring Content-Length in CONNECT {ccode:03} response\n");
                        emit_verbose(*sys_cell.borrow_mut(), spec, m.as_bytes());
                    } else if hk == b"transfer-encoding" {
                        let m = format!("* Ignoring Transfer-Encoding in CONNECT {ccode:03} response\n");
                        emit_verbose(*sys_cell.borrow_mut(), spec, m.as_bytes());
                    }
                }
            }
            if !spec.suppress_connect_headers {
                connect_headers_dump.extend_from_slice(&cbuf[..hdr_end]);
            }
            let c_close = header_has_token(&chdrs, b"connection", b"close")
                || header_has_token(&chdrs, b"proxy-connection", b"close")
                || (is_c10 && !header_has_token(&chdrs, b"proxy-connection", b"keep-alive"));

            // Drain CONNECT response body ONLY for non-2xx responses (407 retry)
            if !(200..300).contains(&ccode) {
                let is_c_chunked = header_get(&chdrs, b"transfer-encoding")
                    .map(|v| ascii_lower(v).windows(7).any(|w| w == b"chunked"))
                    .unwrap_or(false);
                let c_cl = if is_c_chunked {
                    None
                } else {
                    header_get(&chdrs, b"content-length").and_then(parse_u64_ascii)
                };
                let mut crem = cbuf[hdr_end..].to_vec();
                if is_c_chunked {
                    loop {
                        let (_, done_off) = decode_chunked_body(&crem)?;
                        if done_off.is_some() {
                            break;
                        }
                        match proxy_io.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => crem.extend_from_slice(&tmp[..n]),
                            Err(_) => break,
                        }
                    }
                } else if let Some(cl) = c_cl {
                    let target = cl as usize;
                    while crem.len() < target {
                        match proxy_io.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => crem.extend_from_slice(&tmp[..n]),
                        }
                    }
                }
            }

            if (200..300).contains(&ccode) {
                if spec.haproxy_protocol {
                    let is_v6 = ip_s.contains(&b':');
                    let (proto_tag, src_ip, dst_ip) = if let Some(cip) = &spec.haproxy_clientip {
                        let v6 = cip.contains(&b':');
                        (if v6 { "TCP6" } else { "TCP4" }, cip.as_slice(), ip_s.as_slice())
                    } else {
                        (
                            if is_v6 { "TCP6" } else { "TCP4" },
                            if is_v6 { b"::1".as_slice() } else { b"127.0.0.1".as_slice() },
                            ip_s.as_slice(),
                        )
                    };
                    let hline = format!(
                        "PROXY {} {} {} {} {}\r\n",
                        proto_tag,
                        StringLossy(src_ip),
                        StringLossy(dst_ip),
                        res.local_port,
                        conn_port
                    );
                    proxy_io.write_all(hline.as_bytes()).map_err(|_| CURLE_SEND_ERROR)?;
                }
                if is_https {
                    proxy_io.upgrade_to_tls(sys_cell, &url.host, spec, false, offer_http_alpn)?;
                }
                let key = make_conn_key(
                    spec,
                    ascii_lower(&url.scheme),
                    ascii_lower(&thost),
                    tport,
                    false,
                    Vec::new(),
                    Some(proxy_raw),
                    None,
                );
                return Ok((key, proxy_io, ip_s, conn_port, false, p10, Some(purl)));
            }

            if ccode == 407 {
                if let Some(pcred) = &pcred_opt {
                    let mut next_auth: Option<Vec<u8>> = None;
                    for (hk, hv) in &chdrs {
                        if hk == b"proxy-authenticate" {
                            if !tried_digest && (spec.proxy_digest || spec.proxy_anyauth) {
                                if let Some(ch) = parse_digest_challenge(hv) {
                                    let (u, p) = if let Some(c) = pcred.iter().position(|&b| b == b':') {
                                        (&pcred[..c], &pcred[c + 1..])
                                    } else {
                                        (pcred.as_slice(), b"".as_slice())
                                    };
                                    tried_digest = true;
                                    next_auth = Some(build_digest_header(
                                        &ch,
                                        b"CONNECT",
                                        &target_hp,
                                        u,
                                        p,
                                        1,
                                        b"0123456789abcdef",
                                    ));
                                    break;
                                }
                            }
                            if !tried_basic && (spec.proxy_anyauth || !spec.proxy_digest) {
                                if hv.len() >= 5 && hv[..5].eq_ignore_ascii_case(b"basic") {
                                    tried_basic = true;
                                    let mut v = b"Basic ".to_vec();
                                    v.extend_from_slice(&base64_encode(pcred));
                                    next_auth = Some(v);
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(na) = next_auth {
                        connect_auth = Some(na);
                        if !c_close {
                            opt_conn = Some((proxy_io, ip_s));
                        }
                        continue;
                    }
                }
            }
            res.errormsg = format!("CONNECT tunnel failed, response {ccode}").into_bytes();
            return Err(CURLE_COULDNT_CONNECT);
        }
        return Err(CURLE_COULDNT_CONNECT);
    }

    if let Some(unix_path) = &spec.unix_socket {
        let fd = connect_unix(*sys_cell.borrow_mut(), unix_path, io_timeout)?;
        res.time_connect_us = now_us(*sys_cell.borrow()).saturating_sub(t0);
        res.num_connects += 1;
        if spec.haproxy_protocol {
            sys_cell
                .borrow_mut()
                .write_fd(fd, b"PROXY UNKNOWN\r\n")
                .map_err(|_| CURLE_SEND_ERROR)?;
        }
        let sock_io = SocketIo::new(sys_cell, fd);
        let transport = if is_https {
            Transport::Tls(wrap_tls(sys_cell, sock_io, &url.host, spec, offer_http_alpn)?)
        } else {
            Transport::Plain(sock_io)
        };
        let key = make_conn_key(
            spec,
            ascii_lower(&url.scheme),
            ascii_lower(&url.host),
            url.port,
            false,
            unix_path.clone(),
            None,
            None,
        );
        return Ok((key, transport, unix_path.clone(), 0, false, false, None));
    }
    if let Some(abs_path) = &spec.abstract_unix_socket {
        let mut p = vec![0u8];
        p.extend_from_slice(abs_path);
        let fd = connect_unix(*sys_cell.borrow_mut(), &p, io_timeout)?;
        res.time_connect_us = now_us(*sys_cell.borrow()).saturating_sub(t0);
        res.num_connects += 1;
        if spec.haproxy_protocol {
            sys_cell
                .borrow_mut()
                .write_fd(fd, b"PROXY UNKNOWN\r\n")
                .map_err(|_| CURLE_SEND_ERROR)?;
        }
        let sock_io = SocketIo::new(sys_cell, fd);
        let transport = if is_https {
            Transport::Tls(wrap_tls(sys_cell, sock_io, &url.host, spec, offer_http_alpn)?)
        } else {
            Transport::Plain(sock_io)
        };
        let key = make_conn_key(
            spec,
            ascii_lower(&url.scheme),
            ascii_lower(&url.host),
            url.port,
            false,
            abs_path.clone(),
            None,
            None,
        );
        return Ok((key, transport, abs_path.clone(), 0, false, false, None));
    }

    let (conn_host, conn_port) = apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
    if is_onion_host(&conn_host) {
        res.errormsg = b"Not resolving .onion address (RFC 7686)".to_vec();
        return Err(CURLE_COULDNT_RESOLVE_HOST);
    }
    let addrs = resolve_host(*sys_cell.borrow_mut(), spec, &conn_host, conn_port)?;
    let (fd, chosen_ip) = connect_tcp_addrs_spec(
        *sys_cell.borrow_mut(),
        Some(spec),
        &addrs,
        conn_port,
        spec.connect_timeout_ms,
        io_timeout,
    )?;
    res.time_connect_us = now_us(*sys_cell.borrow()).saturating_sub(t0);
    res.num_connects += 1;
    let is_v6_peer = matches!(chosen_ip, IpAddr::V6(_));
    let def_local_ip = if is_v6_peer {
        b"::1".as_slice()
    } else {
        b"127.0.0.1".as_slice()
    };
    res.local_ip = def_local_ip.to_vec();
    res.local_port = 49152;
    let ip_s = format_ip(chosen_ip);
    res.remote_ip = ip_s.clone();
    res.remote_port = conn_port;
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
    if spec.haproxy_protocol {
        let (proto_tag, src_ip, dst_ip) = if let Some(cip) = &spec.haproxy_clientip {
            let v6 = cip.contains(&b':');
            (if v6 { "TCP6" } else { "TCP4" }, cip.as_slice(), cip.as_slice())
        } else {
            (
                if is_v6_peer { "TCP6" } else { "TCP4" },
                def_local_ip,
                ip_s.as_slice(),
            )
        };
        let hline = format!(
            "PROXY {} {} {} {} {}\r\n",
            proto_tag,
            StringLossy(src_ip),
            StringLossy(dst_ip),
            res.local_port,
            conn_port
        );
        sys_cell
            .borrow_mut()
            .write_fd(fd, hline.as_bytes())
            .map_err(|_| CURLE_SEND_ERROR)?;
    }
    let sock_io = SocketIo::new(sys_cell, fd);
    let transport = if is_https {
        Transport::Tls(wrap_tls(sys_cell, sock_io, &url.host, spec, offer_http_alpn)?)
    } else {
        Transport::Plain(sock_io)
    };
    let key = make_conn_key(
        spec,
        ascii_lower(&url.scheme),
        ascii_lower(&conn_host),
        conn_port,
        false,
        Vec::new(),
        None,
        None,
    );
    Ok((key, transport, ip_s, conn_port, false, false, None))
}

fn desired_conn_key_with_auth(
    sys: &dyn Sys,
    spec: &TransferSpec,
    url: &ParsedUrl,
    auth_identity: Option<Vec<u8>>,
) -> Option<ConnKey> {
    if spec.socks_proxy.is_some() {
        return None;
    }
    if let Some(unix_path) = &spec.unix_socket {
        return Some(make_conn_key(
            spec,
            ascii_lower(&url.scheme),
            ascii_lower(&url.host),
            url.port,
            false,
            unix_path.clone(),
            None,
            auth_identity,
        ));
    }
    if let Some(abs_path) = &spec.abstract_unix_socket {
        return Some(make_conn_key(
            spec,
            ascii_lower(&url.scheme),
            ascii_lower(&url.host),
            url.port,
            false,
            abs_path.clone(),
            None,
            auth_identity,
        ));
    }
    let (ch, cp) = apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
    if let Some((proxy_raw, _)) = select_proxy(sys, spec, url) {
        if let Ok(purl) = parse_proxy_url(&proxy_raw) {
            let need_tunnel = url.scheme == b"https"
                || spec.proxy_tunnel
                || ch != url.host
                || cp != url.port;
            if !need_tunnel {
                return Some(make_conn_key(
                    spec,
                    ascii_lower(&purl.scheme),
                    ascii_lower(&purl.host),
                    purl.port,
                    true,
                    Vec::new(),
                    Some(proxy_raw),
                    auth_identity,
                ));
            }
            return Some(make_conn_key(
                spec,
                ascii_lower(&url.scheme),
                ascii_lower(&ch),
                cp,
                false,
                Vec::new(),
                Some(proxy_raw),
                auth_identity,
            ));
        }
        return None;
    }
    Some(make_conn_key(
        spec,
        ascii_lower(&url.scheme),
        ascii_lower(&ch),
        cp,
        false,
        Vec::new(),
        None,
        auth_identity,
    ))
}

fn desired_conn_key(sys: &dyn Sys, spec: &TransferSpec, url: &ParsedUrl) -> Option<ConnKey> {
    desired_conn_key_with_auth(sys, spec, url, None)
}

fn encode_put_filename(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    for &b in name {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

fn cookie_host_for_request<'a>(url_host: &'a [u8], user_headers: &'a [(Vec<u8>, Option<Vec<u8>>)]) -> &'a [u8] {
    for (k, vopt) in user_headers {
        if trim_ascii(k).eq_ignore_ascii_case(b"host") {
            if let Some(v) = vopt {
                let hv = trim_ascii(v);
                if !hv.is_empty() {
                    if hv.starts_with(b"[") {
                        if let Some(end) = hv.iter().position(|&b| b == b']') {
                            return &hv[1..end];
                        }
                    } else if let Some(col) = hv.iter().position(|&b| b == b':') {
                        return &hv[..col];
                    } else {
                        return hv;
                    }
                }
            }
        }
    }
    url_host
}

enum HttpTransferOut {
    Done(Vec<u8>, Vec<u8>, Option<Vec<u8>>, ParsedUrl),
    CrossProtoRedirect(ParsedUrl, Vec<u8>),
}

fn http_transfer<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    spec: &TransferSpec,
    initial_url: ParsedUrl,
    resolved_continue_at: Option<u64>,
    res: &mut TransferResult,
    cookies: &mut CookieStore,
    conn_pool: &mut Vec<ActiveConn<'a, 's>>,
) -> Result<HttpTransferOut, i32> {
    let mut url = initial_url;
    let initial_host = url.host.clone();
    let initial_port = url.port;
    let mut redirects: u32 = 0;

    let has_data = !spec.data_items.is_empty();
    let has_form = !spec.form_items.is_empty();
    let has_upload = spec.upload_file.is_some();

    if (has_upload || has_data || has_form)
        && (resolved_continue_at.is_some() || spec.continue_auto)
    {
        res.errormsg = b"HTTP upload cannot be resumed".to_vec();
        return Err(CURLE_BAD_FUNCTION_ARGUMENT);
    }

    let upload_from_stdin = matches!(spec.upload_file.as_deref(), Some(b"-") | Some(b"."));

    if let Some(up_path) = &spec.upload_file {
        if url.path.ends_with(b"/") && !upload_from_stdin && url.query.is_none() {
            let base = up_path.rsplit(|&b| b == b'/' || b == b'\\').next().unwrap_or(up_path);
            if !base.is_empty() {
                url.path.extend_from_slice(&encode_put_filename(base));
            }
        }
    }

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
    let mut form_boundary: Option<Vec<u8>> = None;
    let mut json_accept = false;
    let mut user_headers = expand_user_headers(*sys_cell.borrow_mut(), &spec.headers)?;

    if upload_from_stdin
        && spec.http10
        && !user_headers
            .iter()
            .any(|(k, _)| trim_ascii(k).eq_ignore_ascii_case(b"content-length"))
    {
        return Err(CURLE_UPLOAD_FAILED);
    }

    if spec.get_mode && has_data {
        let mut q_items = Vec::new();
        for item in &spec.data_items {
            q_items.push(read_data_spec_bytes(*sys_cell.borrow_mut(), item)?);
        }
        append_url_query_params(&mut url, &q_items);
    } else if has_form {
        let user_ct_opt = user_headers
            .iter()
            .rev()
            .find(|(k, _)| trim_ascii(k).eq_ignore_ascii_case(b"content-type"))
            .and_then(|(_, v)| v.as_deref());
        let custom_disp: &[u8] = if let Some(uct) = user_ct_opt {
            if ascii_lower(trim_ascii(uct)).starts_with(b"multipart/form-data") {
                b"form-data"
            } else {
                b"attachment"
            }
        } else {
            b"form-data"
        };
        let (boundary, mbody) = build_multipart_body(
            *sys_cell.borrow_mut(),
            &spec.form_items,
            custom_disp,
            spec.form_escape,
        )?;
        let mut ct = b"multipart/form-data; boundary=".to_vec();
        ct.extend_from_slice(&boundary);
        form_boundary = Some(boundary);
        default_content_type = Some(ct);
        body_bytes = mbody;
    } else if has_data {
        let mut first = true;
        let mut is_json = false;
        for item in &spec.data_items {
            let chunk = read_data_spec_bytes(*sys_cell.borrow_mut(), item)?;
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
            if !user_headers
                .iter()
                .any(|(k, _)| trim_ascii(k).eq_ignore_ascii_case(b"content-type"))
            {
                user_headers.push((b"Content-Type".to_vec(), Some(b"application/json".to_vec())));
            }
            if !user_headers
                .iter()
                .any(|(k, _)| trim_ascii(k).eq_ignore_ascii_case(b"accept"))
            {
                user_headers.push((b"Accept".to_vec(), Some(b"application/json".to_vec())));
            }
        } else {
            default_content_type = Some(b"application/x-www-form-urlencoded".to_vec());
        }
    } else if let Some(up_path) = &spec.upload_file {
        let actual_path = if up_path == b"." { b"-".as_slice() } else { up_path.as_slice() };
        body_bytes = read_input_or_stdin(actual_path, *sys_cell.borrow_mut())
            .map_err(|_| CURLE_READ_ERROR)?;
    }

    if !spec.url_queries.is_empty() {
        let mut enc_queries = Vec::with_capacity(spec.url_queries.len());
        for raw_q in &spec.url_queries {
            if let Some(lit) = raw_q.strip_prefix(b"+") {
                enc_queries.push(lit.to_vec());
            } else {
                let item = DataItem {
                    kind: DataKind::UrlEncode,
                    val: raw_q.clone(),
                };
                enc_queries.push(read_data_spec_bytes(*sys_cell.borrow_mut(), &item)?);
            }
        }
        append_url_query_params(&mut url, &enc_queries);
    }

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

    let etag_compare_val: Option<Vec<u8>> = spec.etag_compare.as_ref().map(|ep| {
        sys_cell
            .borrow()
            .read_file(ep)
            .ok()
            .map(|b| trim_ascii(&b).to_vec())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| b"\"\"".to_vec())
    });
    if let Some(etag_path) = &spec.etag_save {
        if etag_path != b"-" && sys_cell.borrow().read_file(etag_path).is_err() {
            write_file_trunc(*sys_cell.borrow_mut(), etag_path, b"", spec.create_dirs)
                .map_err(|_| CURLE_READ_ERROR)?;
        }
    }
    let initial_cred_opt = resolve_user_creds(*sys_cell.borrow(), spec, &url)?;
    let mut origin_auth_override: Option<Vec<u8>> = None;
    let mut proxy_auth_override: Option<Vec<u8>> = None;
    let mut auth_retries = 0u8;
    let mut skip_expect_once = false;
    let mut peer_http_10 = spec.http10;
    let mut all_raw_headers: Vec<u8> = Vec::new();
    let mut total_num_headers: usize = 0;

    loop {
        if redirects > 0 {
            if !is_allowed_redirect_scheme(
                &url.scheme,
                spec.proto_spec.as_deref(),
                spec.proto_redir_spec.as_deref(),
            ) {
                res.partial_headers = all_raw_headers;
                return Err(CURLE_UNSUPPORTED_PROTOCOL);
            }
            if !matches!(url.scheme.as_slice(), b"http" | b"https") {
                return Ok(HttpTransferOut::CrossProtoRedirect(url, all_raw_headers));
            }
        } else if !protocol_allowed(&url.scheme, spec.proto_spec.as_deref()) {
            return Err(CURLE_UNSUPPORTED_PROTOCOL);
        }

        let is_https = url.scheme == b"https";
        let is_head_req = method.eq_ignore_ascii_case(b"HEAD");
        let same_origin = url.host.eq_ignore_ascii_case(&initial_host) && url.port == initial_port;
        let send_secrets = redirects == 0 || same_origin || spec.location_trusted;

        let desired_key = if spec.no_keepalive {
            None
        } else {
            desired_conn_key(*sys_cell.borrow(), spec, &url)
        };
        let matched_conn = desired_key
            .as_ref()
            .and_then(|dk| take_matching_conn(conn_pool, dk, false, None));

        let mut connect_headers_dump: Vec<u8> = Vec::new();
        let (conn_key, mut transport, peer_ip_str, peer_port, conn_local_ip, conn_local_port, used_plain_http_proxy, proxy_http10, proxy_url_opt, was_reused) =
            if let Some(ac) = matched_conn {
                if ac.peer_http_10 {
                    peer_http_10 = true;
                }
                let proxy_raw_opt = select_proxy(*sys_cell.borrow(), spec, &url);
                let (p10, pu) = match proxy_raw_opt {
                    Some((raw, fl)) if ac.key.via_plain_proxy => (fl, parse_proxy_url(&raw).ok()),
                    _ => (false, None),
                };
                let via_plain_proxy = ac.key.via_plain_proxy;
                (ac.key, ac.transport, ac.peer_ip, ac.peer_port, ac.local_ip, ac.local_port, via_plain_proxy, p10, pu, true)
            } else {
                let (k, t, ip_s, port, plain_px, p10, pu) = match connect_raw_transport(
                    sys_cell,
                    spec,
                    &url,
                    is_https,
                    res,
                    &mut connect_headers_dump,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        res.partial_headers = all_raw_headers;
                        res.partial_headers.extend_from_slice(&connect_headers_dump);
                        return Err(e);
                    }
                };
                (k, t, ip_s, port, res.local_ip.clone(), res.local_port, plain_px, p10, pu, false)
            };

        if upload_from_stdin
            && peer_http_10
            && !user_headers
                .iter()
                .any(|(k, _)| trim_ascii(k).eq_ignore_ascii_case(b"content-length"))
        {
            transport.close_cleanly();
            res.partial_headers = all_raw_headers;
            return Err(CURLE_UPLOAD_FAILED);
        }

        res.remote_ip = peer_ip_str.clone();
        res.remote_port = peer_port;
        res.local_ip = conn_local_ip.clone();
        res.local_port = conn_local_port;
        res.scheme = url.scheme.clone();
        res.url_effective = url.effective_url();

        let origin_cred_opt = if redirects == 0 {
            initial_cred_opt.clone()
        } else if send_secrets {
            resolve_user_creds(*sys_cell.borrow(), spec, &url)?
        } else if spec.netrc || spec.netrc_optional {
            if let Some((u, p)) = load_netrc_credentials(
                *sys_cell.borrow(),
                spec.netrc_file.as_deref(),
                &url.host,
                url.username.as_deref(),
                spec.netrc && !spec.netrc_optional,
            )? {
                let mut c = u;
                c.push(b':');
                c.extend_from_slice(&p);
                Some(c)
            } else {
                None
            }
        } else {
            None
        };

        let target_uri = if let Some(rt) = &spec.request_target {
            rt.clone()
        } else if used_plain_http_proxy {
            if url.scheme == b"ftp" {
                let mut uri = b"ftp://".to_vec();
                if let Some(cred) = &origin_cred_opt {
                    uri.extend_from_slice(cred);
                    uri.push(b'@');
                } else if let Some(u) = &url.username {
                    uri.extend_from_slice(u);
                    if let Some(p) = &url.password {
                        uri.push(b':');
                        uri.extend_from_slice(p);
                    }
                    uri.push(b'@');
                }
                uri.extend_from_slice(&url.host_header());
                uri.extend_from_slice(&url.request_uri());
                if let Some(ft) = url.ftp_type_raw.or(url.ftp_type) {
                    uri.extend_from_slice(b";type=");
                    uri.push(ft);
                }
                uri
            } else {
                url.effective_url()
            }
        } else {
            url.request_uri()
        };

        let http_ver = if spec.http10 || peer_http_10 || (used_plain_http_proxy && proxy_http10) {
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
        let host_hdr_val = if used_plain_http_proxy && url.scheme == b"ftp" && !url.port_explicit {
            let mut h = url.host_header();
            h.extend_from_slice(b":21");
            h
        } else {
            url.host_header()
        };
        req_headers.push((b"Host".to_vec(), host_hdr_val));

        if used_plain_http_proxy {
            if let Some(auth_val) = &proxy_auth_override {
                req_headers.push((b"Proxy-Authorization".to_vec(), auth_val.clone()));
            } else if !spec.proxy_digest && !spec.proxy_anyauth {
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
        }

        let ftp_over_proxy = used_plain_http_proxy && url.scheme == b"ftp";
        let send_origin_auth = send_secrets || spec.netrc || spec.netrc_optional;
        if let Some(auth_val) = &origin_auth_override {
            if send_secrets {
                req_headers.push((b"Authorization".to_vec(), auth_val.clone()));
            }
        } else if let Some(bearer) = &spec.oauth2_bearer {
            if send_secrets {
                let mut v = b"Bearer ".to_vec();
                v.extend_from_slice(bearer);
                req_headers.push((b"Authorization".to_vec(), v));
            }
        } else if ftp_over_proxy {
            let ftp_cred_opt = spec.user_pass.clone().or_else(|| {
                url.username.as_ref().map(|u| {
                    let mut c = u.clone();
                    c.push(b':');
                    if let Some(p) = &url.password {
                        c.extend_from_slice(p);
                    }
                    c
                })
            });
            if let Some(cred) = ftp_cred_opt {
                let mut v = b"Basic ".to_vec();
                v.extend_from_slice(&base64_encode(&cred));
                req_headers.push((b"Authorization".to_vec(), v));
            }
        } else if send_origin_auth && !spec.digest && !spec.anyauth && !spec.explicit_no_basic {
            if let Some(cred) = &origin_cred_opt {
                let mut v = b"Basic ".to_vec();
                v.extend_from_slice(&base64_encode(cred));
                req_headers.push((b"Authorization".to_vec(), v));
            }
        }

        if let Some(rr) = &spec.raw_range {
            if !rr.is_empty()
                && rr
                    .iter()
                    .all(|&b| b.is_ascii_digit() || matches!(b, b'-' | b',' | b' '))
            {
                let mut rv = b"bytes=".to_vec();
                rv.extend_from_slice(rr);
                req_headers.push((b"Range".to_vec(), rv));
            }
        } else if let Some(r) = spec.range {
            let rv = match r {
                ByteRange::FromTo(s, Some(e)) => format!("bytes={s}-{e}").into_bytes(),
                ByteRange::FromTo(s, None) => format!("bytes={s}-").into_bytes(),
                ByteRange::Suffix(n) => format!("bytes=-{n}").into_bytes(),
            };
            req_headers.push((b"Range".to_vec(), rv));
        } else if let Some(off) = resolved_continue_at.filter(|&o| o > 0) {
            req_headers.push((b"Range".to_vec(), format!("bytes={off}-").into_bytes()));
        }

        let ua_val = spec
            .user_agent
            .clone()
            .unwrap_or_else(|| b"curl/8.23.0".to_vec());
        if !ua_val.is_empty() {
            req_headers.push((b"User-Agent".to_vec(), ua_val));
        }
        if !json_accept {
            req_headers.push((b"Accept".to_vec(), b"*/*".to_vec()));
        }
        if used_plain_http_proxy {
            req_headers.push((b"Proxy-Connection".to_vec(), b"Keep-Alive".to_vec()));
        }
        if let Some(ref_val) = &active_referer {
            if !ref_val.is_empty() {
                req_headers.push((b"Referer".to_vec(), ref_val.clone()));
            }
        } else if let Some(ar) = &auto_referer {
            req_headers.push((b"Referer".to_vec(), ar.clone()));
        }
        let cookie_host = cookie_host_for_request(&url.host, &user_headers);
        if send_secrets && cookies.active {
            let now_sec = sys_cell.borrow().clock_realtime_sec().unwrap_or(0);
            if let Some(cookie_hdr) =
                cookies.build_cookie_header(cookie_host, &url.path, is_https, now_sec)
            {
                req_headers.push((b"Cookie".to_vec(), cookie_hdr));
            }
        }
        if let Some(et) = &etag_compare_val {
            req_headers.push((b"If-None-Match".to_vec(), et.clone()));
        }
        let mut if_mod_since_ts: Option<i64> = None;
        let mut if_unmod_since_ts: Option<i64> = None;
        if let Some(tc_raw) = &spec.time_cond_raw {
            let (is_unmod, rest) = if let Some(r) = tc_raw.strip_prefix(b"-") {
                (true, r)
            } else {
                (false, tc_raw.as_slice())
            };
            if let Some(ts) = parse_http_date_secs(rest) {
                let hname = if is_unmod {
                    if_unmod_since_ts = Some(ts);
                    b"If-Unmodified-Since".as_slice()
                } else {
                    if_mod_since_ts = Some(ts);
                    b"If-Modified-Since".as_slice()
                };
                req_headers.push((hname.to_vec(), format_http_date(ts)));
            }
        }
        if spec.tr_encoding {
            req_headers.push((b"TE".to_vec(), b"gzip".to_vec()));
        }
        if spec.compressed {
            req_headers.push((b"Accept-Encoding".to_vec(), b"deflate, gzip".to_vec()));
        }

        let has_post_body = !body_bytes.is_empty()
            || method.eq_ignore_ascii_case(b"POST")
            || method.eq_ignore_ascii_case(b"PUT");

        let mut user_suppressed_te = false;
        let mut user_suppressed_expect = false;
        let mut user_set_expect = false;
        let allow_user_host = redirects == 0 || same_origin;
        for (uname, uval_opt) in &user_headers {
            let tname = trim_ascii(uname);
            if tname.eq_ignore_ascii_case(b"host") && !allow_user_host {
                continue;
            }
            if (tname.eq_ignore_ascii_case(b"authorization") || tname.eq_ignore_ascii_case(b"cookie"))
                && !send_secrets
            {
                continue;
            }
            if tname.eq_ignore_ascii_case(b"transfer-encoding") && uval_opt.is_none() {
                user_suppressed_te = true;
            }
            if tname.eq_ignore_ascii_case(b"expect") {
                if uval_opt.is_none() {
                    user_suppressed_expect = true;
                } else {
                    user_set_expect = true;
                }
            }
            if !tname.eq_ignore_ascii_case(b"host") || uval_opt.is_none() {
                req_headers.retain(|(k, _)| !trim_ascii(k).eq_ignore_ascii_case(tname));
            }
        }

        let mut user_set_cl = false;
        let mut user_set_ct = false;
        let mut user_set_chunked = false;
        let mut host_set_by_user = false;
        let mut deferred_form_ct: Option<(Vec<u8>, Vec<u8>)> = None;
        let mut deferred_conn_hdrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if upload_from_stdin && has_post_body && !user_suppressed_te {
            let has_user_te = user_headers
                .iter()
                .any(|(k, _)| trim_ascii(k).eq_ignore_ascii_case(b"transfer-encoding"));
            if !has_user_te {
                req_headers.push((b"Transfer-Encoding".to_vec(), b"chunked".to_vec()));
                user_set_chunked = true;
            }
        }
        for (uname, uval_opt) in &user_headers {
            let tname = trim_ascii(uname);
            if tname.eq_ignore_ascii_case(b"host") && !allow_user_host {
                continue;
            }
            if (tname.eq_ignore_ascii_case(b"authorization") || tname.eq_ignore_ascii_case(b"cookie"))
                && !send_secrets
            {
                continue;
            }
            if tname.eq_ignore_ascii_case(b"content-length") {
                user_set_cl = true;
            } else if tname.eq_ignore_ascii_case(b"content-type") {
                user_set_ct = true;
            }
            if let Some(uval) = uval_opt {
                if tname.eq_ignore_ascii_case(b"host") {
                    if !host_set_by_user {
                        host_set_by_user = true;
                        if let Some((_, slot_v)) = req_headers.iter_mut().find(|(k, _)| trim_ascii(k).eq_ignore_ascii_case(b"host")) {
                            *slot_v = uval.clone();
                        }
                    }
                    continue;
                }
                if tname.eq_ignore_ascii_case(b"connection") {
                    deferred_conn_hdrs.push((uname.clone(), uval.clone()));
                    continue;
                }
                if tname.eq_ignore_ascii_case(b"transfer-encoding")
                    && ascii_lower(uval).windows(7).any(|w| w == b"chunked")
                {
                    user_set_chunked = true;
                }
                if tname.eq_ignore_ascii_case(b"content-type") {
                    if let Some(bnd) = &form_boundary {
                        let low = ascii_lower(uval);
                        let hdr_val = if !low.windows(9).any(|w| w == b"boundary=") {
                            let mut patched = uval.clone();
                            patched.extend_from_slice(b"; boundary=");
                            patched.extend_from_slice(bnd);
                            patched
                        } else {
                            uval.clone()
                        };
                        deferred_form_ct = Some((b"Content-Type".to_vec(), hdr_val));
                        continue;
                    }
                }
                req_headers.push((uname.clone(), uval.clone()));
            }
        }
        if spec.tr_encoding {
            if let Some((_, conn_v)) = deferred_conn_hdrs.first_mut() {
                if conn_v.is_empty() {
                    *conn_v = b"TE".to_vec();
                } else {
                    conn_v.extend_from_slice(b", TE");
                }
            } else {
                deferred_conn_hdrs.push((b"Connection".to_vec(), b"TE".to_vec()));
            }
        }
        req_headers.extend(deferred_conn_hdrs);

        let mut sent_expect = false;
        if has_post_body {
            if !user_set_chunked && !user_set_cl {
                req_headers.push((
                    b"Content-Length".to_vec(),
                    format!("{}", body_bytes.len()).into_bytes(),
                ));
            }
            if let Some((ct_k, ct_v)) = deferred_form_ct.take() {
                req_headers.push((ct_k, ct_v));
            } else if !user_set_ct && !json_accept {
                if let Some(ct) = &default_content_type {
                    req_headers.push((b"Content-Type".to_vec(), ct.clone()));
                }
            }
            let want_expect = upload_from_stdin || body_bytes.len() > 1_048_576;
            if want_expect && !spec.http10 && !user_suppressed_expect && !user_set_expect && !skip_expect_once {
                req_headers.push((b"Expect".to_vec(), b"100-continue".to_vec()));
                sent_expect = true;
            }
        }
        skip_expect_once = false;

        for (k, v) in &req_headers {
            req_buf.extend_from_slice(k);
            if v.is_empty() {
                req_buf.extend_from_slice(b":\r\n");
            } else {
                req_buf.extend_from_slice(b": ");
                req_buf.extend_from_slice(v);
                req_buf.extend_from_slice(b"\r\n");
            }
        }
        req_buf.extend_from_slice(b"\r\n");
        if req_buf.len() > 1024 * 1024 {
            transport.close_cleanly();
            res.errormsg = b"HTTP request too large".to_vec();
            return Err(CURLE_TOO_LARGE);
        }
        res.size_request += req_buf.len();

        let wire_body: Vec<u8> = if has_post_body && user_set_chunked {
            let mut ch = Vec::new();
            if !body_bytes.is_empty() {
                ch.extend_from_slice(format!("{:x}\r\n", body_bytes.len()).as_bytes());
                ch.extend_from_slice(&body_bytes);
                ch.extend_from_slice(b"\r\n");
            }
            ch.extend_from_slice(b"0\r\n\r\n");
            ch
        } else if !body_bytes.is_empty() {
            body_bytes.clone()
        } else {
            Vec::new()
        };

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

        let has_proxy_cred = used_plain_http_proxy
            && (spec.proxy_user.is_some()
                || proxy_url_opt.as_ref().and_then(|u| u.username.as_ref()).is_some());
        let try_auth = auth_retries < 2
            && ((origin_cred_opt.is_some() && (spec.digest || spec.anyauth))
                || (has_proxy_cred && (spec.proxy_digest || spec.proxy_anyauth)));
        let follow_redir = (spec.location || spec.follow) && !is_head_req;

        let mut initial_resp_buf = Vec::new();
        let write_ok = if transport.write_all(&req_buf).is_err() {
            false
        } else if wire_body.is_empty() {
            true
        } else if (sent_expect || user_set_expect) && !spec.http10 {
            let wait_ms = spec.expect100_timeout_ms.min(1000) as i32;
            let mut send_body_now = true;
            if wait_ms > 0 && transport.poll_readable(wait_ms) {
                let mut pre = [0u8; 4096];
                match transport.read(&mut pre) {
                    Ok(0) => {
                        send_body_now = false;
                    }
                    Ok(n) => {
                        initial_resp_buf.extend_from_slice(&pre[..n]);
                        let is_100 = initial_resp_buf.starts_with(b"HTTP/1.1 100")
                            || initial_resp_buf.starts_with(b"HTTP/1.0 100");
                        if !is_100 {
                            send_body_now = false;
                        }
                    }
                    Err(_) => {}
                }
            }
            if send_body_now {
                res.size_upload += body_bytes.len();
                transport.write_all(&wire_body).is_ok()
            } else {
                true
            }
        } else {
            res.size_upload += body_bytes.len();
            transport.write_all(&wire_body).is_ok()
        };

        let mut part_hdrs = Vec::new();
        let mut part_body = Vec::new();
        let resp_res = if write_ok {
            let resume_off_opt = resolved_continue_at.filter(|&o| o > 0 && !is_head_req);
            read_http_response(
                &mut transport,
                is_head_req,
                spec.http09,
                was_reused,
                spec.ignore_content_length,
                spec.raw,
                spec.compressed,
                spec.tr_encoding,
                spec.max_filesize,
                spec.fail && !spec.fail_with_body,
                follow_redir,
                try_auth,
                resume_off_opt,
                initial_resp_buf,
                &mut part_hdrs,
                &mut part_body,
                &mut res.errormsg,
            )
        } else {
            Err(CURLE_SEND_ERROR)
        };

        let resp = match resp_res {
            Ok(r) => r,
            Err(CURLE_GOT_NOTHING) | Err(CURLE_SEND_ERROR) if was_reused => {
                transport.close_cleanly();
                continue;
            }
            Err(CURLE_RECV_ERROR) if was_reused && part_hdrs.is_empty() => {
                transport.close_cleanly();
                continue;
            }
            Err(e) => {
                transport.close_cleanly();
                res.partial_headers = all_raw_headers;
                res.partial_headers.extend_from_slice(&connect_headers_dump);
                res.partial_headers.extend_from_slice(&part_hdrs);
                res.partial_body = part_body;
                return Err(e);
            }
        };

        if resp.http_version == b"1.0" {
            peer_http_10 = true;
        }
        if resp.reusable && !spec.no_keepalive && spec.unix_socket.is_none() {
            store_conn(
                conn_pool,
                ActiveConn {
                    key: conn_key,
                    transport,
                    peer_ip: peer_ip_str.clone(),
                    peer_port,
                    local_ip: conn_local_ip,
                    local_port: conn_local_port,
                    peer_http_10,
                    imap_state: None,
                    ftp_state: None,
                },
            );
        } else {
            transport.close_cleanly();
        }

        res.http_code = resp.status_code;
        res.http_version = resp.http_version;
        res.effective_method = method.clone();
        res.size_header += resp.raw_headers.len();
        total_num_headers += resp.headers.len();
        res.num_headers = resp.headers.len();
        res.resp_headers = resp.headers.clone();
        res.all_resp_headers.extend(resp.headers.clone());
        if let Some(ra) = header_get(&resp.headers, b"retry-after") {
            if let Some(secs) = parse_u64_ascii(trim_ascii(ra)) {
                res.retry_after_secs = Some(secs);
            }
        }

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

        {
            let now_sec = sys_cell.borrow().clock_realtime_sec().unwrap_or(0);
            let mut sc_count = 0usize;
            for (hname, hval) in &resp.headers {
                if hname == b"set-cookie" {
                    sc_count += 1;
                    if sc_count > 50 {
                        break;
                    }
                    cookies.ingest_set_cookie(hval, cookie_host, &url.path, is_https, now_sec);
                }
            }
        }
        if let Some(ct) = header_get(&resp.headers, b"content-type") {
            res.content_type = ct.to_vec();
        }
        if let Some(loc) = header_get(&resp.headers, b"location") {
            res.redirect_url = resolve_redirect_url(&url, loc, false)
                .map(|u| u.effective_url())
                .unwrap_or_else(|_| loc.to_vec());
        }

        // Handle 401 Origin Digest / Basic retry and 407 Proxy Digest / Basic retry
        if try_auth && resp.status_code == 401 {
            if let Some(cred) = &origin_cred_opt {
                let (u, p) = if let Some(c) = cred.iter().position(|&b| b == b':') {
                    (&cred[..c], &cred[c + 1..])
                } else {
                    (cred.as_slice(), b"".as_slice())
                };
                let mut next_hdr: Option<Vec<u8>> = None;
                let mut basic_hdr: Option<Vec<u8>> = None;
                for (hk, hv) in &resp.headers {
                    if hk == b"www-authenticate" {
                        for sub in hv.split(|&b| b == b'\n') {
                            let s = trim_ascii(sub);
                            if let Some(ch) = parse_digest_challenge(s) {
                                next_hdr = Some(build_digest_header(
                                    &ch,
                                    &method,
                                    &target_uri,
                                    u,
                                    p,
                                    1,
                                    b"0123456789abcdef",
                                ));
                                break;
                            }
                            if spec.anyauth && basic_hdr.is_none() && origin_auth_override.is_none() {
                                for tok in s.split(|&b| b == b',') {
                                    let t = trim_ascii(tok);
                                    if t.len() >= 5 && t[..5].eq_ignore_ascii_case(b"basic") {
                                        let mut v = b"Basic ".to_vec();
                                        v.extend_from_slice(&base64_encode(cred));
                                        basic_hdr = Some(v);
                                    }
                                }
                            }
                        }
                        if next_hdr.is_some() {
                            break;
                        }
                    }
                }
                if let Some(nh) = next_hdr.or(basic_hdr) {
                    origin_auth_override = Some(nh);
                    auth_retries += 1;
                    all_raw_headers.extend_from_slice(&connect_headers_dump);
                    all_raw_headers.extend_from_slice(&resp.raw_headers);
                    continue;
                }
            }
        }
        if try_auth && resp.status_code == 407 && used_plain_http_proxy {
            let pcred_opt = spec.proxy_user.clone().or_else(|| {
                proxy_url_opt.as_ref().and_then(|pu| {
                    pu.username.as_ref().map(|u| {
                        let mut c = u.clone();
                        c.push(b':');
                        if let Some(p) = &pu.password {
                            c.extend_from_slice(p);
                        }
                        c
                    })
                })
            });
            if let Some(pcred) = pcred_opt {
                let (u, p) = if let Some(c) = pcred.iter().position(|&b| b == b':') {
                    (&pcred[..c], &pcred[c + 1..])
                } else {
                    (pcred.as_slice(), b"".as_slice())
                };
                let mut next_hdr: Option<Vec<u8>> = None;
                let mut basic_hdr: Option<Vec<u8>> = None;
                for (hk, hv) in &resp.headers {
                    if hk == b"proxy-authenticate" {
                        if let Some(ch) = parse_digest_challenge(hv) {
                            next_hdr = Some(build_digest_header(
                                &ch,
                                &method,
                                &target_uri,
                                u,
                                p,
                                1,
                                b"0123456789abcdef",
                            ));
                            break;
                        } else if spec.proxy_anyauth && basic_hdr.is_none() {
                            for tok in hv.split(|&b| b == b',') {
                                let t = trim_ascii(tok);
                                if t.len() >= 5 && t[..5].eq_ignore_ascii_case(b"basic") {
                                    let mut v = b"Basic ".to_vec();
                                    v.extend_from_slice(&base64_encode(&pcred));
                                    basic_hdr = Some(v);
                                }
                            }
                        }
                    }
                }
                if let Some(nh) = next_hdr.or(basic_hdr) {
                    proxy_auth_override = Some(nh);
                    auth_retries += 1;
                    all_raw_headers.extend_from_slice(&connect_headers_dump);
                    all_raw_headers.extend_from_slice(&resp.raw_headers);
                    continue;
                }
            }
        }

        all_raw_headers.extend_from_slice(&connect_headers_dump);
        all_raw_headers.extend_from_slice(&resp.raw_headers);

        if resp.status_code == 417 && sent_expect {
            skip_expect_once = true;
            continue;
        }

        // Check redirect
        let is_redir = matches!(resp.status_code, 301 | 302 | 303 | 307 | 308);
        if (spec.location || spec.follow) && is_redir {
            if let Some(loc) = header_get(&resp.headers, b"location").filter(|l| !trim_ascii(l).is_empty()) {
                if spec.max_redirs >= 0 && redirects >= spec.max_redirs as u32 {
                    res.partial_headers = all_raw_headers;
                    return Err(CURLE_TOO_MANY_REDIRECTS);
                }
                redirects += 1;
                res.num_redirects = redirects;
                res.redirect_url.clear();
                if use_auto_referer {
                    auto_referer = Some(url.effective_url());
                    res.referer = url.effective_url();
                    active_referer = None;
                } else if let Some(ar) = &active_referer {
                    res.referer = ar.clone();
                }
                if resp.status_code == 303 && !spec.post303 {
                    if !method.eq_ignore_ascii_case(b"HEAD") {
                        method = b"GET".to_vec();
                        body_bytes.clear();
                    }
                } else if (resp.status_code == 301 && !spec.post301)
                    || (resp.status_code == 302 && !spec.post302)
                {
                    if (spec.follow && !method.eq_ignore_ascii_case(b"HEAD") && !method.eq_ignore_ascii_case(b"GET"))
                        || (!spec.follow && method.eq_ignore_ascii_case(b"POST"))
                    {
                        method = b"GET".to_vec();
                        body_bytes.clear();
                    }
                }
                url = match resolve_redirect_url(&url, loc, spec.path_as_is) {
                    Ok(u) => u,
                    Err(e) => {
                        res.partial_headers = all_raw_headers;
                        return Err(e);
                    }
                };
                continue;
            }
        }

        if let Some(off) = resolved_continue_at {
            if off > 0 && !is_head_req {
                let exact_200 = resp.status_code == 200
                    && header_get(&resp.headers, b"content-length")
                        .and_then(parse_u64_ascii)
                        == Some(off);
                if resp.status_code == 416 || exact_200 {
                    res.size_download = 0;
                    res.size_delivered = 0;
                    return Ok(HttpTransferOut::Done(all_raw_headers, Vec::new(), None, url));
                } else if resp.status_code != 206
                    && header_get(&resp.headers, b"content-range").is_none()
                {
                    res.partial_headers = all_raw_headers;
                    return Err(CURLE_RANGE_ERROR);
                }
            }
        }

        if let Some(cond_ts) = if_mod_since_ts {
            if resp.status_code == 200 {
                if let Some(lm) = header_get(&resp.headers, b"last-modified")
                    .and_then(parse_http_date_secs)
                {
                    if lm <= cond_ts {
                        res.timecond_unmet = true;
                        res.unmet_is_304 = true;
                        res.http_code = 304;
                        res.size_download = 0;
                        res.size_delivered = 0;
                        return Ok(HttpTransferOut::Done(all_raw_headers, Vec::new(), None, url));
                    }
                }
            }
        }
        if let Some(cond_ts) = if_unmod_since_ts {
            if resp.status_code == 200 {
                if let Some(lm) = header_get(&resp.headers, b"last-modified")
                    .and_then(parse_http_date_secs)
                {
                    if lm > cond_ts {
                        res.timecond_unmet = true;
                        res.unmet_is_304 = true;
                        res.http_code = 304;
                        res.size_download = 0;
                        res.size_delivered = 0;
                        return Ok(HttpTransferOut::Done(all_raw_headers, Vec::new(), None, url));
                    }
                }
            }
        }

        let _ = etag_compare_val;
        if let Some(etag_path) = &spec.etag_save {
            if let Some(etag) = header_get(&resp.headers, b"etag") {
                let et = trim_ascii(etag);
                let out_etag = if et.is_empty() {
                    Vec::new()
                } else {
                    let mut v = et.to_vec();
                    v.push(b'\n');
                    v
                };
                if etag_path == b"-" {
                    let _ = sys_cell.borrow_mut().write_fd(1, &out_etag);
                } else {
                    let _ = write_file_trunc(
                        *sys_cell.borrow_mut(),
                        etag_path,
                        &out_etag,
                        spec.create_dirs,
                    );
                }
            }
        }

        if spec.remote_time {
            if let Some(lm) = header_get(&resp.headers, b"last-modified")
                .and_then(parse_http_date_secs)
            {
                res.remote_mtime = Some(lm);
            }
        }

        let final_body = if spec.compressed && !spec.raw && !resp.body.is_empty() {
            if let Some(ce) = header_get(&resp.headers, b"content-encoding") {
                match decompress_http_body_detailed(&resp.body, ce, spec.max_filesize) {
                    Ok(b) => b,
                    Err((e, msg)) => {
                        res.errormsg = msg;
                        res.partial_headers = all_raw_headers;
                        return Err(e);
                    }
                }
            } else {
                resp.body
            }
        } else {
            resp.body
        };

        let _ = total_num_headers;
        res.size_download = resp.wire_body_len;
        res.size_delivered = final_body.len();
        res.trailers = resp.trailers;
        let cd_fname = if spec.remote_header_name {
            extract_content_disposition_filename(&resp.headers)
        } else {
            None
        };

        return Ok(HttpTransferOut::Done(all_raw_headers, final_body, cd_fname, url));
    }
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

fn ftp_send_cmd<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    ctrl: &mut Transport<'a, 's>,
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
        emit_verbose(*sys_cell.borrow_mut(), spec, &msg);
    }
    let mut line = cmd.to_vec();
    line.extend_from_slice(b"\r\n");
    ctrl.write_all(&line).map_err(|_| CURLE_SEND_ERROR)
}

fn ftp_read_reply<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    ctrl: &mut Transport<'a, 's>,
    spec: &TransferSpec,
    buf: &mut Vec<u8>,
) -> Result<(u16, Vec<u8>), i32> {
    ftp_read_reply_logged(sys_cell, ctrl, spec, buf, None)
}

fn ftp_read_reply_raw<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    ctrl: &mut Transport<'a, 's>,
    spec: &TransferSpec,
    buf: &mut Vec<u8>,
    mut hdr_log: Option<&mut Vec<u8>>,
) -> Result<(u16, Vec<u8>), i32> {
    let mut tmp = [0u8; 1024];
    let mut full_msg = Vec::new();
    let mut target_code: Option<[u8; 3]> = None;

    loop {
        while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let line = buf[..nl].strip_suffix(b"\r").unwrap_or(&buf[..nl]).to_vec();
            buf.drain(..=nl);
            if line.contains(&0) {
                return Err(CURLE_WEIRD_SERVER_REPLY);
            }
            if let Some(log) = hdr_log.as_deref_mut() {
                log.extend_from_slice(&line);
                log.extend_from_slice(b"\r\n");
            }
            if spec.verbose {
                let mut msg = b"< ".to_vec();
                msg.extend_from_slice(&line);
                msg.push(b'\n');
                emit_verbose(*sys_cell.borrow_mut(), spec, &msg);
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
        match ctrl.read(&mut tmp) {
            Ok(0) => return Err(CURLE_WEIRD_SERVER_REPLY),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) => return Err(map_sock_err(e)),
        }
    }
}

fn ftp_read_reply_logged<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    ctrl: &mut Transport<'a, 's>,
    spec: &TransferSpec,
    buf: &mut Vec<u8>,
    hdr_log: Option<&mut Vec<u8>>,
) -> Result<(u16, Vec<u8>), i32> {
    let (code, msg) = ftp_read_reply_raw(sys_cell, ctrl, spec, buf, hdr_log)?;
    if code == 421 {
        return Err(CURLE_OPERATION_TIMEDOUT);
    }
    Ok((code, msg))
}

fn remaining_ms(sys: &dyn Sys, start_us: u64, max_time_ms: u32) -> Option<u32> {
    if max_time_ms == 0 {
        return None;
    }
    let elapsed_ms = now_us(sys).saturating_sub(start_us) / 1000;
    Some((max_time_ms as u64).saturating_sub(elapsed_ms).min(u32::MAX as u64) as u32)
}

fn parse_ftp_curl_range(spec: &[u8]) -> Result<(Option<i64>, Option<u64>), i32> {
    let dash = spec.iter().position(|&b| b == b'-').ok_or(CURLE_RANGE_ERROR)?;
    let start_b = &spec[..dash];
    let stop_b = &spec[dash + 1..];
    let first = if start_b.is_empty() {
        None
    } else {
        let v = parse_u64_ascii(start_b)
            .filter(|&x| x <= i64::MAX as u64)
            .ok_or(CURLE_RANGE_ERROR)?;
        Some(v)
    };
    let second = if stop_b.is_empty() {
        None
    } else {
        let v = parse_u64_ascii(stop_b)
            .filter(|&x| x <= i64::MAX as u64)
            .ok_or(CURLE_RANGE_ERROR)?;
        Some(v)
    };
    match (first, second) {
        (Some(f), None) => Ok((Some(f as i64), None)),
        (None, Some(0)) | (None, None) => Err(CURLE_RANGE_ERROR),
        (None, Some(t)) => Ok((Some(-(t as i64)), Some(t))),
        (Some(f), Some(t)) => {
            if f > t {
                return Err(CURLE_RANGE_ERROR);
            }
            let diff = t - f;
            if diff >= i64::MAX as u64 {
                return Err(CURLE_RANGE_ERROR);
            }
            Ok((Some(f as i64), Some(diff + 1)))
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

enum FtpDataChan<'a, 's> {
    Connected(Transport<'a, 's>),
    Listener(SocketIo<'a, 's>),
}

fn parse_ftp_mdtm_unix(ts_str: &[u8]) -> Option<i64> {
    let s = trim_ascii(ts_str);
    let core = s.split(|&b| b == b'.').next().unwrap_or(s);
    if core.len() < 14 || !core[..14].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let y = parse_u64_ascii(&core[0..4])? as i64;
    let m = parse_u64_ascii(&core[4..6])? as i64;
    let d = parse_u64_ascii(&core[6..8])? as i64;
    let hh = parse_u64_ascii(&core[8..10])? as i64;
    let mm = parse_u64_ascii(&core[10..12])? as i64;
    let ss = parse_u64_ascii(&core[12..14])? as i64;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let adj_y = y - if m <= 2 { 1 } else { 0 };
    let era = adj_y.div_euclid(400);
    let yoe = adj_y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468) * 86400 + hh * 3600 + mm * 60 + ss)
}

fn format_ftp_mdtm_rfc1123(ts_str: &[u8]) -> Option<Vec<u8>> {
    Some(format_http_date(parse_ftp_mdtm_unix(ts_str)?))
}

fn extract_ftp_pwd_path(msg: &[u8]) -> Result<Vec<u8>, i32> {
    let Some(q1) = msg.iter().position(|&b| b == b'"') else {
        return Ok(b"/".to_vec());
    };
    let rest = &msg[q1 + 1..];
    let Some(q2) = rest.iter().rposition(|&b| b == b'"') else {
        return Err(CURLE_WEIRD_SERVER_REPLY);
    };
    let dir = &rest[..q2];
    if dir.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(CURLE_WEIRD_SERVER_REPLY);
    }
    Ok(if dir.is_empty() { b"/".to_vec() } else { dir.to_vec() })
}

fn convert_lf_to_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' && (i == 0 || data[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

fn parse_time_cond(raw: &[u8]) -> Option<(bool, i64)> {
    let (is_unmod, rest) = if let Some(r) = raw.strip_prefix(b"-") {
        (true, r)
    } else {
        (false, raw)
    };
    parse_http_date_secs(rest).map(|ts| (is_unmod, ts))
}

fn ftp_connect_stream<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    spec: &TransferSpec,
    url_for_proxy: &ParsedUrl,
    target_host: &[u8],
    target_port: u16,
    connect_headers_dump: &mut Vec<u8>,
) -> Result<(Transport<'a, 's>, IpAddr), i32> {
    let io_timeout = effective_io_timeout_ms(spec);
    let socks_opt = select_socks_proxy(*sys_cell.borrow(), spec, url_for_proxy);
    if let Some((skind, sraw)) = socks_opt {
        let stripped = sraw
            .windows(3)
            .position(|w| w == b"://")
            .map(|p| &sraw[p + 3..])
            .unwrap_or(&sraw);
        let mut dummy = b"http://".to_vec();
        dummy.extend_from_slice(stripped);
        let purl = parse_proxy_url_with_default_port(&dummy, 1080)?;
        let addrs = resolve_host(*sys_cell.borrow_mut(), spec, &purl.host, purl.port)
            .map_err(|_| CURLE_COULDNT_RESOLVE_PROXY)?;
        let (fd, chosen_ip) = connect_tcp_addrs_spec(
            *sys_cell.borrow_mut(),
            Some(spec),
            &addrs,
            purl.port,
            spec.connect_timeout_ms,
            io_timeout,
        )?;
        let target_ip = match skind {
            SocksKind::Socks4a | SocksKind::Socks5Hostname => None,
            SocksKind::Socks4 | SocksKind::Socks5 => {
                resolve_host(*sys_cell.borrow_mut(), spec, target_host, target_port)
                    .ok()
                    .and_then(|v| v.first().copied())
            }
        };
        let pcred = spec.proxy_user.as_deref().map(|up| {
            if let Some(c) = up.iter().position(|&b| b == b':') {
                (&up[..c], &up[c + 1..])
            } else {
                (up, b"".as_slice())
            }
        });
        let (su, sp): (Option<&[u8]>, Option<&[u8]>) = if let Some((u, p)) = pcred {
            (Some(u), Some(p))
        } else if let Some(u) = &purl.username {
            (Some(u.as_slice()), purl.password.as_deref())
        } else {
            (None, None)
        };
        let mut transport = Transport::Plain(SocketIo::new(sys_cell, fd));
        {
            let mut adapter = TransportProtoAdapter {
                transport: &mut transport,
                sys_cell,
                spec,
            };
            socks_handshake(
                &mut adapter,
                skind,
                target_host,
                target_port,
                target_ip,
                su,
                sp,
            )?;
        }
        return Ok((transport, chosen_ip));
    }

    if spec.proxy_tunnel {
        let proxy_opt = select_proxy(*sys_cell.borrow(), spec, url_for_proxy);
        if let Some((proxy_raw, p10)) = proxy_opt {
            let purl = parse_proxy_url(&proxy_raw)?;
            let proxy_is_https = purl.scheme == b"https";
            let addrs = resolve_host(*sys_cell.borrow_mut(), spec, &purl.host, purl.port)
                .map_err(|_| CURLE_COULDNT_RESOLVE_PROXY)?;
            let (fd, chosen_ip) = connect_tcp_addrs_spec(
                *sys_cell.borrow_mut(),
                Some(spec),
                &addrs,
                purl.port,
                spec.connect_timeout_ms,
                io_timeout,
            )?;
            let mut proxy_io = Transport::Plain(SocketIo::new(sys_cell, fd));
            if proxy_is_https {
                proxy_io.upgrade_to_tls(sys_cell, &purl.host, spec, true, true)?;
            }
            let target_hp = if target_host.contains(&b':') && !target_host.starts_with(b"[") {
                [b"[", target_host, b"]:", format!("{target_port}").as_bytes()].concat()
            } else {
                [target_host, b":", format!("{target_port}").as_bytes()].concat()
            };
            let pcred_opt = spec.proxy_user.clone().or_else(|| {
                purl.username.as_ref().map(|u| {
                    let mut c = u.clone();
                    c.push(b':');
                    if let Some(p) = &purl.password {
                        c.extend_from_slice(p);
                    }
                    c
                })
            });
            let cver = if p10 { b"HTTP/1.0" } else { b"HTTP/1.1" };
            let mut creq = Vec::new();
            creq.extend_from_slice(b"CONNECT ");
            creq.extend_from_slice(&target_hp);
            creq.push(b' ');
            creq.extend_from_slice(cver);
            creq.extend_from_slice(b"\r\nHost: ");
            creq.extend_from_slice(&target_hp);
            creq.extend_from_slice(b"\r\n");
            if let Some(pcred) = pcred_opt {
                creq.extend_from_slice(b"Proxy-Authorization: Basic ");
                creq.extend_from_slice(&base64_encode(&pcred));
                creq.extend_from_slice(b"\r\n");
            }
            let ua = spec
                .user_agent
                .clone()
                .unwrap_or_else(|| b"curl/8.23.0".to_vec());
            if !ua.is_empty() {
                creq.extend_from_slice(b"User-Agent: ");
                creq.extend_from_slice(&ua);
                creq.extend_from_slice(b"\r\n");
            }
            creq.extend_from_slice(b"Proxy-Connection: Keep-Alive\r\n");
            for ph in &spec.proxy_headers {
                creq.extend_from_slice(ph);
                creq.extend_from_slice(b"\r\n");
            }
            creq.extend_from_slice(b"\r\n");
            proxy_io.write_all(&creq).map_err(|_| CURLE_SEND_ERROR)?;
            let mut cbuf = Vec::new();
            let mut tmp = [0u8; 4096];
            let hdr_end = loop {
                if let Some((end, _)) = find_header_end(&cbuf) {
                    break end;
                }
                if cbuf.len() > 65536 {
                    return Err(CURLE_WEIRD_SERVER_REPLY);
                }
                match proxy_io.read(&mut tmp) {
                    Ok(0) => return Err(CURLE_RECV_ERROR),
                    Ok(n) => cbuf.extend_from_slice(&tmp[..n]),
                    Err(_) => return Err(CURLE_RECV_ERROR),
                }
            };
            let (ccode, _, _) = parse_http_headers(&cbuf[..hdr_end])?;
            if !spec.suppress_connect_headers {
                connect_headers_dump.extend_from_slice(&cbuf[..hdr_end]);
            }
            if (200..300).contains(&ccode) {
                return Ok((proxy_io, chosen_ip));
            }
            return Err(CURLE_COULDNT_CONNECT);
        }
    }

    if is_onion_host(target_host) {
        return Err(CURLE_COULDNT_RESOLVE_HOST);
    }
    let addrs = resolve_host(*sys_cell.borrow_mut(), spec, target_host, target_port)?;
    let (fd, chosen_ip) = connect_tcp_addrs_spec(
        *sys_cell.borrow_mut(),
        Some(spec),
        &addrs,
        target_port,
        spec.connect_timeout_ms,
        io_timeout,
    )?;
    Ok((Transport::Plain(SocketIo::new(sys_cell, fd)), chosen_ip))
}

fn ftp_open_data_conn<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    ctrl: &mut Transport<'a, 's>,
    ctrl_ip: IpAddr,
    target_host: &[u8],
    url_for_proxy: &ParsedUrl,
    spec: &TransferSpec,
    ctrl_buf: &mut Vec<u8>,
    connect_headers_dump: &mut Vec<u8>,
    ftp_hdrs: &mut Vec<u8>,
    epsv_supported: &mut bool,
    eprt_supported: &mut bool,
    pret_cmd: Option<&[u8]>,
    res: &mut TransferResult,
) -> Result<FtpDataChan<'a, 's>, i32> {
    if let Some(fp) = &spec.ftp_port {
        let bind_ip = parse_ipv4(trim_ascii(fp))
            .map(IpAddr::V4)
            .or_else(|| parse_ipv6(trim_ascii(fp)).map(IpAddr::V6))
            .unwrap_or(ctrl_ip);
        match bind_ip {
            IpAddr::V4(v4) => {
                let (lfd, lport) = {
                    let mut sys = sys_cell.borrow_mut();
                    let lfd = sys.net_socket(AF_INET, SOCK_STREAM, 0).map_err(|_| CURLE_FTP_PORT_FAILED)?;
                    let _ = sys.net_set_reuseaddr(lfd, true);
                    let lport = match sys.net_bind_v4(lfd, SockAddrIn4 { ip: v4, port: 0 }) {
                        Ok(p) => p,
                        Err(_) => match sys.net_bind_v4(lfd, SockAddrIn4 { ip: [0, 0, 0, 0], port: 0 }) {
                            Ok(p) => p,
                            Err(_) => {
                                let _ = sys.close_fd(lfd);
                                return Err(CURLE_FTP_PORT_FAILED);
                            }
                        },
                    };
                    if sys.net_listen(lfd, 1).is_err() {
                        let _ = sys.close_fd(lfd);
                        return Err(CURLE_FTP_PORT_FAILED);
                    }
                    (lfd, lport)
                };
                let lsock = SocketIo::new(sys_cell, lfd);
                let adv = if v4 == [0, 0, 0, 0] { [127, 0, 0, 1] } else { v4 };
                if !spec.disable_eprt && *eprt_supported {
                    let ecmd = format!(
                        "EPRT |1|{}.{}.{}.{}|{}|",
                        adv[0], adv[1], adv[2], adv[3], lport
                    )
                    .into_bytes();
                    ftp_send_cmd(sys_cell, ctrl, spec, &ecmd)?;
                    match ftp_read_reply_logged(sys_cell, ctrl, spec, ctrl_buf, Some(ftp_hdrs)) {
                        Ok((code, _)) if (200..300).contains(&code) => {
                            return Ok(FtpDataChan::Listener(lsock));
                        }
                        Ok(_) => {
                            *eprt_supported = false;
                        }
                        Err(e) => return Err(e),
                    }
                }
                let pcmd = format!(
                    "PORT {},{},{},{},{},{}",
                    adv[0],
                    adv[1],
                    adv[2],
                    adv[3],
                    lport >> 8,
                    lport & 0xff
                )
                .into_bytes();
                ftp_send_cmd(sys_cell, ctrl, spec, &pcmd)?;
                match ftp_read_reply_logged(sys_cell, ctrl, spec, ctrl_buf, Some(ftp_hdrs)) {
                    Ok((code, _)) if (200..300).contains(&code) => {
                        return Ok(FtpDataChan::Listener(lsock));
                    }
                    _ => return Err(CURLE_FTP_PORT_FAILED),
                }
            }
            IpAddr::V6(v6) => {
                let (lfd, lport) = {
                    let mut sys = sys_cell.borrow_mut();
                    let lfd = sys.net_socket(AF_INET6, SOCK_STREAM, 0).map_err(|_| CURLE_FTP_PORT_FAILED)?;
                    let _ = sys.net_set_reuseaddr(lfd, true);
                    let lport = match sys.net_bind_v6(
                        lfd,
                        SockAddrIn6 { ip: v6, port: 0, flowinfo: 0, scope_id: 0 },
                    ) {
                        Ok(p) => p,
                        Err(_) => match sys.net_bind_v6(
                            lfd,
                            SockAddrIn6 { ip: [0; 16], port: 0, flowinfo: 0, scope_id: 0 },
                        ) {
                            Ok(p) => p,
                            Err(_) => {
                                let _ = sys.close_fd(lfd);
                                return Err(CURLE_FTP_PORT_FAILED);
                            }
                        },
                    };
                    if sys.net_listen(lfd, 1).is_err() {
                        let _ = sys.close_fd(lfd);
                        return Err(CURLE_FTP_PORT_FAILED);
                    }
                    (lfd, lport)
                };
                let lsock = SocketIo::new(sys_cell, lfd);
                let ip_b = format_ip(IpAddr::V6(v6));
                let ip_s = core::str::from_utf8(&ip_b).unwrap_or("::1");
                let ecmd = format!("EPRT |2|{ip_s}|{lport}|").into_bytes();
                ftp_send_cmd(sys_cell, ctrl, spec, &ecmd)?;
                match ftp_read_reply_logged(sys_cell, ctrl, spec, ctrl_buf, Some(ftp_hdrs)) {
                    Ok((code, _)) if (200..300).contains(&code) => {
                        return Ok(FtpDataChan::Listener(lsock));
                    }
                    _ => return Err(CURLE_FTP_PORT_FAILED),
                }
            }
        }
    }

    if spec.ftp_pret {
        if let Some(pc) = pret_cmd {
            let mut pcmd = b"PRET ".to_vec();
            pcmd.extend_from_slice(pc);
            ftp_send_cmd(sys_cell, ctrl, spec, &pcmd)?;
            let (pcode, _) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, ctrl_buf, Some(ftp_hdrs))?;
            if pcode != 200 {
                res.errormsg = format!("PRET command not accepted: {pcode:03}").into_bytes();
                return Err(CURLE_FTP_PRET_FAILED);
            }
        }
    }

    let is_v6_ctrl = matches!(ctrl_ip, IpAddr::V6(_));
    if (!spec.disable_epsv || is_v6_ctrl) && *epsv_supported {
        ftp_send_cmd(sys_cell, ctrl, spec, b"EPSV")?;
        let (ecode, emsg) = ftp_read_reply_logged(sys_cell, ctrl, spec, ctrl_buf, Some(ftp_hdrs))?;
        if ecode == 229 {
            let dport = parse_ftp_epsv_port(&emsg).ok_or(CURLE_FTP_WEIRD_PASV_REPLY)?;
            if let Ok((dt, _)) = ftp_connect_stream(
                sys_cell,
                spec,
                url_for_proxy,
                target_host,
                dport,
                connect_headers_dump,
            ) {
                return Ok(FtpDataChan::Connected(dt));
            }
        }
        *epsv_supported = false;
    }

    if is_v6_ctrl {
        return Err(CURLE_FTP_WEIRD_PASV_REPLY);
    }

    ftp_send_cmd(sys_cell, ctrl, spec, b"PASV")?;
    let (code, msg) = ftp_read_reply_logged(sys_cell, ctrl, spec, ctrl_buf, Some(ftp_hdrs))?;
    if code != 227 {
        return Err(CURLE_FTP_WEIRD_PASV_REPLY);
    }
    let (pasv_ip, dport) = parse_ftp_pasv_addr(&msg).ok_or(CURLE_FTP_WEIRD_227_FORMAT)?;
    let data_host = if spec.ftp_skip_pasv_ip || pasv_ip == [0, 0, 0, 0] {
        target_host.to_vec()
    } else {
        format_ip(IpAddr::V4(pasv_ip))
    };
    let (dt, _) = ftp_connect_stream(
        sys_cell,
        spec,
        url_for_proxy,
        &data_host,
        dport,
        connect_headers_dump,
    )?;
    Ok(FtpDataChan::Connected(dt))
}

fn ftp_accept_data_chan<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    chan: FtpDataChan<'a, 's>,
    ctrl: &mut Transport<'a, 's>,
    spec: &TransferSpec,
    ctrl_buf: &mut Vec<u8>,
    mut ftp_hdrs: Option<&mut Vec<u8>>,
    timeout_ms: u32,
    start_us: u64,
    data_tls: bool,
    tls_host: &[u8],
) -> Result<Transport<'a, 's>, i32> {
    let mut data_t = match chan {
        FtpDataChan::Connected(t) => t,
        FtpDataChan::Listener(lsock) => {
            let lfd = lsock.fd;
            loop {
                if ctrl_buf.contains(&b'\n') && !ctrl_buf.starts_with(b"226") {
                    let err = match ftp_read_reply_raw(
                        sys_cell,
                        ctrl,
                        spec,
                        ctrl_buf,
                        ftp_hdrs.as_deref_mut(),
                    ) {
                        Ok((code, _)) if code >= 400 => CURLE_FTP_ACCEPT_FAILED,
                        Ok(_) => CURLE_WEIRD_SERVER_REPLY,
                        Err(e) => e,
                    };
                    return Err(err);
                }
                let rem = remaining_ms(*sys_cell.borrow(), start_us, spec.max_time_ms);
                if rem == Some(0) {
                    return Err(CURLE_OPERATION_TIMEDOUT);
                }
                let slice_ms = rem.unwrap_or(timeout_ms).min(timeout_ms).min(50);
                let poll_res = if let Some(cfd) = ctrl.raw_fd() {
                    let mut pfds = [(cfd, 1i16, 0i16), (lfd, 1i16, 0i16)];
                    sys_cell
                        .borrow_mut()
                        .net_poll_fds(&mut pfds, slice_ms as i32)
                        .map(|_| (pfds[0].2, pfds[1].2))
                } else {
                    let mut pfds = [(lfd, 1i16, 0i16)];
                    sys_cell
                        .borrow_mut()
                        .net_poll_fds(&mut pfds, slice_ms as i32)
                        .map(|_| (0i16, pfds[0].2))
                };
                match poll_res {
                    Ok((crev, lrev)) => {
                        if (crev & 1) != 0 {
                            let err = match ftp_read_reply_raw(
                                sys_cell,
                                ctrl,
                                spec,
                                ctrl_buf,
                                ftp_hdrs.as_deref_mut(),
                            ) {
                                Ok((code, _)) if code >= 400 => CURLE_FTP_ACCEPT_FAILED,
                                Ok(_) => CURLE_WEIRD_SERVER_REPLY,
                                Err(e) => e,
                            };
                            return Err(err);
                        }
                        if (lrev & 1) != 0 {
                            let cfd = sys_cell
                                .borrow_mut()
                                .net_accept(lfd, slice_ms)
                                .map(|(cfd, _, _)| cfd)
                                .map_err(|_| CURLE_FTP_ACCEPT_FAILED)?;
                            break Transport::Plain(SocketIo::new(sys_cell, cfd));
                        }
                    }
                    Err(_) => {
                        let cfd = sys_cell
                            .borrow_mut()
                            .net_accept(lfd, rem.unwrap_or(timeout_ms))
                            .map(|(cfd, _, _)| cfd)
                            .map_err(|_| CURLE_FTP_WEIRD_PASV_REPLY)?;
                        break Transport::Plain(SocketIo::new(sys_cell, cfd));
                    }
                }
                if rem.is_none() && timeout_ms > 0 {
                    let elapsed_ms = now_us(*sys_cell.borrow()).saturating_sub(start_us) / 1000;
                    if elapsed_ms >= timeout_ms as u64 {
                        return Err(CURLE_OPERATION_TIMEDOUT);
                    }
                }
            }
        }
    };
    if data_tls {
        data_t.upgrade_to_tls(sys_cell, tls_host, spec, false, false)?;
    }
    Ok(data_t)
}

fn ftp_split_dirs_and_file(url_path: &[u8], is_dir: bool) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut dirs: Vec<Vec<u8>> = Vec::new();
    let after_lead = url_path.strip_prefix(b"/").unwrap_or(url_path);
    let mut parts: Vec<&[u8]> = if let Some(abs_rest) = after_lead.strip_prefix(b"/") {
        dirs.push(b"/".to_vec());
        abs_rest.split(|&b| b == b'/').collect()
    } else if after_lead
        .get(..3)
        .map(|p| p.eq_ignore_ascii_case(b"%2f"))
        == Some(true)
    {
        dirs.push(b"/".to_vec());
        after_lead[3..].split(|&b| b == b'/').collect()
    } else {
        after_lead.split(|&b| b == b'/').collect()
    };
    let file = if is_dir {
        Vec::new()
    } else {
        parts
            .pop()
            .filter(|s| !s.is_empty())
            .map(percent_decode)
            .unwrap_or_default()
    };
    for seg in parts {
        if !seg.is_empty() {
            dirs.push(percent_decode(seg));
        }
    }
    (dirs, file)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FtpQuotePhase {
    Pre,
    PreData,
    Post,
}

fn ftp_run_quotes<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    ctrl: &mut Transport<'a, 's>,
    spec: &TransferSpec,
    ctrl_buf: &mut Vec<u8>,
    mut hdr_log: Option<&mut Vec<u8>>,
    phase: FtpQuotePhase,
) -> Result<(), i32> {
    for q in &spec.quote_cmds {
        let cmd_opt = match phase {
            FtpQuotePhase::Pre => {
                (!q.starts_with(b"-") && !q.starts_with(b"+")).then_some(q.as_slice())
            }
            FtpQuotePhase::PreData => q.strip_prefix(b"+"),
            FtpQuotePhase::Post => q.strip_prefix(b"-"),
        };
        let Some(raw) = cmd_opt else {
            continue;
        };
        let (ignore_err, cmd) = if let Some(s) = raw.strip_prefix(b"*") {
            (true, s)
        } else {
            (false, raw)
        };
        if cmd.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(CURLE_BAD_FUNCTION_ARGUMENT);
        }
        ftp_send_cmd(sys_cell, ctrl, spec, cmd)?;
        let (qcode, _) =
            ftp_read_reply_logged(sys_cell, ctrl, spec, ctrl_buf, hdr_log.as_deref_mut())?;
        if qcode >= 400 && !ignore_err {
            return Err(CURLE_QUOT_ERROR);
        }
    }
    Ok(())
}

fn ftp_transfer<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    spec: &TransferSpec,
    url: &ParsedUrl,
    resolved_continue_at: Option<u64>,
    res: &mut TransferResult,
    conn_pool: &mut Vec<ActiveConn<'a, 's>>,
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    res.scheme = url.scheme.clone();
    res.url_effective = url.effective_url();

    let (user, pass) = if let Some(up) = resolve_user_creds(*sys_cell.borrow(), spec, url)? {
        if let Some(c) = up.iter().position(|&b| b == b':') {
            (up[..c].to_vec(), up[c + 1..].to_vec())
        } else {
            (up, Vec::new())
        }
    } else {
        (b"anonymous".to_vec(), b"ftp@example.com".to_vec())
    };
    if user.iter().any(|&b| b == b'\r' || b == b'\n')
        || pass.iter().any(|&b| b == b'\r' || b == b'\n')
    {
        return Err(CURLE_BAD_FUNCTION_ARGUMENT);
    }
    let creds_key = [user.as_slice(), b":", pass.as_slice()].concat();

    let url_is_dir = (url.path == b"/" || url.path.ends_with(b"/") || url.ftp_type == Some(b'D'))
        && spec.upload_file.is_none();
    let is_dir = (url_is_dir || spec.list_only)
        && !spec.head
        && spec.upload_file.is_none();
    let (cwd_dirs, mut file_name) = ftp_split_dirs_and_file(&url.path, url_is_dir || spec.list_only);
    if let Some(up_path) = &spec.upload_file {
        if file_name.is_empty() {
            if up_path == b"-" {
                return Err(CURLE_URL_MALFORMAT);
            }
            if let Some(base) = up_path.rsplit(|&b| b == b'/' || b == b'\\').next() {
                if !base.is_empty() {
                    file_name = base.to_vec();
                }
            }
        }
    }

    let io_timeout = effective_io_timeout_ms(spec);
    let transfer_start_us = now_us(*sys_cell.borrow());
    let (conn_host, conn_port) = apply_connect_to(&spec.connect_to_entries, &url.host, url.port);
    if is_onion_host(&conn_host) {
        res.errormsg = b"Not resolving .onion address (RFC 7686)".to_vec();
        return Err(CURLE_COULDNT_RESOLVE_HOST);
    }
    let desired_key = if spec.no_keepalive {
        None
    } else {
        desired_conn_key_with_auth(*sys_cell.borrow(), spec, url, Some(creds_key.clone()))
    };
    let matched_ftp = desired_key
        .as_ref()
        .and_then(|dk| take_matching_conn(conn_pool, dk, false, Some(creds_key.as_slice())));

    let mut connect_headers_dump = Vec::new();
    let (
        _conn_key,
        mut ac_opt,
        ctrl_ip,
        mut ctrl_buf,
        mut entry_dir,
        mut cur_dir,
        fresh_login,
        mut last_type,
        mut epsv_supported,
        mut eprt_supported,
        mut has_cwdd,
        mut data_tls,
    ) = if let Some(mut ac) = matched_ftp {
        let fs = ac.ftp_state.take().unwrap();
        res.remote_ip = ac.peer_ip.clone();
        res.remote_port = ac.peer_port;
        let key = ac.key.clone();
        (
            key,
            Some(ac),
            fs.ctrl_ip,
            fs.ctrl_buf,
            fs.entry_dir,
            fs.cur_dir,
            false,
            fs.last_type,
            fs.epsv_supported,
            fs.eprt_supported,
            fs.has_cwdd,
            fs.data_tls,
        )
    } else {
        let (mut transport, cip) = ftp_connect_stream(
            sys_cell,
            spec,
            url,
            &conn_host,
            conn_port,
            &mut connect_headers_dump,
        )?;
        let ip_s = format_ip(cip);
        res.num_connects += 1;
        res.remote_ip = ip_s.clone();
        res.remote_port = conn_port;
        let key = desired_key.unwrap_or_else(|| {
            make_conn_key(
                spec,
                ascii_lower(&url.scheme),
                ascii_lower(&conn_host),
                conn_port,
                false,
                Vec::new(),
                None,
                Some(creds_key.clone()),
            )
        });
        let implicit_ftps = url.scheme == b"ftps";
        if implicit_ftps {
            transport.upgrade_to_tls(sys_cell, &url.host, spec, false, false)?;
        }
        let ac = ActiveConn {
            key: key.clone(),
            transport,
            peer_ip: ip_s,
            peer_port: conn_port,
            local_ip: b"127.0.0.1".to_vec(),
            local_port: 49152,
            peer_http_10: false,
            imap_state: None,
            ftp_state: None,
        };
        (
            key,
            Some(ac),
            cip,
            Vec::new(),
            b"/".to_vec(),
            b"/".to_vec(),
            true,
            None,
            true,
            true,
            false,
            false,
        )
    };

    let mut keep_ctrl_open = !spec.no_keepalive;
    let mut logged_in = !fresh_login;
    let mut ftp_hdrs = Vec::new();

    let result = (|| -> Result<(Vec<u8>, Vec<u8>), i32> {
        let ctrl = &mut ac_opt
            .as_mut()
            .ok_or(CURLE_COULDNT_CONNECT)?
            .transport;
        if fresh_login {
            let (code, _) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
            if code != 220 && code != 230 {
                return Err(CURLE_WEIRD_SERVER_REPLY);
            }

            let mut tls_active = url.scheme == b"ftps";
            if !tls_active && (spec.ssl_try || spec.ssl_reqd || spec.ftp_ssl_control) {
                ftp_send_cmd(sys_cell, ctrl, spec, b"AUTH SSL")?;
                let (s1, _) =
                    ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
                if !ctrl_buf.is_empty() {
                    return Err(CURLE_WEIRD_SERVER_REPLY);
                }
                let mut accepted = s1 == 234 || s1 == 334;
                if !accepted {
                    ftp_send_cmd(sys_cell, ctrl, spec, b"AUTH TLS")?;
                    let (s2, _) = ftp_read_reply_logged(
                        sys_cell,
                        ctrl,
                        spec,
                        &mut ctrl_buf,
                        Some(&mut ftp_hdrs),
                    )?;
                    if !ctrl_buf.is_empty() {
                        return Err(CURLE_WEIRD_SERVER_REPLY);
                    }
                    accepted = s2 == 234 || s2 == 334;
                }
                if accepted {
                    ctrl.upgrade_to_tls(sys_cell, &url.host, spec, false, false)
                        .map_err(|e| {
                            if e == CURLE_PEER_FAILED_VERIFICATION {
                                e
                            } else {
                                CURLE_USE_SSL_FAILED
                            }
                        })?;
                    tls_active = true;
                } else if spec.ssl_reqd || spec.ftp_ssl_control {
                    return Err(CURLE_USE_SSL_FAILED);
                }
            }

            if code != 230 {
                let mut ucmd = b"USER ".to_vec();
                ucmd.extend_from_slice(&user);
                ftp_send_cmd(sys_cell, ctrl, spec, &ucmd)?;
                let (mut ucode, _) =
                    ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
                let mut need_pass = ucode == 331;
                if ucode == 530 {
                    if let Some(alt) = &spec.ftp_alt_to_user {
                        if alt.iter().any(|&b| b == b'\r' || b == b'\n') {
                            keep_ctrl_open = false;
                            return Err(CURLE_BAD_FUNCTION_ARGUMENT);
                        }
                        ftp_send_cmd(sys_cell, ctrl, spec, alt)?;
                        let (ac, _) = ftp_read_reply_logged(
                            sys_cell,
                            ctrl,
                            spec,
                            &mut ctrl_buf,
                            Some(&mut ftp_hdrs),
                        )?;
                        ucode = ac;
                        need_pass = ucode == 331;
                    }
                }
                if (400..500).contains(&ucode) {
                    res.ftp_transient = true;
                }
                if need_pass {
                    let mut pcmd = b"PASS ".to_vec();
                    pcmd.extend_from_slice(&pass);
                    ftp_send_cmd(sys_cell, ctrl, spec, &pcmd)?;
                    let (pcode, _) =
                        ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
                    if (400..500).contains(&pcode) {
                        res.ftp_transient = true;
                    }
                    if pcode == 332 {
                        if let Some(acct) = &spec.ftp_account {
                            if acct.iter().any(|&b| b == b'\r' || b == b'\n') {
                                keep_ctrl_open = false;
                                return Err(CURLE_BAD_FUNCTION_ARGUMENT);
                            }
                            let mut acmd = b"ACCT ".to_vec();
                            acmd.extend_from_slice(acct);
                            ftp_send_cmd(sys_cell, ctrl, spec, &acmd)?;
                            let (acode, _) = ftp_read_reply_logged(
                                sys_cell,
                                ctrl,
                                spec,
                                &mut ctrl_buf,
                                Some(&mut ftp_hdrs),
                            )?;
                            if acode != 230 && acode != 202 {
                                return Err(CURLE_FTP_WEIRD_PASS_REPLY);
                            }
                        } else {
                            return Err(CURLE_LOGIN_DENIED);
                        }
                    } else if !(200..300).contains(&pcode) {
                        return Err(CURLE_LOGIN_DENIED);
                    }
                } else if !(200..300).contains(&ucode) {
                    return Err(CURLE_LOGIN_DENIED);
                }
            }
            logged_in = true;

            if tls_active && !spec.ftp_ssl_control {
                ftp_send_cmd(sys_cell, ctrl, spec, b"PBSZ 0")?;
                let (pbsz_code, _) =
                    ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
                if !(200..300).contains(&pbsz_code) && (spec.ssl_reqd || url.scheme == b"ftps") {
                    return Err(CURLE_USE_SSL_FAILED);
                }
                ftp_send_cmd(sys_cell, ctrl, spec, b"PROT P")?;
                let (prot_code, _) =
                    ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
                if (200..300).contains(&prot_code) {
                    data_tls = true;
                } else if spec.ssl_reqd || url.scheme == b"ftps" {
                    return Err(CURLE_USE_SSL_FAILED);
                }
            }

            ftp_send_cmd(sys_cell, ctrl, spec, b"PWD")?;
            let (pcode, pwd_msg) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
            if pcode == 257 {
                entry_dir = match extract_ftp_pwd_path(&pwd_msg) {
                    Ok(p) => p,
                    Err(e) => {
                        keep_ctrl_open = false;
                        return Err(e);
                    }
                };
                if !entry_dir.starts_with(b"/") {
                    ftp_send_cmd(sys_cell, ctrl, spec, b"SYST")?;
                    if let Ok((215, syst_msg)) =
                        ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))
                    {
                        if syst_msg.windows(6).any(|w| w.eq_ignore_ascii_case(b"os/400")) {
                            ftp_send_cmd(sys_cell, ctrl, spec, b"SITE NAMEFMT 1")?;
                            let _ = ftp_read_reply_logged(
                                sys_cell,
                                ctrl,
                                spec,
                                &mut ctrl_buf,
                                Some(&mut ftp_hdrs),
                            );
                            ftp_send_cmd(sys_cell, ctrl, spec, b"PWD")?;
                            if let Ok((257, pwd2_msg)) = ftp_read_reply_logged(
                                sys_cell,
                                ctrl,
                                spec,
                                &mut ctrl_buf,
                                Some(&mut ftp_hdrs),
                            ) {
                                if let Ok(p2) = extract_ftp_pwd_path(&pwd2_msg) {
                                    entry_dir = p2;
                                }
                            }
                        }
                    }
                }
                cur_dir = entry_dir.clone();
            }
        }

        if cwd_dirs
            .iter()
            .any(|d| d.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0))
            || file_name.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0)
        {
            keep_ctrl_open = false;
            return Err(CURLE_URL_MALFORMAT);
        }

        ftp_run_quotes(
            sys_cell,
            ctrl,
            spec,
            &mut ctrl_buf,
            Some(&mut ftp_hdrs),
            FtpQuotePhase::Pre,
        )?;

        let is_ascii = match url.ftp_type {
            Some(b'I') => false,
            Some(b'A') => true,
            _ => spec.use_ascii || spec.list_only,
        };
        let desired_type = if is_ascii { b'A' } else { b'I' };
        let type_cmd = if is_ascii { b"TYPE A" } else { b"TYPE I" };
        let method_mode = spec.ftp_method.as_deref().map(ascii_lower);

        let target_arg = if matches!(method_mode.as_deref(), Some(b"nocwd")) {
            if !url.path.starts_with(b"//") && (cur_dir != entry_dir || has_cwdd) {
                let mut ccmd = b"CWD ".to_vec();
                ccmd.extend_from_slice(&entry_dir);
                ftp_send_cmd(sys_cell, ctrl, spec, &ccmd)?;
                let (ccode, _) = ftp_read_reply_logged(
                    sys_cell,
                    ctrl,
                    spec,
                    &mut ctrl_buf,
                    Some(&mut ftp_hdrs),
                )?;
                if !(200..300).contains(&ccode) {
                    return Err(CURLE_REMOTE_ACCESS_DENIED);
                }
                cur_dir = entry_dir.clone();
                has_cwdd = false;
            }
            percent_decode(url.path.strip_prefix(b"/").unwrap_or(&url.path))
        } else {
            let mut desired_cur = entry_dir.clone();
            for d in &cwd_dirs {
                if d == b"/" {
                    desired_cur = b"/".to_vec();
                } else {
                    if !desired_cur.ends_with(b"/") {
                        desired_cur.push(b'/');
                    }
                    desired_cur.extend_from_slice(d);
                }
            }
            if (!has_cwdd && !cwd_dirs.is_empty()) || cur_dir != desired_cur {
                let starts_at_root = cwd_dirs.first().map(|d| d.as_slice()) == Some(b"/");
                if !starts_at_root && (cur_dir != entry_dir || has_cwdd) {
                    let mut ccmd = b"CWD ".to_vec();
                    ccmd.extend_from_slice(&entry_dir);
                    ftp_send_cmd(sys_cell, ctrl, spec, &ccmd)?;
                    let (ccode, _) = ftp_read_reply_logged(
                        sys_cell,
                        ctrl,
                        spec,
                        &mut ctrl_buf,
                        Some(&mut ftp_hdrs),
                    )?;
                    if !(200..300).contains(&ccode) {
                        return Err(CURLE_REMOTE_ACCESS_DENIED);
                    }
                    cur_dir = entry_dir.clone();
                }
                if matches!(method_mode.as_deref(), Some(b"singlecwd")) {
                    if !cwd_dirs.is_empty() {
                        let mut joined = Vec::new();
                        for (idx, d) in cwd_dirs.iter().enumerate() {
                            if idx > 0 && !joined.ends_with(b"/") {
                                joined.push(b'/');
                            }
                            joined.extend_from_slice(d);
                        }
                        let mut cwd = b"CWD ".to_vec();
                        cwd.extend_from_slice(&joined);
                        ftp_send_cmd(sys_cell, ctrl, spec, &cwd)?;
                        let (mut ccode, _) = ftp_read_reply_logged(
                            sys_cell,
                            ctrl,
                            spec,
                            &mut ctrl_buf,
                            Some(&mut ftp_hdrs),
                        )?;
                        if !(200..300).contains(&ccode) && spec.ftp_create_dirs {
                            let mut mcmd = b"MKD ".to_vec();
                            mcmd.extend_from_slice(&joined);
                            let _ = ftp_send_cmd(sys_cell, ctrl, spec, &mcmd);
                            let _ = ftp_read_reply_logged(
                                sys_cell,
                                ctrl,
                                spec,
                                &mut ctrl_buf,
                                Some(&mut ftp_hdrs),
                            );
                            ftp_send_cmd(sys_cell, ctrl, spec, &cwd)?;
                            (ccode, _) = ftp_read_reply_logged(
                                sys_cell,
                                ctrl,
                                spec,
                                &mut ctrl_buf,
                                Some(&mut ftp_hdrs),
                            )?;
                        }
                        if !(200..300).contains(&ccode) {
                            return Err(CURLE_REMOTE_ACCESS_DENIED);
                        }
                        cur_dir = desired_cur;
                        has_cwdd = true;
                    }
                } else {
                    for d in &cwd_dirs {
                        let mut cwd = b"CWD ".to_vec();
                        cwd.extend_from_slice(d);
                        ftp_send_cmd(sys_cell, ctrl, spec, &cwd)?;
                        let (mut ccode, _) = ftp_read_reply_logged(
                            sys_cell,
                            ctrl,
                            spec,
                            &mut ctrl_buf,
                            Some(&mut ftp_hdrs),
                        )?;
                        if !(200..300).contains(&ccode) && spec.ftp_create_dirs {
                            let mut mcmd = b"MKD ".to_vec();
                            mcmd.extend_from_slice(d);
                            let _ = ftp_send_cmd(sys_cell, ctrl, spec, &mcmd);
                            let _ = ftp_read_reply_logged(
                                sys_cell,
                                ctrl,
                                spec,
                                &mut ctrl_buf,
                                Some(&mut ftp_hdrs),
                            );
                            ftp_send_cmd(sys_cell, ctrl, spec, &cwd)?;
                            (ccode, _) = ftp_read_reply_logged(
                                sys_cell,
                                ctrl,
                                spec,
                                &mut ctrl_buf,
                                Some(&mut ftp_hdrs),
                            )?;
                        }
                        if !(200..300).contains(&ccode) {
                            return Err(CURLE_REMOTE_ACCESS_DENIED);
                        }
                    }
                    cur_dir = desired_cur;
                    has_cwdd = true;
                }
            }
            file_name
        };

        let mut ftp_mdtm_ts: Option<i64> = None;
        let need_mdtm = (spec.time_cond_raw.is_some()
            || (spec.remote_time && spec.upload_file.is_none()))
            && !target_arg.is_empty()
            && !is_dir;
        if need_mdtm && !spec.head {
            let mut mcmd = b"MDTM ".to_vec();
            mcmd.extend_from_slice(&target_arg);
            ftp_send_cmd(sys_cell, ctrl, spec, &mcmd)?;
            if let Ok((213, mmsg)) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))
            {
                if let Some(ts) = mmsg
                    .splitn(2, |&b| b == b' ')
                    .nth(1)
                    .and_then(parse_ftp_mdtm_unix)
                {
                    ftp_mdtm_ts = Some(ts);
                    if let Some(tc_raw) = &spec.time_cond_raw {
                        if let Some((is_unmod, cond_ts)) = parse_time_cond(tc_raw) {
                            let skip = if is_unmod { ts >= cond_ts } else { ts <= cond_ts };
                            if skip {
                                res.dump_only_headers = core::mem::take(&mut ftp_hdrs);
                                return Ok((connect_headers_dump.clone(), Vec::new()));
                            }
                        }
                    }
                }
            }
        }

        if spec.head {
            let mut hdr = connect_headers_dump.clone();
            if !target_arg.is_empty() {
                if let Some(ts) = ftp_mdtm_ts {
                    hdr.extend_from_slice(b"Last-Modified: ");
                    hdr.extend_from_slice(&format_http_date(ts));
                    hdr.extend_from_slice(b"\r\n");
                } else {
                    let mut mcmd = b"MDTM ".to_vec();
                    mcmd.extend_from_slice(&target_arg);
                    ftp_send_cmd(sys_cell, ctrl, spec, &mcmd)?;
                    if let Ok((213, mmsg)) = ftp_read_reply(sys_cell, ctrl, spec, &mut ctrl_buf) {
                        if let Some(ts) = mmsg
                            .splitn(2, |&b| b == b' ')
                            .nth(1)
                            .and_then(format_ftp_mdtm_rfc1123)
                        {
                            hdr.extend_from_slice(b"Last-Modified: ");
                            hdr.extend_from_slice(&ts);
                            hdr.extend_from_slice(b"\r\n");
                        }
                    }
                }
                ftp_send_cmd(sys_cell, ctrl, spec, type_cmd)?;
                let (tcode, _) = ftp_read_reply(sys_cell, ctrl, spec, &mut ctrl_buf)?;
                if !(200..300).contains(&tcode) {
                    keep_ctrl_open = false;
                    return Err(CURLE_FTP_COULDNT_SET_TYPE);
                }
                let mut scmd = b"SIZE ".to_vec();
                scmd.extend_from_slice(&target_arg);
                ftp_send_cmd(sys_cell, ctrl, spec, &scmd)?;
                let (scode, smsg) = ftp_read_reply(sys_cell, ctrl, spec, &mut ctrl_buf)?;
                if scode == 213 {
                    let sz_txt = smsg.splitn(2, |&b| b == b' ').nth(1).unwrap_or(b"0");
                    hdr.extend_from_slice(b"Content-Length: ");
                    hdr.extend_from_slice(trim_ascii(sz_txt));
                    hdr.extend_from_slice(b"\r\n");
                }
                hdr.extend_from_slice(b"Accept-ranges: bytes\r\n");
                let _ = ftp_send_cmd(sys_cell, ctrl, spec, b"REST 0");
                let _ = ftp_read_reply(sys_cell, ctrl, spec, &mut ctrl_buf);
            }
            ftp_run_quotes(
                sys_cell,
                ctrl,
                spec,
                &mut ctrl_buf,
                None,
                FtpQuotePhase::Post,
            )?;
            return Ok((hdr, Vec::new()));
        }

        if let Some(up_path) = &spec.upload_file {
            let mut full_payload =
                read_input_or_stdin(up_path, *sys_cell.borrow_mut()).map_err(|_| CURLE_READ_ERROR)?;
            if spec.crlf || is_ascii {
                full_payload = convert_lf_to_crlf(&full_payload);
            }
            let up_pret = [
                if spec.append || resolved_continue_at.filter(|&o| o > 0).is_some() {
                    b"APPE ".as_slice()
                } else {
                    b"STOR ".as_slice()
                },
                &target_arg,
            ]
            .concat();
            let dchan = ftp_open_data_conn(
                sys_cell,
                ctrl,
                ctrl_ip,
                &conn_host,
                url,
                spec,
                &mut ctrl_buf,
                &mut connect_headers_dump,
                &mut ftp_hdrs,
                &mut epsv_supported,
                &mut eprt_supported,
                Some(&up_pret),
                res,
            )?;
            if fresh_login || last_type != Some(desired_type) {
                ftp_send_cmd(sys_cell, ctrl, spec, type_cmd)?;
                let (tcode, _) = ftp_read_reply_logged(
                    sys_cell,
                    ctrl,
                    spec,
                    &mut ctrl_buf,
                    Some(&mut ftp_hdrs),
                )?;
                if !(200..300).contains(&tcode) {
                    keep_ctrl_open = false;
                    return Err(CURLE_FTP_COULDNT_SET_TYPE);
                }
                last_type = Some(desired_type);
            }
            let resume_off = if let Some(off) = resolved_continue_at {
                off as usize
            } else if spec.continue_auto {
                let mut scmd = b"SIZE ".to_vec();
                scmd.extend_from_slice(&target_arg);
                let _ = ftp_send_cmd(sys_cell, ctrl, spec, &scmd);
                match ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs)) {
                    Ok((213, smsg)) => smsg
                        .splitn(2, |&b| b == b' ')
                        .nth(1)
                        .and_then(parse_u64_ascii)
                        .unwrap_or(0) as usize,
                    _ => 0,
                }
            } else {
                0
            };
            let payload = if resume_off > 0 {
                if resume_off > full_payload.len() {
                    keep_ctrl_open = false;
                    return Err(CURLE_READ_ERROR);
                }
                &full_payload[resume_off..]
            } else {
                full_payload.as_slice()
            };
            if spec.ftp_create_dirs && matches!(method_mode.as_deref(), Some(b"nocwd")) {
                let mut pos = 0usize;
                while let Some(rel) = target_arg[pos..].iter().position(|&b| b == b'/') {
                    let dir = &target_arg[..pos + rel];
                    if !dir.is_empty() {
                        let mut mcmd = b"MKD ".to_vec();
                        mcmd.extend_from_slice(dir);
                        let _ = ftp_send_cmd(sys_cell, ctrl, spec, &mcmd);
                        let _ = ftp_read_reply_logged(
                            sys_cell,
                            ctrl,
                            spec,
                            &mut ctrl_buf,
                            Some(&mut ftp_hdrs),
                        );
                    }
                    pos += rel + 1;
                }
            }
            if resume_off > 0 && payload.is_empty() {
                drop(dchan);
                ftp_run_quotes(
                    sys_cell,
                    ctrl,
                    spec,
                    &mut ctrl_buf,
                    Some(&mut ftp_hdrs),
                    FtpQuotePhase::Post,
                )?;
                res.dump_only_headers = core::mem::take(&mut ftp_hdrs);
                return Ok((connect_headers_dump.clone(), Vec::new()));
            }
            ftp_run_quotes(
                sys_cell,
                ctrl,
                spec,
                &mut ctrl_buf,
                Some(&mut ftp_hdrs),
                FtpQuotePhase::PreData,
            )?;
            let mut cmd = if spec.append || resume_off > 0 {
                b"APPE ".to_vec()
            } else {
                b"STOR ".to_vec()
            };
            cmd.extend_from_slice(&target_arg);
            ftp_send_cmd(sys_cell, ctrl, spec, &cmd)?;
            let (code1, _) = ftp_read_reply_logged(
                sys_cell,
                ctrl,
                spec,
                &mut ctrl_buf,
                Some(&mut ftp_hdrs),
            )?;
            if code1 != 150 && code1 != 125 {
                if (400..500).contains(&code1) {
                    res.ftp_transient = true;
                }
                return Err(if code1 == 552 {
                    CURLE_REMOTE_DISK_FULL
                } else {
                    CURLE_UPLOAD_FAILED
                });
            }
            let mut data_t = ftp_accept_data_chan(
                sys_cell,
                dchan,
                ctrl,
                spec,
                &mut ctrl_buf,
                Some(&mut ftp_hdrs),
                io_timeout,
                transfer_start_us,
                data_tls,
                &url.host,
            )?;
            let write_res = data_t.write_all(payload);
            data_t.close_cleanly();
            drop(data_t);
            write_res.map_err(|_| CURLE_SEND_ERROR)?;
            res.size_upload = payload.len();
            let (code2, _) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
            if code2 != 226 && code2 != 250 {
                if (400..500).contains(&code2) {
                    res.ftp_transient = true;
                }
                return Err(if code2 == 552 {
                    CURLE_REMOTE_DISK_FULL
                } else {
                    CURLE_UPLOAD_FAILED
                });
            }
            ftp_run_quotes(
                sys_cell,
                ctrl,
                spec,
                &mut ctrl_buf,
                Some(&mut ftp_hdrs),
                FtpQuotePhase::Post,
            )?;
            res.dump_only_headers = core::mem::take(&mut ftp_hdrs);
            return Ok((connect_headers_dump.clone(), Vec::new()));
        }

        if is_dir {
            let list_base = if matches!(method_mode.as_deref(), Some(b"nocwd")) {
                if target_arg.len() > 1 {
                    target_arg.strip_suffix(b"/").unwrap_or(&target_arg)
                } else {
                    target_arg.as_slice()
                }
            } else {
                b"".as_slice()
            };
            let mut lcmd = if spec.list_only {
                b"NLST".to_vec()
            } else {
                b"LIST".to_vec()
            };
            if !list_base.is_empty() {
                lcmd.push(b' ');
                lcmd.extend_from_slice(list_base);
            }
            let dchan = ftp_open_data_conn(
                sys_cell,
                ctrl,
                ctrl_ip,
                &conn_host,
                url,
                spec,
                &mut ctrl_buf,
                &mut connect_headers_dump,
                &mut ftp_hdrs,
                &mut epsv_supported,
                &mut eprt_supported,
                Some(&lcmd),
                res,
            )?;
            if fresh_login || last_type != Some(b'A') {
                ftp_send_cmd(sys_cell, ctrl, spec, b"TYPE A")?;
                let (tcode, _) = ftp_read_reply_logged(
                    sys_cell,
                    ctrl,
                    spec,
                    &mut ctrl_buf,
                    Some(&mut ftp_hdrs),
                )?;
                if !(200..300).contains(&tcode) {
                    keep_ctrl_open = false;
                    return Err(CURLE_FTP_COULDNT_SET_TYPE);
                }
                last_type = Some(b'A');
            }
            ftp_run_quotes(
                sys_cell,
                ctrl,
                spec,
                &mut ctrl_buf,
                Some(&mut ftp_hdrs),
                FtpQuotePhase::PreData,
            )?;
            ftp_send_cmd(sys_cell, ctrl, spec, &lcmd)?;
            let (code1, _) = ftp_read_reply_logged(
                sys_cell,
                ctrl,
                spec,
                &mut ctrl_buf,
                Some(&mut ftp_hdrs),
            )?;
            if code1 != 150 && code1 != 125 {
                if spec.list_only && code1 == 450 {
                    ftp_run_quotes(
                        sys_cell,
                        ctrl,
                        spec,
                        &mut ctrl_buf,
                        Some(&mut ftp_hdrs),
                        FtpQuotePhase::Post,
                    )?;
                    res.dump_only_headers = core::mem::take(&mut ftp_hdrs);
                    return Ok((connect_headers_dump.clone(), Vec::new()));
                }
                if (400..500).contains(&code1) {
                    res.ftp_transient = true;
                }
                return Err(if code1 == 530 {
                    CURLE_REMOTE_ACCESS_DENIED
                } else {
                    CURLE_FTP_COULDNT_RETR_FILE
                });
            }
            let mut data_t = ftp_accept_data_chan(
                sys_cell,
                dchan,
                ctrl,
                spec,
                &mut ctrl_buf,
                Some(&mut ftp_hdrs),
                io_timeout,
                transfer_start_us,
                data_tls,
                &url.host,
            )?;
            let mut out = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                if let Some(rem) = remaining_ms(*sys_cell.borrow(), transfer_start_us, spec.max_time_ms) {
                    if rem == 0 {
                        return Err(CURLE_OPERATION_TIMEDOUT);
                    }
                    if let Some(dfd) = data_t.raw_fd() {
                        let _ = sys_cell.borrow_mut().net_set_timeout_ms(dfd, rem, rem);
                    }
                }
                match data_t.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) => return Err(map_sock_err(e)),
                }
            }
            data_t.close_cleanly();
            drop(data_t);
            let (code2, _) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
            if code2 != 226 && code2 != 250 {
                if (400..500).contains(&code2) {
                    res.ftp_transient = true;
                }
                return Err(CURLE_FTP_COULDNT_RETR_FILE);
            }
            ftp_run_quotes(
                sys_cell,
                ctrl,
                spec,
                &mut ctrl_buf,
                Some(&mut ftp_hdrs),
                FtpQuotePhase::Post,
            )?;
            res.size_download = out.len();
            res.size_delivered = out.len();
            res.dump_only_headers = core::mem::take(&mut ftp_hdrs);
            return Ok((connect_headers_dump.clone(), out));
        }

        // File download (EPSV/PASV/PORT, TYPE I/A, optional SIZE/REST, RETR)
        let retr_pret = [b"RETR ".as_slice(), &target_arg].concat();
        let dchan = ftp_open_data_conn(
            sys_cell,
            ctrl,
            ctrl_ip,
            &conn_host,
            url,
            spec,
            &mut ctrl_buf,
            &mut connect_headers_dump,
            &mut ftp_hdrs,
            &mut epsv_supported,
            &mut eprt_supported,
            Some(&retr_pret),
            res,
        )?;

        let ftp_range: Option<(Option<i64>, Option<u64>)> = if let Some(rr) = &spec.raw_range {
            match parse_ftp_curl_range(rr) {
                Ok(r) => Some(r),
                Err(_) => {
                    res.dump_only_headers = core::mem::take(&mut ftp_hdrs);
                    return Ok((connect_headers_dump.clone(), Vec::new()));
                }
            }
        } else {
            None
        };

        if fresh_login || last_type != Some(desired_type) {
            ftp_send_cmd(sys_cell, ctrl, spec, type_cmd)?;
            let (tcode, _) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
            if !(200..300).contains(&tcode) {
                keep_ctrl_open = false;
                return Err(CURLE_FTP_COULDNT_SET_TYPE);
            }
            last_type = Some(desired_type);
        }

        ftp_run_quotes(
            sys_cell,
            ctrl,
            spec,
            &mut ctrl_buf,
            Some(&mut ftp_hdrs),
            FtpQuotePhase::PreData,
        )?;

        let need_size = (!is_ascii && !spec.ignore_content_length)
            || resolved_continue_at.is_some()
            || spec.continue_auto
            || spec.max_filesize.is_some()
            || matches!(ftp_range, Some((Some(f), _)) if f < 0)
            || matches!(ftp_range, Some((_, Some(_))));
        let mut remote_size: Option<u64> = None;
        if need_size {
            let mut scmd = b"SIZE ".to_vec();
            scmd.extend_from_slice(&target_arg);
            let _ = ftp_send_cmd(sys_cell, ctrl, spec, &scmd);
            if let Ok((213, smsg)) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))
            {
                if let Some(sz) = smsg.splitn(2, |&b| b == b' ').nth(1).and_then(parse_u64_ascii) {
                    remote_size = Some(sz);
                    if let Some(max_f) = spec.max_filesize {
                        if sz > max_f {
                            return Err(CURLE_FILESIZE_EXCEEDED);
                        }
                    }
                }
            }
        }

        let rest_offset = match ftp_range {
            Some((Some(f), _)) if f < 0 => {
                let suffix = f.unsigned_abs();
                remote_size.map(|sz| sz.saturating_sub(suffix))
            }
            Some((Some(f), _)) if f > 0 => Some(f as u64),
            _ => resolved_continue_at.filter(|&o| o > 0),
        };
        if let Some(off) = rest_offset {
            if let Some(sz) = remote_size {
                if off > sz {
                    return Err(CURLE_BAD_DOWNLOAD_RESUME);
                }
                if off == sz {
                    res.dump_only_headers = core::mem::take(&mut ftp_hdrs);
                    return Ok((connect_headers_dump.clone(), Vec::new()));
                }
            }
            let rcmd = format!("REST {off}").into_bytes();
            ftp_send_cmd(sys_cell, ctrl, spec, &rcmd)?;
            let _ = ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs));
        }

        let mut rcmd = b"RETR ".to_vec();
        rcmd.extend_from_slice(&target_arg);
        ftp_send_cmd(sys_cell, ctrl, spec, &rcmd)?;
        let (code1, _) =
            ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
        if code1 != 150 && code1 != 125 {
            if (400..500).contains(&code1) {
                res.ftp_transient = true;
            }
            return Err(if code1 == 530 {
                CURLE_REMOTE_ACCESS_DENIED
            } else if code1 == 550 {
                CURLE_REMOTE_FILE_NOT_FOUND
            } else {
                CURLE_FTP_COULDNT_RETR_FILE
            });
        }

        let range_limit = match ftp_range {
            Some((_, Some(max_dl))) => {
                if let Some(sz) = remote_size {
                    let avail = sz.saturating_sub(rest_offset.unwrap_or(0));
                    Some(max_dl.min(avail) as usize)
                } else {
                    Some(max_dl as usize)
                }
            }
            _ => None,
        };
        let mut data_t = ftp_accept_data_chan(
            sys_cell,
            dchan,
            ctrl,
            spec,
            &mut ctrl_buf,
            Some(&mut ftp_hdrs),
            io_timeout,
            transfer_start_us,
            data_tls,
            &url.host,
        )?;
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        let mut aborted_early = false;
        loop {
            if let Some(rem) = remaining_ms(*sys_cell.borrow(), transfer_start_us, spec.max_time_ms) {
                if rem == 0 {
                    return Err(CURLE_OPERATION_TIMEDOUT);
                }
                if let Some(dfd) = data_t.raw_fd() {
                    let _ = sys_cell.borrow_mut().net_set_timeout_ms(dfd, rem, rem);
                }
            }
            match data_t.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if let Some(max_f) = spec.max_filesize {
                        if out.len() as u64 > max_f {
                            return Err(CURLE_FILESIZE_EXCEEDED);
                        }
                    }
                    if let Some(lim) = range_limit {
                        if out.len() >= lim {
                            out.truncate(lim);
                            let _ = ftp_send_cmd(sys_cell, ctrl, spec, b"ABOR");
                            data_t.close_cleanly();
                            data_t = Transport::Closed;
                            if let Ok((acode, _)) = ftp_read_reply_logged(
                                sys_cell,
                                ctrl,
                                spec,
                                &mut ctrl_buf,
                                Some(&mut ftp_hdrs),
                            ) {
                                if acode == 426 {
                                    let _ = ftp_read_reply_logged(
                                        sys_cell,
                                        ctrl,
                                        spec,
                                        &mut ctrl_buf,
                                        Some(&mut ftp_hdrs),
                                    );
                                }
                            }
                            keep_ctrl_open = false;
                            aborted_early = true;
                            break;
                        }
                    }
                }
                Err(e) => return Err(map_sock_err(e)),
            }
        }
        if !aborted_early {
            data_t.close_cleanly();
            drop(data_t);
            let (code2, _) =
                ftp_read_reply_logged(sys_cell, ctrl, spec, &mut ctrl_buf, Some(&mut ftp_hdrs))?;
            if code2 != 226 && code2 != 250 {
                if (400..500).contains(&code2) {
                    res.ftp_transient = true;
                }
                return Err(CURLE_FTP_COULDNT_RETR_FILE);
            }
        }
        if !is_ascii && ftp_range.is_none() {
            if let Some(sz) = remote_size {
                let expected = sz.saturating_sub(rest_offset.unwrap_or(0));
                if (out.len() as u64) < expected {
                    keep_ctrl_open = false;
                    res.partial_body = out;
                    return Err(CURLE_PARTIAL_FILE);
                }
            }
        }
        if let Some(lim) = range_limit {
            if out.len() > lim {
                out.truncate(lim);
            }
        }

        ftp_run_quotes(
            sys_cell,
            ctrl,
            spec,
            &mut ctrl_buf,
            Some(&mut ftp_hdrs),
            FtpQuotePhase::Post,
        )?;
        if spec.remote_time {
            res.remote_mtime = ftp_mdtm_ts;
        }
        res.size_download = out.len();
        res.size_delivered = out.len();
        res.dump_only_headers = core::mem::take(&mut ftp_hdrs);
        Ok((connect_headers_dump.clone(), out))
    })();

    let status_code = result.as_ref().err().copied().unwrap_or(CURLE_OK);
    let ctl_valid = logged_in
        && matches!(
            status_code,
            CURLE_OK
                | CURLE_BAD_DOWNLOAD_RESUME
                | CURLE_FTP_WEIRD_PASV_REPLY
                | CURLE_FTP_PORT_FAILED
                | CURLE_FTP_ACCEPT_FAILED
                | 12
                | CURLE_FTP_COULDNT_SET_TYPE
                | CURLE_FTP_COULDNT_RETR_FILE
                | CURLE_UPLOAD_FAILED
                | CURLE_REMOTE_ACCESS_DENIED
                | CURLE_REMOTE_DISK_FULL
                | CURLE_FILESIZE_EXCEEDED
                | CURLE_REMOTE_FILE_NOT_FOUND
                | CURLE_WRITE_ERROR
        );
    if ctl_valid {
        if let Some(mut ac) = ac_opt {
            ac.ftp_state = Some(FtpSession {
                entry_dir,
                cur_dir,
                ctrl_ip,
                ctrl_buf,
                creds: creds_key,
                last_type,
                epsv_supported,
                eprt_supported,
                has_cwdd,
                data_tls,
            });
            if keep_ctrl_open {
                store_conn(conn_pool, ac);
            } else {
                ac.close_cleanly();
            }
        }
    } else if let Some(mut ac) = ac_opt {
        ac.transport.close_cleanly();
    }
    result
}

fn proto_transfer<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    spec: &TransferSpec,
    url: &ParsedUrl,
    res: &mut TransferResult,
    conn_pool: &mut Vec<ActiveConn<'a, 's>>,
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let effective_login_opts = spec.login_options.as_deref().or(url.auth_param.as_deref());
    validate_sasl_login_options(effective_login_opts)?;

    let is_imap = matches!(url.scheme.as_slice(), b"imap" | b"imaps");
    let is_tls = matches!(url.scheme.as_slice(), b"imaps" | b"pop3s" | b"smtps" | b"wss");
    let cred = resolve_user_creds(*sys_cell.borrow(), spec, url)?;
    let imap_auth_identity = if is_imap {
        let mut id = Vec::new();
        if let Some(ref c) = cred {
            id.extend_from_slice(c);
        }
        id.push(0);
        if let Some(ref ob) = spec.oauth2_bearer {
            id.extend_from_slice(ob);
        }
        id.push(0);
        if let Some(ref az) = spec.sasl_authzid {
            id.extend_from_slice(az);
        }
        id.push(0);
        if let Some(lo) = effective_login_opts {
            id.extend_from_slice(lo);
        }
        Some(id)
    } else {
        None
    };
    let desired_key = if is_imap && !spec.no_keepalive {
        desired_conn_key_with_auth(*sys_cell.borrow(), spec, url, imap_auth_identity.clone())
    } else {
        None
    };
    let matched_imap = if is_imap {
        desired_key
            .as_ref()
            .and_then(|dk| take_matching_conn(conn_pool, dk, true, None))
    } else {
        None
    };

    let (mut conn_key, mut transport, peer_ip, peer_port, mut imap_sess_opt) =
        if let Some(ac) = matched_imap {
            (ac.key, ac.transport, ac.peer_ip, ac.peer_port, ac.imap_state)
        } else {
            let mut dummy_hdrs = Vec::new();
            let (mut k, t, ip, port, _, _, _) =
                connect_raw_transport(sys_cell, spec, url, is_tls, res, &mut dummy_hdrs)?;
            k.auth_identity = imap_auth_identity.clone();
            let sess_init = if is_imap {
                Some(ImapSession {
                    tag_prefix: b'A' + (res.num_connects.saturating_sub(1).min(25) as u8),
                    ..Default::default()
                })
            } else {
                None
            };
            (k, t, ip, port, sess_init)
        };
    let _ = &mut conn_key;
    res.remote_ip = peer_ip.clone();
    res.remote_port = peer_port;
    res.scheme = url.scheme.clone();
    res.url_effective = url.effective_url();

    let user_pass_owned: Option<(Vec<u8>, Vec<u8>)> = cred.map(|c| {
        if let Some(pos) = c.iter().position(|&b| b == b':') {
            (c[..pos].to_vec(), c[pos + 1..].to_vec())
        } else {
            (c, Vec::new())
        }
    });
    let up_ref = user_pass_owned
        .as_ref()
        .map(|(u, p)| (u.as_slice(), p.as_slice()));

    let custom_req = spec.method.as_deref();
    let user_hdrs = expand_user_headers(*sys_cell.borrow_mut(), &spec.headers)?;

    let is_mail = matches!(url.scheme.as_slice(), b"smtp" | b"smtps" | b"imap" | b"imaps");
    let mut deferred_upload_err: Option<i32> = None;
    let mut upload_opt = if is_mail && !spec.form_items.is_empty() {
        let (body, derr) = build_smtp_imap_mime_body(
            *sys_cell.borrow_mut(),
            &spec.form_items,
            &user_hdrs,
        )?;
        deferred_upload_err = derr;
        Some(body)
    } else if let Some(up_path) = &spec.upload_file {
        Some(read_input_or_stdin(up_path, *sys_cell.borrow_mut()).map_err(|_| CURLE_READ_ERROR)?)
    } else if !spec.data_items.is_empty() {
        let mut d = Vec::new();
        for item in &spec.data_items {
            d.extend_from_slice(&read_data_spec_bytes(*sys_cell.borrow_mut(), item)?);
        }
        Some(d)
    } else if url.scheme == b"telnet" && !sys_cell.borrow().is_tty(0) {
        let mut d = Vec::new();
        let mut tmp = [0u8; 4096];
        while let Ok(n) = sys_cell.borrow_mut().read_stdin(&mut tmp) {
            if n == 0 {
                break;
            }
            d.extend_from_slice(&tmp[..n]);
        }
        if d.is_empty() { None } else { Some(d) }
    } else {
        None
    };
    if spec.crlf && matches!(url.scheme.as_slice(), b"smtp" | b"smtps") {
        if let Some(u) = upload_opt.take() {
            upload_opt = Some(convert_lf_to_crlf(&u));
        }
    }

    let out: Result<(Vec<u8>, Vec<u8>), i32> = {
        let mut adapter = TransportProtoAdapter {
            transport: &mut transport,
            sys_cell,
            spec,
        };
            let effective_login_opts = spec.login_options.as_deref().or(url.auth_param.as_deref());
            match url.scheme.as_slice() {
                b"dict" => run_dict(&mut adapter, &url.path).map(|b| (Vec::new(), b)),
                b"gopher" => {
                    run_gopher(&mut adapter, &url.path, url.query.as_deref()).map(|b| (Vec::new(), b))
                }
                b"telnet" => {
                    match run_telnet(
                        &mut adapter,
                        upload_opt.as_deref(),
                        &spec.telnet_options,
                        spec.max_filesize,
                    ) {
                        Ok((b, None)) => Ok((Vec::new(), b)),
                        Ok((b, Some(err_code))) => {
                            res.partial_body = b;
                            Err(err_code)
                        }
                        Err(e) => Err(e),
                    }
                }
                b"mqtt" => run_mqtt(
                    &mut adapter,
                    &url.path,
                    up_ref,
                    upload_opt.as_deref(),
                    spec.max_filesize,
                )
                .map(|b| (Vec::new(), b)),
                b"pop3" | b"pop3s" => run_pop3(
                    &mut adapter,
                    &url.path,
                    &url.host,
                    url.port,
                    is_tls,
                    spec.ssl_try,
                    spec.ssl_reqd,
                    up_ref,
                    custom_req,
                    spec.list_only,
                    effective_login_opts,
                    spec.sasl_authzid.as_deref(),
                    spec.oauth2_bearer.as_deref(),
                    spec.sasl_ir,
                )
                .map(|b| (Vec::new(), b)),
                b"smtp" | b"smtps" => run_smtp(
                    &mut adapter,
                    &url.path,
                    &url.host,
                    url.port,
                    is_tls,
                    spec.ssl_try,
                    spec.ssl_reqd,
                    up_ref,
                    spec.mail_from.as_deref(),
                    &spec.mail_rcpt,
                    spec.mail_rcpt_allowfails,
                    upload_opt.as_deref(),
                    deferred_upload_err,
                    custom_req,
                    effective_login_opts,
                    spec.sasl_authzid.as_deref(),
                    spec.oauth2_bearer.as_deref(),
                    spec.sasl_ir,
                )
                .map(|b| (Vec::new(), b)),
                b"imap" | b"imaps" => {
                    if let Some(derr) = deferred_upload_err {
                        Err(derr)
                    } else {
                        let sess = imap_sess_opt.as_mut().unwrap();
                        run_imap_session(
                            &mut adapter,
                            &url.path,
                            url.query.as_deref(),
                            &url.host,
                            url.port,
                            is_tls,
                            spec.ssl_try,
                            spec.ssl_reqd,
                            up_ref,
                            custom_req,
                            upload_opt.as_deref(),
                            spec.upload_flags.as_deref(),
                            effective_login_opts,
                            spec.sasl_authzid.as_deref(),
                            spec.oauth2_bearer.as_deref(),
                            spec.sasl_ir,
                            sess,
                            !spec.no_keepalive,
                        )
                        .map(|b| (Vec::new(), b))
                    }
                }
            b"rtsp" => run_rtsp(
                &mut adapter,
                &url.effective_url(),
                custom_req.unwrap_or(b"OPTIONS"),
                &user_hdrs,
                upload_opt.as_deref().unwrap_or(b""),
            ),
            b"ws" | b"wss" => run_ws(
                &mut adapter,
                &url.host_header(),
                &url.request_uri(),
                upload_opt.as_deref(),
            ),
            _ => Err(CURLE_UNSUPPORTED_PROTOCOL),
        }
    };
    if is_imap {
        if let Some(sess) = &imap_sess_opt {
            res.dump_only_headers = sess.hdr_log.clone();
        }
    }
    if is_imap && !spec.no_keepalive && out.is_ok() {
        store_conn(
            conn_pool,
            ActiveConn {
                key: conn_key,
                transport,
                peer_ip,
                peer_port,
                local_ip: res.local_ip.clone(),
                local_port: res.local_port,
                peer_http_10: false,
                imap_state: imap_sess_opt,
                ftp_state: None,
            },
        );
    } else {
        transport.close_cleanly();
    }
    if let Ok((_, ref b)) = out {
        res.size_download = b.len();
        res.size_delivered = b.len();
    }
    out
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
        let upload_payload = if let Some(up_path) = &spec.upload_file {
            Some(read_input_or_stdin(up_path, sys).map_err(|_| CURLE_READ_ERROR)?)
        } else {
            None
        };
        let mut filename = percent_decode(url.path.strip_prefix(b"/").unwrap_or(&url.path));
        if is_upload && (filename.is_empty() || filename.ends_with(b"/")) {
            if let Some(up_path) = &spec.upload_file {
                let base = up_path
                    .rsplit(|&b| b == b'/' || b == b'\\')
                    .next()
                    .unwrap_or(up_path);
                if !base.is_empty() && base != b"-" {
                    filename.extend_from_slice(base);
                }
            }
        }
        let mode: &[u8] = if let Some(m) = &url.tftp_mode {
            m.as_slice()
        } else if spec.use_ascii {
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
        if filename.len() > 512 || req.len() > spec.tftp_blksize {
            return Err(CURLE_TFTP_ILLEGAL);
        }
        if !spec.tftp_no_options {
            let tsize = upload_payload.as_ref().map(|p| p.len()).unwrap_or(0);
            req.extend_from_slice(b"tsize\0");
            req.extend_from_slice(format!("{tsize}").as_bytes());
            req.push(0);
            req.extend_from_slice(b"blksize\0");
            req.extend_from_slice(format!("{}", spec.tftp_blksize).as_bytes());
            req.push(0);
            let t_ms = if spec.max_time_ms > 0 {
                spec.connect_timeout_ms.min(spec.max_time_ms)
            } else {
                spec.connect_timeout_ms
            };
            let total_s = if t_ms > 0 && t_ms < 3_600_000 {
                (t_ms + 500) / 1000
            } else {
                15
            };
            let retry_max = (total_s / 5).clamp(3, 50);
            let tout = (total_s / retry_max).clamp(1, 255);
            req.extend_from_slice(b"timeout\0");
            req.extend_from_slice(format!("{tout}").as_bytes());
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
            let payload = upload_payload.ok_or(CURLE_READ_ERROR)?;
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
    if spec.remote_time {
        res.remote_mtime = Some(st.mtime_sec);
    }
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
                    if stop_opt.is_none() {
                        return Err(CURLE_BAD_DOWNLOAD_RESUME);
                    }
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

struct WoUrlParts {
    scheme: Vec<u8>,
    user: Vec<u8>,
    password: Vec<u8>,
    options: Vec<u8>,
    host: Vec<u8>,
    port: Vec<u8>,
    path: Vec<u8>,
    query: Vec<u8>,
    fragment: Vec<u8>,
    zoneid: Vec<u8>,
}

fn parse_wo_url_parts(raw: &[u8]) -> Option<WoUrlParts> {
    if raw.is_empty() || raw.iter().any(|&b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let mut parts = WoUrlParts {
        scheme: Vec::new(),
        user: Vec::new(),
        password: Vec::new(),
        options: Vec::new(),
        host: Vec::new(),
        port: Vec::new(),
        path: b"/".to_vec(),
        query: Vec::new(),
        fragment: Vec::new(),
        zoneid: Vec::new(),
    };
    let rest = if let Some(pos) = raw.windows(3).position(|w| w == b"://") {
        let sch = &raw[..pos];
        if sch.is_empty()
            || !sch[0].is_ascii_alphabetic()
            || !sch
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return None;
        }
        parts.scheme = ascii_lower(sch);
        &raw[pos + 3..]
    } else if raw.len() >= 5 && raw[..5].eq_ignore_ascii_case(b"file:") {
        parts.scheme = b"file".to_vec();
        let af = &raw[5..];
        let p = af.strip_prefix(b"//").unwrap_or(af);
        parts.path = p.to_vec();
        return Some(parts);
    } else {
        parts.scheme = b"http".to_vec();
        raw
    };
    let (before_frag, frag) = match rest.iter().position(|&b| b == b'#') {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    if let Some(f) = frag {
        parts.fragment = f.to_vec();
    }
    let (before_q, q) = match before_frag.iter().position(|&b| b == b'?') {
        Some(i) => (&before_frag[..i], Some(&before_frag[i + 1..])),
        None => (before_frag, None),
    };
    if let Some(qv) = q {
        parts.query = qv.to_vec();
    }
    if parts.scheme == b"file" {
        parts.path = if before_q.is_empty() {
            b"/".to_vec()
        } else {
            before_q.to_vec()
        };
        return Some(parts);
    }
    let (auth, path) = match before_q.iter().position(|&b| b == b'/') {
        Some(i) => (&before_q[..i], &before_q[i..]),
        None => (before_q, b"/".as_slice()),
    };
    parts.path = path.to_vec();
    let hostport = if let Some(at) = auth.iter().rposition(|&b| b == b'@') {
        let userinfo = &auth[..at];
        let (up, opts) = if let Some(sc) = userinfo.iter().position(|&b| b == b';') {
            (&userinfo[..sc], Some(&userinfo[sc + 1..]))
        } else {
            (userinfo, None)
        };
        if let Some(o) = opts {
            parts.options = o.to_vec();
        }
        if let Some(col) = up.iter().position(|&b| b == b':') {
            parts.user = up[..col].to_vec();
            parts.password = up[col + 1..].to_vec();
        } else {
            parts.user = up.to_vec();
        }
        &auth[at + 1..]
    } else {
        auth
    };
    if hostport.is_empty() {
        return None;
    }
    if hostport.starts_with(b"[") {
        let close = hostport.iter().position(|&b| b == b']')?;
        let inner = &hostport[1..close];
        if let Some(pct) = inner.windows(3).position(|w| w.eq_ignore_ascii_case(b"%25")) {
            parts.host = inner[..pct].to_vec();
            parts.zoneid = inner[pct + 3..].to_vec();
        } else if let Some(pct) = inner.iter().position(|&b| b == b'%') {
            parts.host = inner[..pct].to_vec();
            parts.zoneid = inner[pct + 1..].to_vec();
        } else {
            parts.host = inner.to_vec();
        }
        if let Some(port_b) = hostport[close + 1..].strip_prefix(b":") {
            let p = parse_port_u16(port_b)?;
            parts.port = format!("{p}").into_bytes();
        } else if let Some(dp) = default_port_for_scheme(&parts.scheme) {
            parts.port = format!("{dp}").into_bytes();
        }
    } else if let Some(col) = hostport.iter().rposition(|&b| b == b':') {
        parts.host = hostport[..col].to_vec();
        let port_b = &hostport[col + 1..];
        let p = parse_port_u16(port_b)?;
        parts.port = format!("{p}").into_bytes();
    } else {
        parts.host = hostport.to_vec();
        if let Some(dp) = default_port_for_scheme(&parts.scheme) {
            parts.port = format!("{dp}").into_bytes();
        }
    }
    Some(parts)
}

fn json_escape_bytes(s: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    for &b in s {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\x08' => out.extend_from_slice(b"\\b"),
            b'\x0c' => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f => out.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
            c => out.push(c),
        }
    }
    out.push(b'"');
}

fn format_header_json(headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    if headers.is_empty() {
        return b"{}".to_vec();
    }
    let mut keys: Vec<&[u8]> = Vec::new();
    let mut vals: Vec<Vec<&[u8]>> = Vec::new();
    for (k, v) in headers {
        if let Some(pos) = keys.iter().position(|ek| *ek == k.as_slice()) {
            vals[pos].push(v.as_slice());
        } else {
            keys.push(k.as_slice());
            vals.push(vec![v.as_slice()]);
        }
    }
    let mut out = Vec::new();
    out.push(b'{');
    for (idx, (k, vs)) in keys.iter().zip(vals.iter()).enumerate() {
        if idx > 0 {
            out.extend_from_slice(b",\n");
        }
        json_escape_bytes(k, &mut out);
        out.extend_from_slice(b":[");
        for (vi, v) in vs.iter().enumerate() {
            if vi > 0 {
                out.push(b',');
            }
            json_escape_bytes(v, &mut out);
        }
        out.push(b']');
    }
    out.extend_from_slice(b"\n}");
    out
}

fn unescape_wo_sep(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            match raw[i + 1] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'}' | b'\\' => out.push(raw[i + 1]),
                other => {
                    out.push(b'\\');
                    out.push(other);
                }
            }
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn format_write_out_inner(
    mut sys_opt: Option<&mut dyn Sys>,
    fmt: &[u8],
    res: &TransferResult,
    time_total_us: u64,
) -> (Vec<u8>, Vec<u8>) {
    enum Dest {
        Stdout,
        Stderr,
        File,
    }
    let mut out_stdout = Vec::new();
    let mut out_stderr = Vec::new();
    let mut dest = Dest::Stdout;
    let mut file_buf = Vec::new();
    let mut cur_file_path: Option<(Vec<u8>, bool)> = None;

    let flush_file = |sys_o: &mut Option<&mut dyn Sys>,
                      path_o: &mut Option<(Vec<u8>, bool)>,
                      buf: &mut Vec<u8>| {
        if let Some((path, append)) = path_o.take() {
            if let Some(sys) = sys_o.as_deref_mut() {
                let mut full = if append {
                    sys.read_file(&path).unwrap_or_default()
                } else {
                    Vec::new()
                };
                full.extend_from_slice(buf);
                let _ = write_file_trunc(sys, &path, &full, false);
            }
        }
        buf.clear();
    };

    let url_parts = parse_wo_url_parts(&res.url);
    let urle_parts = parse_wo_url_parts(&res.url_effective);
    let mut i = 0usize;
    while i < fmt.len() {
        let target: &mut Vec<u8> = match dest {
            Dest::Stdout => &mut out_stdout,
            Dest::Stderr => &mut out_stderr,
            Dest::File => &mut file_buf,
        };
        if fmt[i] == b'\\' && i + 1 < fmt.len() {
            match fmt[i + 1] {
                b'n' => target.push(b'\n'),
                b'r' => target.push(b'\r'),
                b't' => target.push(b'\t'),
                b'\\' => target.push(b'\\'),
                c => {
                    target.push(b'\\');
                    target.push(c);
                }
            }
            i += 2;
            continue;
        }
        if fmt[i..].starts_with(b"%header{") {
            let mut scan = i + 8;
            let mut found_end = None;
            while scan < fmt.len() {
                if fmt[scan] == b'}' && (scan == i + 8 || fmt[scan - 1] != b'\\') {
                    found_end = Some(scan);
                    break;
                }
                scan += 1;
            }
            if let Some(end_idx) = found_end {
                let spec_bytes = &fmt[i + 8..end_idx];
                let (hname, all_sep) = if let Some(col) = spec_bytes.windows(5).position(|w| w == b":all:") {
                    (&spec_bytes[..col], Some(unescape_wo_sep(&spec_bytes[col + 5..])))
                } else {
                    (spec_bytes, None)
                };
                let low = ascii_lower(trim_ascii(hname));
                if let Some(sep) = all_sep {
                    let hdr_src = if !res.all_resp_headers.is_empty() {
                        &res.all_resp_headers
                    } else {
                        &res.resp_headers
                    };
                    let mut first = true;
                    for (hk, hv) in hdr_src {
                        if hk == &low {
                            if !first {
                                target.extend_from_slice(&sep);
                            }
                            first = false;
                            target.extend_from_slice(hv);
                        }
                    }
                } else if let Some((_, hv)) = res.resp_headers.iter().find(|(k, _)| k == &low) {
                    target.extend_from_slice(hv);
                }
                i = end_idx + 1;
                continue;
            }
        }
        if fmt[i..].starts_with(b"%output{") {
            if let Some(rel_end) = fmt[i + 8..].iter().position(|&b| b == b'}') {
                let mut fname = &fmt[i + 8..i + 8 + rel_end];
                let append = if let Some(rest) = fname.strip_prefix(b">>") {
                    fname = rest;
                    true
                } else {
                    false
                };
                if !fname.is_empty() {
                    flush_file(&mut sys_opt, &mut cur_file_path, &mut file_buf);
                    cur_file_path = Some((fname.to_vec(), append));
                    dest = Dest::File;
                }
                i += 8 + rel_end + 1;
                continue;
            }
        }
        if fmt[i] == b'%' && fmt.get(i + 1) == Some(&b'{') {
            if let Some(rel_end) = fmt[i + 2..].iter().position(|&b| b == b'}') {
                let key = &fmt[i + 2..i + 2 + rel_end];
                match key {
                    b"stderr" => {
                        flush_file(&mut sys_opt, &mut cur_file_path, &mut file_buf);
                        dest = Dest::Stderr;
                    }
                    b"stdout" => {
                        flush_file(&mut sys_opt, &mut cur_file_path, &mut file_buf);
                        dest = Dest::Stdout;
                    }
                    b"onerror" => {
                        if res.exit_code == 0 {
                            break;
                        }
                    }
                    b"header_json" => {
                        target.extend_from_slice(&format_header_json(&res.resp_headers));
                    }
                    b"http_version" => {
                        let v = if res.http_version.is_empty() {
                            b"0".as_slice()
                        } else {
                            res.http_version
                        };
                        target.extend_from_slice(v);
                    }
                    b"response_code" | b"http_code" => {
                        target.extend_from_slice(format!("{:03}", res.http_code).as_bytes());
                    }
                    b"http_connect" => {
                        target.extend_from_slice(format!("{:03}", res.http_connect).as_bytes());
                    }
                    b"size_download" => {
                        target.extend_from_slice(format!("{}", res.size_download).as_bytes());
                    }
                    b"size_delivered" => {
                        let v = if res.size_delivered > 0 || res.size_download == 0 {
                            res.size_delivered
                        } else {
                            res.size_download
                        };
                        target.extend_from_slice(format!("{v}").as_bytes());
                    }
                    b"size_upload" => {
                        target.extend_from_slice(format!("{}", res.size_upload).as_bytes());
                    }
                    b"size_header" => {
                        target.extend_from_slice(format!("{}", res.size_header).as_bytes());
                    }
                    b"size_request" => {
                        target.extend_from_slice(format!("{}", res.size_request).as_bytes());
                    }
                    b"num_headers" => {
                        target.extend_from_slice(format!("{}", res.num_headers).as_bytes());
                    }
                    b"url" => target.extend_from_slice(&res.url),
                    b"urlnum" => target.extend_from_slice(format!("{}", res.urlnum).as_bytes()),
                    b"url_effective" => {
                        target.extend_from_slice(&res.url_effective);
                    }
                    b"redirect_url" => target.extend_from_slice(&res.redirect_url),
                    b"referer" => target.extend_from_slice(&res.referer),
                    b"content_type" => {
                        target.extend_from_slice(&res.content_type);
                    }
                    b"time_total" => {
                        let secs = time_total_us / 1_000_000;
                        let micros = time_total_us % 1_000_000;
                        target.extend_from_slice(format!("{secs}.{micros:06}").as_bytes());
                    }
                    b"time_connect" | b"time_appconnect" | b"time_starttransfer" | b"time_pretransfer" => {
                        let us = res.time_connect_us.max(1);
                        let secs = us / 1_000_000;
                        let micros = us % 1_000_000;
                        target.extend_from_slice(format!("{secs}.{micros:06}").as_bytes());
                    }
                    b"scheme" => {
                        target.extend_from_slice(&res.scheme);
                    }
                    b"remote_ip" => {
                        target.extend_from_slice(&res.remote_ip);
                    }
                    b"remote_port" => {
                        target.extend_from_slice(format!("{}", res.remote_port).as_bytes());
                    }
                    b"local_ip" => {
                        let lip = if res.local_ip.is_empty() {
                            b"127.0.0.1".as_slice()
                        } else {
                            &res.local_ip
                        };
                        target.extend_from_slice(lip);
                    }
                    b"local_port" => {
                        let lp = if res.local_port == 0 && !res.remote_ip.is_empty() {
                            49152
                        } else {
                            res.local_port
                        };
                        target.extend_from_slice(format!("{lp}").as_bytes());
                    }
                    b"num_redirects" => {
                        target.extend_from_slice(format!("{}", res.num_redirects).as_bytes());
                    }
                    b"num_connects" => {
                        target.extend_from_slice(format!("{}", res.num_connects).as_bytes());
                    }
                    b"num_retries" => {
                        target.extend_from_slice(format!("{}", res.num_retries).as_bytes());
                    }
                    b"method" => {
                        target.extend_from_slice(&res.effective_method);
                    }
                    b"exitcode" => {
                        target.extend_from_slice(format!("{}", res.exit_code).as_bytes());
                    }
                    b"errormsg" => {
                        target.extend_from_slice(&res.errormsg);
                    }
                    b"filename_effective" => {
                        target.extend_from_slice(&res.filename_effective);
                    }
                    k if k.starts_with(b"url.") || k.starts_with(b"urle.") => {
                        let (parts_opt, sub) = if let Some(s) = k.strip_prefix(b"url.") {
                            (&url_parts, s)
                        } else {
                            (&urle_parts, k.strip_prefix(b"urle.").unwrap_or(b""))
                        };
                        if let Some(p) = parts_opt {
                            let val: &[u8] = match sub {
                                b"scheme" => &p.scheme,
                                b"user" => &p.user,
                                b"password" => &p.password,
                                b"options" => &p.options,
                                b"host" => &p.host,
                                b"port" => &p.port,
                                b"path" => &p.path,
                                b"query" => &p.query,
                                b"fragment" => &p.fragment,
                                b"zoneid" => &p.zoneid,
                                _ => b"",
                            };
                            target.extend_from_slice(val);
                        }
                    }
                    _ => {
                        target.extend_from_slice(b"%{");
                        target.extend_from_slice(key);
                        target.push(b'}');
                    }
                }
                i += 2 + rel_end + 1;
                continue;
            }
        }
        target.push(fmt[i]);
        i += 1;
    }
    flush_file(&mut sys_opt, &mut cur_file_path, &mut file_buf);
    (out_stdout, out_stderr)
}

#[cfg(test)]
fn format_write_out_split(fmt: &[u8], res: &TransferResult, time_total_us: u64) -> (Vec<u8>, Vec<u8>) {
    format_write_out_inner(None, fmt, res, time_total_us)
}

#[cfg(test)]
fn format_write_out(fmt: &[u8], res: &TransferResult, time_total_us: u64) -> Vec<u8> {
    format_write_out_split(fmt, res, time_total_us).0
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
    let single_dash = line[i] == b'-' && line.get(i + 1) != Some(&b'-');
    let double_dash = line[i] == b'-' && line.get(i + 1) == Some(&b'-');
    let mut out = Vec::new();
    while i < line.len() {
        let b = line[i];
        if b == b' ' || b == b'\t' {
            break;
        }
        if single_dash {
            out.push(b);
            i += 1;
            continue;
        }
        if double_dash && b == b'=' {
            break;
        }
        if !double_dash && matches!(b, b'=' | b':' | b'#') {
            break;
        }
        out.push(b);
        i += 1;
    }
    Some((out, i, false))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurlrcParamWarn {
    None,
    UnquotedWhitespace,
    SingleQuote,
}

fn parse_curlrc_param(line: &[u8], start: usize) -> Option<(Vec<u8>, usize, CurlrcParamWarn)> {
    let mut i = start;
    while i < line.len() && matches!(line[i], b' ' | b'\t') {
        i += 1;
    }
    if i >= line.len() || line[i] == b'#' {
        return None;
    }
    if line[i] == b'"' {
        return parse_curlrc_token(line, i).map(|(v, next, _)| (v, next, CurlrcParamWarn::None));
    }
    let single_q = line[i] == b'\'';
    let word_end = line[i..]
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .map(|p| i + p)
        .unwrap_or(line.len());
    if word_end <= i {
        return None;
    }
    let mut j = word_end;
    while j < line.len() && matches!(line[j], b' ' | b'\t') {
        j += 1;
    }
    let has_trailing = j < line.len() && !matches!(line[j], b'#' | b'\r' | b'\n');
    let warn = if single_q {
        CurlrcParamWarn::SingleQuote
    } else if has_trailing {
        CurlrcParamWarn::UnquotedWhitespace
    } else {
        CurlrcParamWarn::None
    };
    Some((line[i..word_end].to_vec(), word_end, warn))
}

fn emit_curlrc_param_warn(
    sys_warn: &mut Option<&mut dyn Sys>,
    filename: &[u8],
    line_num: usize,
    orig_opt: &[u8],
    warn: CurlrcParamWarn,
) {
    let Some(s) = sys_warn.as_deref_mut() else {
        return;
    };
    match warn {
        CurlrcParamWarn::None => {}
        CurlrcParamWarn::UnquotedWhitespace => {
            let wmsg = format!(
                "Warning: {}:{} Option '{}' uses argument with unquoted whitespace. This may cause side-effects. Consider double quotes.\n",
                StringLossy(filename),
                line_num,
                StringLossy(orig_opt),
            );
            emit_stderr(s, wmsg.as_bytes());
        }
        CurlrcParamWarn::SingleQuote => {
            let wmsg = format!(
                "Warning: {}:{} Option '{}' uses argument with leading single quote. It is probably a mistake. Consider double quotes.\n",
                StringLossy(filename),
                line_num,
                StringLossy(orig_opt),
            );
            emit_stderr(s, wmsg.as_bytes());
        }
    }
}

fn parse_curlrc_bytes_with_diag(
    data: &[u8],
    filename: &[u8],
    sys_warn: Option<&mut dyn Sys>,
) -> Vec<Vec<u8>> {
    let mut sys_warn = sys_warn;
    let mut tokens = Vec::new();
    for (line_idx, raw_line) in data.split(|&b| b == b'\n').enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Some((opt_tok, mut pos, quoted)) = parse_curlrc_token(line, 0) else {
            continue;
        };
        if opt_tok.is_empty() {
            continue;
        }
        let orig_opt = opt_tok.clone();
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
        let allow_colon = !orig_opt.starts_with(b"-");
        let allow_eq = !orig_opt.starts_with(b"-") || orig_opt.starts_with(b"--");
        if pos < line.len()
            && ((allow_eq && line[pos] == b'=') || (allow_colon && line[pos] == b':'))
        {
            pos += 1;
            if let Some((param, _, warn)) = parse_curlrc_param(line, pos) {
                emit_curlrc_param_warn(&mut sys_warn, filename, line_idx + 1, &orig_opt, warn);
                tokens.push(param);
            } else {
                tokens.push(Vec::new());
            }
        } else if let Some((param, _, warn)) = parse_curlrc_param(line, pos) {
            emit_curlrc_param_warn(&mut sys_warn, filename, line_idx + 1, &orig_opt, warn);
            tokens.push(param);
        }
    }
    tokens
}

#[cfg(test)]
fn parse_curlrc_bytes(data: &[u8]) -> Vec<Vec<u8>> {
    parse_curlrc_bytes_with_diag(data, b"config", None)
}

#[derive(Default)]
struct CurlVars {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl CurlVars {
    fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.entries
            .iter()
            .rfind(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| v.as_slice())
    }

    fn set(&mut self, name: Vec<u8>, val: Vec<u8>) {
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k == &name) {
            *existing = val;
        } else {
            self.entries.push((name, val));
        }
    }
}

fn apply_var_byte_range(data: &[u8], range_opt: Option<(usize, usize)>) -> Vec<u8> {
    let Some((start, end)) = range_opt else {
        return data.to_vec();
    };
    if start >= data.len() {
        return Vec::new();
    }
    let last = end.min(data.len() - 1);
    if start > last {
        Vec::new()
    } else {
        data[start..=last].to_vec()
    }
}

fn set_curl_variable(sys: &mut dyn Sys, vars: &mut CurlVars, input: &[u8]) -> Result<(), i32> {
    let mut pos = 0usize;
    let import = input.starts_with(b"%");
    if import {
        pos = 1;
    }
    let name_start = pos;
    while pos < input.len() && (input[pos].is_ascii_alphanumeric() || input[pos] == b'_') {
        pos += 1;
    }
    let name = &input[name_start..pos];
    if name.is_empty() || name.len() >= 128 {
        return Ok(());
    }
    let mut env_content: Option<Vec<u8>> = None;
    if import {
        if let Some(ev) = sys.env_var(name) {
            env_content = Some(ev);
        } else if pos == input.len() {
            return Err(CURLE_FAILED_INIT);
        }
    }
    let mut range_opt: Option<(usize, usize)> = None;
    if input.get(pos) == Some(&b'[') && input.get(pos + 1).is_some_and(|b| b.is_ascii_digit()) {
        pos += 1;
        let s_start = pos;
        while pos < input.len() && input[pos].is_ascii_digit() {
            pos += 1;
        }
        let s_val = parse_u64_ascii(&input[s_start..pos]).ok_or(CURLE_FAILED_INIT)? as usize;
        if input.get(pos) != Some(&b'-') {
            return Err(CURLE_FAILED_INIT);
        }
        pos += 1;
        let e_val = if input.get(pos) == Some(&b']') {
            pos += 1;
            usize::MAX
        } else {
            let e_start = pos;
            while pos < input.len() && input[pos].is_ascii_digit() {
                pos += 1;
            }
            let ev = parse_u64_ascii(&input[e_start..pos]).ok_or(CURLE_FAILED_INIT)? as usize;
            if input.get(pos) != Some(&b']') {
                return Err(CURLE_FAILED_INIT);
            }
            pos += 1;
            ev
        };
        if s_val > e_val {
            return Err(CURLE_FAILED_INIT);
        }
        range_opt = Some((s_val, e_val));
    }
    let content = if let Some(ev) = env_content {
        ev
    } else if input.get(pos) == Some(&b'@') {
        let raw = read_input_or_stdin(&input[pos + 1..], sys).map_err(|_| CURLE_READ_ERROR)?;
        apply_var_byte_range(&raw, range_opt)
    } else if input.get(pos) == Some(&b'=') {
        apply_var_byte_range(&input[pos + 1..], range_opt)
    } else {
        return Ok(());
    };
    vars.set(name.to_vec(), content);
    Ok(())
}

fn decode_base64_strict(src: &[u8]) -> Option<Vec<u8>> {
    if src.is_empty() {
        return Some(Vec::new());
    }
    if src.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((src.len() / 4) * 3);
    let num_chunks = src.len() / 4;
    for (idx, chunk) in src.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == num_chunks;
        let v0 = decode_sextet(chunk[0])?;
        let v1 = decode_sextet(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (v1 & 0x0f) != 0 {
                return None;
            }
            break;
        }
        let v2 = decode_sextet(chunk[2])?;
        out.push((v1 << 4) | (v2 >> 2));
        if chunk[3] == b'=' {
            if !is_last || (v2 & 0x03) != 0 {
                return None;
            }
            break;
        }
        let v3 = decode_sextet(chunk[3])?;
        out.push((v2 << 6) | v3);
    }
    Some(out)
}

fn apply_var_funcs(mut cur: Vec<u8>, funcs: &[u8]) -> Result<Vec<u8>, i32> {
    let mut rest = funcs;
    while !rest.is_empty() {
        rest = rest.strip_prefix(b":").ok_or(CURLE_FAILED_INIT)?;
        let next_col = rest.iter().position(|&b| b == b':').unwrap_or(rest.len());
        let fname = &rest[..next_col];
        rest = &rest[next_col..];
        cur = match fname {
            b"trim" => trim_ascii(&cur).to_vec(),
            b"json" => {
                let mut j = Vec::new();
                json_escape_bytes(&cur, &mut j);
                if j.len() >= 2 {
                    j[1..j.len() - 1].to_vec()
                } else {
                    Vec::new()
                }
            }
            b"url" => percent_encode_url_var(&cur),
            b"b64" => base64_encode(&cur),
            b"64dec" => decode_base64_strict(&cur).unwrap_or_else(|| b"[64dec-fail]".to_vec()),
            _ => return Err(CURLE_FAILED_INIT),
        };
    }
    Ok(cur)
}

fn percent_encode_url_var(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &b in s {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

fn expand_curl_variables(vars: &CurlVars, line: &[u8]) -> Result<Vec<u8>, i32> {
    let mut out = Vec::with_capacity(line.len());
    let mut i = 0usize;
    while i < line.len() {
        let Some(rel) = line[i..].windows(2).position(|w| w == b"{{") else {
            out.extend_from_slice(&line[i..]);
            break;
        };
        let pos = i + rel;
        if pos > i && line[pos - 1] == b'\\' {
            out.extend_from_slice(&line[i..pos - 1]);
            out.extend_from_slice(b"{{");
            i = pos + 2;
            continue;
        }
        let Some(rel_close) = line[pos + 2..].windows(2).position(|w| w == b"}}") else {
            out.extend_from_slice(&line[i..]);
            break;
        };
        let close = pos + 2 + rel_close;
        out.extend_from_slice(&line[i..pos]);
        let inner = &line[pos + 2..close];
        let (name, funcs) = if let Some(col) = inner.iter().position(|&b| b == b':') {
            (&inner[..col], &inner[col..])
        } else {
            (inner, b"".as_slice())
        };
        let valid_name = !name.is_empty()
            && name.len() < 128
            && name
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_name {
            out.extend_from_slice(&line[pos..close + 2]);
        } else {
            let base = vars.get(name).unwrap_or(b"").to_vec();
            let val = if funcs.is_empty() {
                base
            } else {
                apply_var_funcs(base, funcs)?
            };
            if val.contains(&0) {
                return Err(CURLE_FAILED_INIT);
            }
            out.extend_from_slice(&val);
        }
        i = close + 2;
    }
    Ok(out)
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
        | b"--clobber"
        | b"--compressed"
        | b"--compressed-ssh"
        | b"--create-dirs"
        | b"--crlf"
        | b"--digest"
        | b"--disable"
        | b"--disable-eprt"
        | b"--disable-epsv"
        | b"--eprt"
        | b"--no-disable-eprt"
        | b"--no-disable-epsv"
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
        | b"--no-ftp-skip-pasv-ip"
        | b"--ftp-ssl-ccc"
        | b"--ftp-ssl-control"
        | b"--get"
        | b"--globoff"
        | b"--haproxy-protocol"
        | b"--no-haproxy-protocol"
        | b"--head"
        | b"--http0.9"
        | b"--no-http0.9"
        | b"--http1.0"
        | b"--http1.1"
        | b"--http2"
        | b"--http2-prior-knowledge"
        | b"--http3"
        | b"--http3-only"
        | b"--ignore-content-length"
        | b"--include"
        | b"--no-include"
        | b"--no-show-headers"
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
        | b"--no-basic"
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
        | b"--no-remote-header-name"
        | b"--remote-name"
        | b"--no-remote-name"
        | b"--remote-name-all"
        | b"--no-remote-name-all"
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

fn classify_long_opt_extra(opt: &[u8]) -> Option<OptKind> {
    match opt {
        b"--ftp-ssl"
        | b"--ftp-ssl-reqd"
        | b"--ftp-ssl-control"
        | b"--ftp-pasv"
        | b"--ftp-create-dirs"
        | b"--ftp-skip-pasv-ip"
        | b"--mail-rcpt-allowfails"
        | b"--trace-time" => Some(OptKind::NoArg),
        b"--ftp-port"
        | b"--oauth2-bearer"
        | b"--login-options" => Some(OptKind::ReqArg),
        _ => None,
    }
}

fn long_option_kind_with_extras(opt: &[u8]) -> Option<OptKind> {
    long_option_kind(opt).or_else(|| classify_long_opt_extra(opt))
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
    Help(Option<Vec<u8>>),
    Next,
    Err(i32),
}

fn set_req_kind_checked(
    sys: &mut dyn Sys,
    cur: &mut TransferSpec,
    new_kind: HttpReqKind,
    flag: &[u8],
) -> Result<(), i32> {
    if cur.get_mode && new_kind == HttpReqKind::Post {
        return Ok(());
    }
    if cur.req_kind != HttpReqKind::Unset && cur.req_kind != new_kind {
        let label = |k: HttpReqKind, f: &[u8]| -> Vec<u8> {
            match k {
                HttpReqKind::Head => b"HEAD (-I, --head)".to_vec(),
                HttpReqKind::Upload => b"PUT \nWarning: (-T, --upload-file)".to_vec(),
                HttpReqKind::Post => {
                    if f == b"-d" || f == b"--data" {
                        b"POST (-d, --data)".to_vec()
                    } else {
                        [b"POST (", f, b")"].concat()
                    }
                }
                HttpReqKind::Form => b"multipart formpost (-F, --form)".to_vec(),
                HttpReqKind::Unset => Vec::new(),
            }
        };
        let mut msg = b"Warning: You can only select one HTTP request method! You asked for both ".to_vec();
        msg.extend_from_slice(&label(cur.req_kind, b""));
        msg.extend_from_slice(b" and ");
        msg.extend_from_slice(&label(new_kind, flag));
        msg.extend_from_slice(b".\n");
        emit_stderr(sys, &msg);
        return Err(CURLE_FAILED_INIT);
    }
    cur.req_kind = new_kind;
    Ok(())
}

fn is_file_arg_option(opt: &[u8]) -> bool {
    matches!(
        opt,
        b"--output"
            | b"--upload-file"
            | b"--cookie-jar"
            | b"--dump-header"
            | b"--trace"
            | b"--trace-ascii"
            | b"--stderr"
            | b"--unix-socket"
            | b"--abstract-unix-socket"
            | b"--cacert"
            | b"--capath"
            | b"--cert"
            | b"--key"
            | b"--crlfile"
            | b"--netrc-file"
            | b"--libcurl"
            | b"--config"
            | b"--etag-save"
            | b"--etag-compare"
    )
}

fn emit_bad_numeric_param(sys: &mut dyn Sys, cur: &TransferSpec, raw_flag: &[u8]) -> ParseOutcome {
    let mut msg = b"curl: option ".to_vec();
    msg.extend_from_slice(raw_flag);
    msg.extend_from_slice(
        b": expected a proper numerical parameter\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
    );
    emit_diag(sys, cur.stderr_path.as_deref(), &msg);
    ParseOutcome::Err(CURLE_FAILED_INIT)
}

fn emit_mutually_exclusive(
    sys: &mut dyn Sys,
    cur: &TransferSpec,
    a: &[u8],
    b: &[u8],
    raw_flag: &[u8],
) -> ParseOutcome {
    let mut msg = b"curl: ".to_vec();
    msg.extend_from_slice(a);
    msg.extend_from_slice(b" is mutually exclusive with ");
    msg.extend_from_slice(b);
    msg.extend_from_slice(b"\ncurl: option ");
    msg.extend_from_slice(raw_flag);
    msg.extend_from_slice(
        b": is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
    );
    emit_diag(sys, cur.stderr_path.as_deref(), &msg);
    ParseOutcome::Err(CURLE_FAILED_INIT)
}

fn reset_op_keeping_globals(cur: &mut TransferSpec) {
    let silent = cur.silent;
    let show_error = cur.show_error;
    let verbose = cur.verbose;
    let trace_enabled = cur.trace_enabled;
    let stderr_path = cur.stderr_path.clone();
    let fail_early = cur.fail_early;
    let libcurl_path = cur.libcurl_path.clone();
    let parallel = cur.parallel;
    let parallel_max = cur.parallel_max;
    *cur = TransferSpec::default();
    cur.silent = silent;
    cur.show_error = show_error;
    cur.verbose = verbose;
    cur.trace_enabled = trace_enabled;
    cur.stderr_path = stderr_path;
    cur.fail_early = fail_early;
    cur.libcurl_path = libcurl_path;
    cur.parallel = parallel;
    cur.parallel_max = parallel_max;
}

fn apply_option(
    sys: &mut dyn Sys,
    cur: &mut TransferSpec,
    opt: &[u8],
    raw_flag: &[u8],
    val: Option<&[u8]>,
    depth: usize,
    transfers: &mut Vec<TransferSpec>,
    vars: &mut CurlVars,
) -> ParseOutcome {
    if let Some(v) = val {
        if !cur.silent && is_file_arg_option(opt) && v.starts_with(b"-") && v.len() > 1 {
            let mut wmsg = b"The filename argument '".to_vec();
            wmsg.extend_from_slice(v);
            wmsg.extend_from_slice(b"' looks like a flag.");
            emit_curl_warnf(sys, cur, &wmsg);
        }
        if !cur.silent && v.first().is_some_and(|&b| b >= 0x80) {
            let mut wmsg = b"The argument '".to_vec();
            wmsg.extend_from_slice(v);
            wmsg.extend_from_slice(b"' starts with a Unicode character. Maybe ASCII was intended?");
            emit_curl_warnf(sys, cur, &wmsg);
        }
    }
    match opt {
        b"--version" => return ParseOutcome::Version,
        b"--manual" => return ParseOutcome::Manual,
        b"--help" => return ParseOutcome::Help(val.map(|v| v.to_vec())),
        b"--next" => return ParseOutcome::Next,
        b"--disable" | b"--no-buffer" => return ParseOutcome::Continue,

        b"--silent" => cur.silent = true,
        b"--no-silent" => cur.silent = false,
        b"--show-error" => cur.show_error = true,
        b"--verbose" => cur.verbose = true,
        b"--no-verbose" => cur.verbose = false,
        b"--head" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Head, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            cur.head = true;
        }
        b"--include" | b"--show-headers" => cur.include_headers = true,
        b"--no-include" | b"--no-show-headers" => cur.include_headers = false,
        b"--http1.0" => cur.http10 = true,
        b"--http1.1" => cur.http10 = false,
        b"--http0.9" => cur.http09 = true,
        b"--no-http0.9" => cur.http09 = false,
        b"--progress-bar" => cur.progress_bar = true,
        b"--no-progress-meter" => {}
        b"--get" => {
            cur.get_mode = true;
            if cur.req_kind == HttpReqKind::Post {
                cur.req_kind = HttpReqKind::Unset;
            }
        }
        b"--compressed" => cur.compressed = true,
        b"--no-compressed" => cur.compressed = false,
        b"--tr-encoding" => cur.tr_encoding = true,
        b"--no-tr-encoding" => cur.tr_encoding = false,
        b"--raw" => cur.raw = true,
        b"--ignore-content-length" => cur.ignore_content_length = true,
        b"--append" => cur.append = true,
        b"--crlf" => cur.crlf = true,
        b"--path-as-is" => cur.path_as_is = true,
        b"--location" => {
            if cur.follow {
                emit_curl_warnf(sys, cur, b"--location overrides --follow");
                cur.follow = false;
            }
            cur.location = true;
            cur.follow_overrode_location = false;
        }
        b"--no-location" => {
            cur.location = false;
            cur.follow = false;
            cur.follow_overrode_location = false;
        }
        b"--follow" => {
            cur.follow = true;
            if cur.location {
                emit_curl_warnf(sys, cur, b"--follow overrides --location");
                cur.location = false;
                cur.follow_overrode_location = true;
            }
        }
        b"--location-trusted" => {
            if cur.follow {
                emit_curl_warnf(sys, cur, b"--location overrides --follow");
                cur.follow = false;
            }
            cur.location = true;
            cur.location_trusted = true;
        }
        b"--post301" => cur.post301 = true,
        b"--post302" => cur.post302 = true,
        b"--post303" => cur.post303 = true,
        b"--fail" => {
            if cur.fail_with_body {
                emit_stderr(sys, b"Warning: --fail deselects --fail-with-body here\n");
                cur.fail_with_body = false;
            }
            cur.fail = true;
        }
        b"--no-fail" => cur.fail = false,
        b"--fail-with-body" => {
            if cur.fail {
                emit_stderr(sys, b"Warning: --fail-with-body deselects --fail here\n");
                cur.fail = false;
            }
            cur.fail_with_body = true;
        }
        b"--fail-early" => cur.fail_early = true,
        b"--remote-name" => {
            cur.remote_name = true;
            cur.out_null = false;
            cur.output_slots.push(OutputSlot::RemoteName);
        }
        b"--no-remote-name" => {
            cur.remote_name = false;
            cur.remote_name_all = false;
        }
        b"--remote-name-all" => cur.remote_name_all = true,
        b"--no-remote-name-all" => cur.remote_name_all = false,
        b"--remote-header-name" => cur.remote_header_name = true,
        b"--no-remote-header-name" => cur.remote_header_name = false,
        b"--out-null" => {
            cur.out_null = true;
            cur.output_slots.push(OutputSlot::Null);
            cur.outputs.push(Vec::new());
        }
        b"--create-dirs" => cur.create_dirs = true,
        b"--clobber" => {
            cur.no_clobber = false;
            cur.explicit_clobber = true;
        }
        b"--no-clobber" => {
            if cur.continue_at.is_some() || cur.continue_auto {
                return emit_mutually_exclusive(sys, cur, b"--no-clobber", b"--continue-at", raw_flag);
            }
            cur.no_clobber = true;
            cur.explicit_clobber = false;
        }
        b"--skip-existing" => cur.skip_existing = true,
        b"--remove-on-error" => {
            if cur.continue_at.is_some() || cur.continue_auto {
                return emit_mutually_exclusive(sys, cur, b"--remove-on-error", b"--continue-at", raw_flag);
            }
            cur.remove_on_error = true;
        }
        b"--remote-time" => cur.remote_time = true,
        b"--proxytunnel" => cur.proxy_tunnel = true,
        b"--suppress-connect-headers" => cur.suppress_connect_headers = true,
        b"--socks5-basic" => {}
        b"--no-keepalive" => cur.no_keepalive = true,
        b"--digest" => cur.digest = true,
        b"--anyauth" => cur.anyauth = true,
        b"--basic" => {
            cur.explicit_basic = true;
            cur.explicit_no_basic = false;
            cur.digest = false;
            cur.anyauth = false;
        }
        b"--no-basic" => {
            cur.explicit_no_basic = true;
            cur.explicit_basic = false;
        }
        b"--proxy-digest" => cur.proxy_digest = true,
        b"--proxy-anyauth" => cur.proxy_anyauth = true,
        b"--netrc" => cur.netrc = true,
        b"--netrc-optional" => cur.netrc_optional = true,
        b"--mail-rcpt-allowfails" => cur.mail_rcpt_allowfails = true,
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
        b"--proxy-insecure" => cur.proxy_insecure = true,
        b"--no-proxy-insecure" => cur.proxy_insecure = false,
        b"--no-alpn" => cur.no_alpn = true,
        b"--list-only" => cur.list_only = true,
        b"--use-ascii" => cur.use_ascii = true,
        b"--disable-eprt" => cur.disable_eprt = true,
        b"--no-disable-eprt" | b"--eprt" => cur.disable_eprt = false,
        b"--disable-epsv" => cur.disable_epsv = true,
        b"--no-disable-epsv" => cur.disable_epsv = false,
        b"--ftp-pasv" => {
            cur.disable_epsv = false;
            cur.ftp_port = None;
        }
        b"--ftp-pret" => cur.ftp_pret = true,
        b"--form-escape" => cur.form_escape = true,
        b"--sslv2" => cur.ssl_version = Some(b"CURL_SSLVERSION_SSLv2".to_vec()),
        b"--sslv3" => cur.ssl_version = Some(b"CURL_SSLVERSION_SSLv3".to_vec()),
        b"--tlsv1" => cur.ssl_version = Some(b"CURL_SSLVERSION_TLSv1".to_vec()),
        b"--tlsv1.0" => cur.ssl_version = Some(b"CURL_SSLVERSION_TLSv1_0".to_vec()),
        b"--tlsv1.1" => cur.ssl_version = Some(b"CURL_SSLVERSION_TLSv1_1".to_vec()),
        b"--tlsv1.2" => cur.ssl_version = Some(b"CURL_SSLVERSION_TLSv1_2".to_vec()),
        b"--tlsv1.3" => cur.ssl_version = Some(b"CURL_SSLVERSION_TLSv1_3".to_vec()),
        b"--proxy-tlsv1" => cur.proxy_ssl_version = Some(b"CURL_SSLVERSION_TLSv1".to_vec()),
        b"--tls-max" => {
            if let Some(v) = val {
                let expr = match v {
                    b"default" => b"CURL_SSLVERSION_MAX_DEFAULT".as_slice(),
                    b"1.0" => b"CURL_SSLVERSION_MAX_TLSv1_0".as_slice(),
                    b"1.1" => b"CURL_SSLVERSION_MAX_TLSv1_1".as_slice(),
                    b"1.2" => b"CURL_SSLVERSION_MAX_TLSv1_2".as_slice(),
                    b"1.3" => b"CURL_SSLVERSION_MAX_TLSv1_3".as_slice(),
                    _ => return ParseOutcome::Err(CURLE_FAILED_INIT),
                };
                cur.ssl_max_version = Some(expr.to_vec());
            }
        }
        b"--ftp-skip-pasv-ip" => cur.ftp_skip_pasv_ip = true,
        b"--no-ftp-skip-pasv-ip" => cur.ftp_skip_pasv_ip = false,
        b"--ftp-create-dirs" => cur.ftp_create_dirs = true,
        b"--tftp-no-options" => cur.tftp_no_options = true,
        b"--retry-all-errors" => cur.retry_all_errors = true,
        b"--retry-connrefused" => cur.retry_connrefused = true,
        b"--parallel" => cur.parallel = true,
        b"--junk-session-cookies" => cur.junk_session_cookies = true,
        b"--disallow-username-in-url" => cur.disallow_username_in_url = true,
        b"--globoff" => cur.globoff = true,

        // Required-argument options
        b"--output" => {
            if let Some(v) = val {
                cur.out_null = false;
                cur.output = Some(v.to_vec());
                cur.outputs.push(v.to_vec());
                if v == b"-" {
                    cur.output_slots.push(OutputSlot::Stdout);
                } else {
                    cur.output_slots.push(OutputSlot::File(v.to_vec()));
                }
            }
        }
        b"--output-dir" => cur.output_dir = val.map(|v| v.to_vec()),
        b"--dump-header" => cur.dump_header = val.map(|v| v.to_vec()),
        b"--stderr" => cur.stderr_path = val.map(|v| v.to_vec()),
        b"--request" => {
            cur.explicit_req_arg = true;
            cur.method = val.map(|v| v.to_vec());
        }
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
        b"--netrc-file" => {
            cur.netrc = true;
            cur.netrc_file = val.map(|v| v.to_vec());
        }
        b"--range" => {
            if let Some(v) = val {
                let norm = if !v.contains(&b'-') && !v.is_empty() && v.iter().all(|b| b.is_ascii_digit()) {
                    [v, b"-"].concat()
                } else {
                    v.to_vec()
                };
                cur.range = parse_range(&norm);
                cur.raw_range = Some(norm);
            }
        }
        b"--continue-at" => {
            if cur.no_clobber {
                return emit_mutually_exclusive(sys, cur, b"--continue-at", b"--no-clobber", raw_flag);
            }
            if cur.remove_on_error {
                return emit_mutually_exclusive(sys, cur, b"--continue-at", b"--remove-on-error", raw_flag);
            }
            if let Some(v) = val {
                if v == b"-" {
                    cur.continue_auto = true;
                    cur.continue_at = None;
                    cur.use_resume = true;
                } else if let Some(n) = parse_u64_ascii(v).filter(|&n| n <= i64::MAX as u64) {
                    cur.continue_auto = false;
                    cur.continue_at = Some(n);
                    cur.use_resume = true;
                } else {
                    return emit_bad_numeric_param(sys, cur, raw_flag);
                }
            }
        }
        b"--data" | b"--data-ascii" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Post, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::Ascii,
                    val: v.to_vec(),
                });
            }
        }
        b"--data-raw" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Post, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::Raw,
                    val: v.to_vec(),
                });
            }
        }
        b"--data-binary" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Post, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::Binary,
                    val: v.to_vec(),
                });
            }
        }
        b"--data-urlencode" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Post, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::UrlEncode,
                    val: v.to_vec(),
                });
            }
        }
        b"--json" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Post, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            if let Some(v) = val {
                cur.data_items.push(DataItem {
                    kind: DataKind::Json,
                    val: v.to_vec(),
                });
            }
        }
        b"--form" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Form, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            if let Some(v) = val {
                cur.form_items.push(FormItem {
                    literal: false,
                    spec: v.to_vec(),
                });
            }
        }
        b"--form-string" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Form, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            if let Some(v) = val {
                cur.form_items.push(FormItem {
                    literal: true,
                    spec: v.to_vec(),
                });
            }
        }
        b"--upload-file" => {
            if set_req_kind_checked(sys, cur, HttpReqKind::Upload, raw_flag).is_err() {
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            if let Some(v) = val {
                cur.upload_file = Some(v.to_vec());
                cur.upload_files.push(v.to_vec());
            }
        }
        b"--upload-flags" => cur.upload_flags = val.map(|v| v.to_vec()),
        b"--url" => {
            if let Some(v) = val {
                if (cur.etag_save.is_some() || cur.etag_compare.is_some()) && !cur.urls.is_empty() {
                    emit_stderr(
                        sys,
                        b"curl: The etag options only work on a single URL\ncurl: option --url: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                    );
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
                if let Some(path) = v.strip_prefix(b"@") {
                    let Ok(url_bytes) = read_input_or_stdin(path, sys) else {
                        return ParseOutcome::Err(CURLE_READ_ERROR);
                    };
                    for raw_line in url_bytes.split(|&b| b == b'\n') {
                        let line = trim_ascii(raw_line.strip_suffix(b"\r").unwrap_or(raw_line));
                        if !line.is_empty() {
                            cur.urls.push(line.to_vec());
                        }
                    }
                } else {
                    cur.urls.push(v.to_vec());
                }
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
                if let Some(sz) = parse_size_spec(v) {
                    cur.max_filesize = Some(sz);
                } else {
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
            }
        }
        b"--proxy" => cur.proxy = val.map(|v| v.to_vec()),
        b"--proxy1.0" => cur.proxy10 = val.map(|v| v.to_vec()),
        b"--proxy-user" => cur.proxy_user = val.map(|v| v.to_vec()),
        b"--proxy-service-name" | b"--socks5-gssapi-service" => {
            cur.proxy_service_name = val.map(|v| v.to_vec())
        }
        b"--interface" => cur.interface_spec = val.map(|v| v.to_vec()),
        b"--proxy-header" => {
            if let Some(v) = val {
                cur.proxy_headers.push(v.to_vec());
            }
        }
        b"--noproxy" => cur.noproxy = val.map(|v| v.to_vec()),
        b"--socks4" => {
            if let Some(v) = val {
                cur.socks_proxy = Some((SocksKind::Socks4, v.to_vec()));
            }
        }
        b"--socks4a" => {
            if let Some(v) = val {
                cur.socks_proxy = Some((SocksKind::Socks4a, v.to_vec()));
            }
        }
        b"--socks5" => {
            if let Some(v) = val {
                cur.socks_proxy = Some((SocksKind::Socks5, v.to_vec()));
            }
        }
        b"--socks5-hostname" => {
            if let Some(v) = val {
                cur.socks_proxy = Some((SocksKind::Socks5Hostname, v.to_vec()));
            }
        }
        b"--unix-socket" => cur.unix_socket = val.map(|v| v.to_vec()),
        b"--abstract-unix-socket" => cur.abstract_unix_socket = val.map(|v| v.to_vec()),
        b"--resolve" => {
            if let Some(v) = val {
                if !validate_resolve_entry(v) {
                    emit_stderr(sys, b"curl: (49) Couldn't parse --resolve option\n");
                    return ParseOutcome::Err(CURLE_SETOPT_OPTION_SYNTAX);
                }
                cur.resolve_entries.push(v.to_vec());
            }
        }
        b"--connect-to" => {
            if let Some(v) = val {
                if !validate_connect_to_entry(v) {
                    emit_stderr(sys, b"curl: (49) Couldn't parse --connect-to option\n");
                    return ParseOutcome::Err(CURLE_SETOPT_OPTION_SYNTAX);
                }
                cur.connect_to_entries.push(v.to_vec());
            }
        }
        b"--dns-servers" => cur.dns_servers = val.map(|v| v.to_vec()),
        b"--connect-timeout" => {
            if let Some(v) = val {
                if let Some(ms) = parse_seconds_to_ms(v) {
                    cur.connect_timeout_ms = ms;
                } else {
                    return emit_bad_numeric_param(sys, cur, raw_flag);
                }
            }
        }
        b"--expect100-timeout" => {
            if let Some(v) = val {
                if let Some(ms) = parse_seconds_to_ms(v) {
                    cur.expect100_timeout_ms = ms;
                } else {
                    return emit_bad_numeric_param(sys, cur, raw_flag);
                }
            }
        }
        b"--haproxy-protocol" => cur.haproxy_protocol = true,
        b"--no-haproxy-protocol" => cur.haproxy_protocol = false,
        b"--haproxy-clientip" => {
            cur.haproxy_protocol = true;
            cur.haproxy_clientip = val.map(|v| v.to_vec());
        }
        b"--max-time" => {
            if let Some(v) = val {
                if let Some(ms) = parse_seconds_to_ms(v) {
                    cur.max_time_ms = ms;
                } else {
                    return emit_bad_numeric_param(sys, cur, raw_flag);
                }
            }
        }
        b"--ssl" | b"--ftp-ssl" => cur.ssl_try = true,
        b"--ssl-reqd" | b"--ftp-ssl-reqd" => cur.ssl_reqd = true,
        b"--ftp-ssl-control" => cur.ftp_ssl_control = true,
        b"--sasl-ir" => cur.sasl_ir = true,
        b"--sasl-authzid" => cur.sasl_authzid = val.map(|v| v.to_vec()),
        b"--trace" | b"--trace-ascii" | b"--trace-time" => cur.trace_enabled = true,
        b"--login-options" => cur.login_options = val.map(|v| v.to_vec()),
        b"--ftp-port" => cur.ftp_port = val.map(|v| v.to_vec()),
        b"--cacert" => cur.cacert = val.map(|v| v.to_vec()),
        b"--capath" => cur.capath = val.map(|v| v.to_vec()),
        b"--proxy-cacert" => cur.proxy_cacert = val.map(|v| v.to_vec()),
        b"--proxy-capath" => cur.proxy_capath = val.map(|v| v.to_vec()),
        b"--ftp-account" => cur.ftp_account = val.map(|v| v.to_vec()),
        b"--ftp-alternative-to-user" => cur.ftp_alt_to_user = val.map(|v| v.to_vec()),
        b"--ftp-method" => cur.ftp_method = val.map(|v| v.to_vec()),
        b"--quote" => {
            if let Some(v) = val {
                cur.quote_cmds.push(v.to_vec());
            }
        }
        b"--mail-from" => cur.mail_from = val.map(|v| v.to_vec()),
        b"--mail-rcpt" => {
            if let Some(v) = val {
                cur.mail_rcpt.push(v.to_vec());
            }
        }
        b"--telnet-option" => {
            if let Some(v) = val {
                cur.telnet_options.push(v.to_vec());
            }
        }
        b"--ipfs-gateway" => cur.ipfs_gateway = val.map(|v| v.to_vec()),
        b"--variable" => {
            if let Some(v) = val {
                if let Err(code) = set_curl_variable(sys, vars, v) {
                    return ParseOutcome::Err(code);
                }
            }
        }
        b"--libcurl" => cur.libcurl_path = val.map(|v| v.to_vec()),
        b"--time-cond" => cur.time_cond_raw = val.map(|v| v.to_vec()),
        b"--tftp-blksize" => {
            if let Some(v) = val {
                if let Some(n) = parse_u64_ascii(v) {
                    cur.tftp_blksize = (n as usize).clamp(8, 65464);
                }
            }
        }
        b"--retry" => {
            if let Some(v) = val {
                let Some(n) = parse_u64_ascii(v).filter(|&n| n <= i32::MAX as u64) else {
                    return emit_bad_numeric_param(sys, cur, raw_flag);
                };
                cur.retry = n as u32;
            }
        }
        b"--retry-delay" => {
            if let Some(v) = val {
                let Some(ms) = parse_seconds_to_u64_ms(v) else {
                    return emit_bad_numeric_param(sys, cur, raw_flag);
                };
                cur.retry_delay_ms = ms;
            }
        }
        b"--retry-max-time" => {
            if let Some(v) = val {
                let Some(n) = parse_u64_ascii(v).filter(|&n| n <= (i64::MAX as u64) / 1000) else {
                    return emit_bad_numeric_param(sys, cur, raw_flag);
                };
                cur.retry_max_time = n;
            }
        }
        b"--parallel-max" => {
            if let Some(v) = val {
                cur.parallel_max = parse_u64_ascii(v).unwrap_or(50) as usize;
            }
        }
        b"--proto" => {
            if let Some(v) = val {
                if let Err(bad) = parse_proto_spec_strict(v) {
                    let mut msg = b"curl: unrecognized protocol '".to_vec();
                    msg.extend_from_slice(&bad);
                    msg.extend_from_slice(
                        b"'\ncurl: option --proto: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                    );
                    emit_stderr(sys, &msg);
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
                cur.proto_spec = Some(v.to_vec());
            }
        }
        b"--proto-default" => {
            if let Some(v) = val {
                let low = ascii_lower(v);
                let syntax_ok = !low.is_empty()
                    && low[0].is_ascii_alphabetic()
                    && low
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
                if !syntax_ok || !is_supported_scheme(&low) {
                    let mut msg = b"curl: (1) Unsupported protocol: ".to_vec();
                    msg.extend_from_slice(v);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return ParseOutcome::Err(CURLE_UNSUPPORTED_PROTOCOL);
                }
                cur.proto_default = Some(low);
            }
        }
        b"--proto-redir" => {
            if let Some(v) = val {
                if let Err(bad) = parse_proto_spec_strict(v) {
                    let mut msg = b"curl: unrecognized protocol '".to_vec();
                    msg.extend_from_slice(&bad);
                    msg.extend_from_slice(
                        b"'\ncurl: option --proto-redir: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                    );
                    emit_stderr(sys, &msg);
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
                cur.proto_redir_spec = Some(v.to_vec());
            }
        }
        b"--etag-save" => {
            if cur.urls.len() > 1 {
                emit_stderr(
                    sys,
                    b"curl: The etag options only work on a single URL\ncurl: option --etag-save: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                );
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            cur.etag_save = val.map(|v| v.to_vec());
        }
        b"--etag-compare" => {
            if cur.urls.len() > 1 {
                emit_stderr(
                    sys,
                    b"curl: The etag options only work on a single URL\ncurl: option --etag-compare: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                );
                return ParseOutcome::Err(CURLE_FAILED_INIT);
            }
            cur.etag_compare = val.map(|v| v.to_vec());
        }
        b"--config" => {
            if let Some(path) = val {
                if depth >= 16 {
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
                let Ok(cfg_bytes) = read_input_or_stdin(path, sys) else {
                    let mut msg = b"curl: cannot read config from '".to_vec();
                    msg.extend_from_slice(path);
                    msg.extend_from_slice(b"'\ncurl: option ");
                    msg.extend_from_slice(raw_flag);
                    msg.extend_from_slice(
                        b": error encountered when reading a file\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                    );
                    emit_diag(sys, cur.stderr_path.as_deref(), &msg);
                    return ParseOutcome::Err(CURLE_READ_ERROR);
                };
                let cfg_tokens = parse_curlrc_bytes_with_diag(
                    &cfg_bytes,
                    path,
                    if cur.silent { None } else { Some(&mut *sys) },
                );
                let cfg_refs: Vec<&[u8]> = cfg_tokens.iter().map(|v| v.as_slice()).collect();
                match parse_args_slice(sys, &cfg_refs, cur, transfers, depth + 1, vars) {
                    ParseOutcome::Continue => {}
                    ParseOutcome::Help(topic_opt) => {
                        let _ = emit_curl_help(sys, b"curl", topic_opt.as_deref());
                    }
                    ParseOutcome::Version => {
                        let _ = write_stdout_checked(sys, b"curl", CURL_VERSION_OUTPUT, 1);
                    }
                    ParseOutcome::Manual => {
                        if let Ok(man) = zlib_decompress(CURL_MANUAL_ZLIB, CURL_MANUAL_LEN) {
                            let _ = write_stdout_checked(sys, b"curl", &man, 1);
                        }
                    }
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
    vars: &mut CurlVars,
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
            if cur.urls.is_empty() {
                if depth == 0 || !transfers.is_empty() {
                    let mut msg = b"curl: missing URL before --next\ncurl: option ".to_vec();
                    msg.extend_from_slice(a);
                    msg.extend_from_slice(
                        b": is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                    );
                    emit_stderr(sys, &msg);
                    return ParseOutcome::Err(CURLE_FAILED_INIT);
                }
                reset_op_keeping_globals(cur);
                i += 1;
                continue;
            }
            transfers.push(cur.clone());
            reset_op_keeping_globals(cur);
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (opt_name, eq_val) = if let Some(eq) = a.iter().position(|&b| b == b'=') {
                (&a[..eq], Some(&a[eq + 1..]))
            } else {
                (a, None)
            };
            let (eff_opt_owned, is_expand) = if let Some(rest) = opt_name.strip_prefix(b"--expand-") {
                let mut candidate = b"--".to_vec();
                candidate.extend_from_slice(rest);
                (candidate, true)
            } else {
                (opt_name.to_vec(), false)
            };
            let eff_opt = eff_opt_owned.as_slice();
            let kind_opt = if is_expand {
                match long_option_kind_with_extras(eff_opt) {
                    Some(OptKind::ReqArg) => Some(OptKind::ReqArg),
                    _ => None,
                }
            } else {
                long_option_kind_with_extras(eff_opt)
            };
            let Some(kind) = kind_opt else {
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
                    if eff_opt == b"--help" {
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
                    } else if eff_opt == b"--help" {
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
            let expanded_val: Option<Vec<u8>> = if is_expand {
                if let Some(v) = val {
                    match expand_curl_variables(vars, v) {
                        Ok(ev) => Some(ev),
                        Err(code) => return ParseOutcome::Err(code),
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let final_val = expanded_val.as_deref().or(val);
            match apply_option(sys, cur, eff_opt, opt_name, final_val, depth, transfers, vars) {
                ParseOutcome::Continue => {}
                ParseOutcome::Next => {
                    if cur.urls.is_empty() {
                        if depth == 0 || !transfers.is_empty() {
                            emit_stderr(
                                sys,
                                b"curl: missing URL before --next\ncurl: option --next: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                            );
                            return ParseOutcome::Err(CURLE_FAILED_INIT);
                        }
                        reset_op_keeping_globals(cur);
                    } else {
                        transfers.push(cur.clone());
                        reset_op_keeping_globals(cur);
                    }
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
                    if cur.urls.is_empty() {
                        if depth == 0 || !transfers.is_empty() {
                            emit_stderr(
                                sys,
                                b"curl: missing URL before --next\ncurl: option -:: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                            );
                            return ParseOutcome::Err(CURLE_FAILED_INIT);
                        }
                        reset_op_keeping_globals(cur);
                    } else {
                        transfers.push(cur.clone());
                        reset_op_keeping_globals(cur);
                    }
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
                let short_tok = [b'-', ch];
                match apply_option(sys, cur, long_name, &short_tok, val, depth, transfers, vars) {
                    ParseOutcome::Continue => {}
                    ParseOutcome::Next => {
                        transfers.push(cur.clone());
                        reset_op_keeping_globals(cur);
                    }
                    other => return other,
                }
            }
            i += 1;
            continue;
        }

        if (cur.etag_save.is_some() || cur.etag_compare.is_some()) && !cur.urls.is_empty() {
            emit_stderr(
                sys,
                b"curl: The etag options only work on a single URL\ncurl: option --etag-save: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
            );
            return ParseOutcome::Err(CURLE_FAILED_INIT);
        }
        cur.urls.push(a.to_vec());
        i += 1;
    }

    ParseOutcome::Continue
}

// ---------------------------------------------------------------------------
// Single Transfer Execution + Retry + Output Writing
// ---------------------------------------------------------------------------

fn derive_remote_filename_from_path(scheme: &[u8], path: &[u8]) -> Option<Vec<u8>> {
    let mut trimmed = path;
    while trimmed.ends_with(b"/") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let base = trimmed.rsplit(|&b| b == b'/').next().unwrap_or(b"");
    if base.is_empty() || base == b"." || base == b".." {
        if matches!(scheme, b"http" | b"https") && path.starts_with(b"/") {
            Some(b"curl_response".to_vec())
        } else {
            None
        }
    } else {
        Some(base.to_vec())
    }
}

fn derive_remote_filename(url: &ParsedUrl) -> Option<Vec<u8>> {
    derive_remote_filename_from_path(&url.scheme, &url.path)
}

fn open_noclobber_excl(
    sys: &mut dyn Sys,
    base_path: &[u8],
    create_dirs: bool,
) -> Result<(Vec<u8>, i32), i32> {
    if create_dirs {
        ensure_parent_dirs(sys, base_path);
    }
    match sys.open_create_mode(base_path, 0o666, false, true) {
        Ok(fd) => return Ok((base_path.to_vec(), fd)),
        Err(17) | Err(21) => {} // EEXIST or EISDIR -> try numbered suffix
        Err(_) => return Err(CURLE_WRITE_ERROR),
    }
    let slash_pos = base_path.iter().rposition(|&b| b == b'/');
    let base_start = slash_pos.map(|p| p + 1).unwrap_or(0);
    let base_slice = &base_path[base_start..];
    let ext_dot = base_slice
        .iter()
        .rposition(|&b| b == b'.')
        .filter(|&rel| rel > 0 && rel + 1 < base_slice.len())
        .map(|rel| base_start + rel);
    for n in 1..=100u32 {
        let mut cand = Vec::with_capacity(base_path.len() + 8);
        if let Some(dot) = ext_dot {
            cand.extend_from_slice(&base_path[..dot]);
            cand.extend_from_slice(format!("-{n}.").as_bytes());
            cand.extend_from_slice(&base_path[dot + 1..]);
        } else {
            cand.extend_from_slice(base_path);
            cand.extend_from_slice(format!(".{n}").as_bytes());
        }
        match sys.open_create_mode(&cand, 0o666, false, true) {
            Ok(fd) => return Ok((cand, fd)),
            Err(17) | Err(21) => continue,
            Err(_) => return Err(CURLE_WRITE_ERROR),
        }
    }
    Err(CURLE_WRITE_ERROR)
}

fn open_excl_exact(sys: &mut dyn Sys, path: &[u8], create_dirs: bool) -> Result<i32, i32> {
    if create_dirs {
        ensure_parent_dirs(sys, path);
    }
    sys.open_create_mode(path, 0o666, false, true)
        .map_err(|_| CURLE_WRITE_ERROR)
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

fn execute_single_url_once<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    prog: &[u8],
    spec: &TransferSpec,
    raw_url: &[u8],
    output_override: Option<&[u8]>,
    urlnum: usize,
    dump_truncate: bool,
    append_retry: bool,
    can_retry: bool,
    cookies: &mut CookieStore,
    conn_pool: &mut Vec<ActiveConn<'a, 's>>,
) -> TransferResult {
    let mut res = TransferResult {
        url: raw_url.to_vec(),
        url_effective: raw_url.to_vec(),
        urlnum,
        ..Default::default()
    };

    if dump_truncate {
        if let Some(dh_path) = &spec.dump_header {
            if dh_path != b"-" && dh_path != b"%" {
                if write_file_trunc(*sys_cell.borrow_mut(), dh_path, b"", spec.create_dirs).is_err()
                {
                    res.exit_code = CURLE_WRITE_ERROR;
                    res.errormsg = b"Failed writing header".to_vec();
                    emit_err_if_allowed(*sys_cell.borrow_mut(), spec, b"curl: (23) Failed writing header\n");
                    return res;
                }
            }
        }
    }

    // Rewrite ipfs:// and ipns:// into HTTP gateway URLs when applicable
    let effective_raw_url: Vec<u8> = if let Some(rest) = raw_url.strip_prefix(b"ipfs://") {
        match rewrite_ipfs_url(*sys_cell.borrow(), b"ipfs", rest, spec.ipfs_gateway.as_deref()) {
            Ok(u) => u,
            Err(code) => {
                res.exit_code = code;
                return res;
            }
        }
    } else if let Some(rest) = raw_url.strip_prefix(b"ipns://") {
        match rewrite_ipfs_url(*sys_cell.borrow(), b"ipns", rest, spec.ipfs_gateway.as_deref()) {
            Ok(u) => u,
            Err(code) => {
                res.exit_code = code;
                return res;
            }
        }
    } else {
        raw_url.to_vec()
    };

    let parsed = match parse_url(
        &effective_raw_url,
        spec.proto_default.as_deref(),
        spec.path_as_is,
        spec.disallow_username_in_url,
    ) {
        Ok(u) => u,
        Err(code) => {
            res.exit_code = code;
            let mut s = sys_cell.borrow_mut();
            if code == CURLE_UNSUPPORTED_PROTOCOL {
                if let Some(pos) = effective_raw_url.windows(3).position(|w| w == b"://") {
                    let sch = ascii_lower(&effective_raw_url[..pos]);
                    let mut em = b"Protocol \"".to_vec();
                    em.extend_from_slice(&sch);
                    em.extend_from_slice(b"\" not supported");
                    let mut full = b"curl: (1) ".to_vec();
                    full.extend_from_slice(&em);
                    full.push(b'\n');
                    res.errormsg = em;
                    emit_err_if_allowed(*s, spec, &full);
                } else {
                    res.errormsg = b"Unsupported protocol".to_vec();
                    emit_err_if_allowed(*s, spec, b"curl: (1) Unsupported protocol\n");
                }
            } else if code == CURLE_FILE_COULDNT_READ_FILE {
                res.errormsg = b"Couldn't open file".to_vec();
                emit_err_if_allowed(*s, spec, b"curl: (37) Couldn't open file\n");
            } else {
                res.errormsg = b"URL using bad/illegal format or missing URL".to_vec();
                emit_err_if_allowed(
                    *s,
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
        emit_err_if_allowed(*sys_cell.borrow_mut(), spec, &msg);
        return res;
    }

    // Load cookie files lazily with parsed URL host/path context for header-dump files
    if !cookies.active && (!spec.cookies.is_empty() || spec.cookie_jar.is_some()) {
        let now_sec = sys_cell.borrow().clock_realtime_sec().unwrap_or(0);
        cookies.active = true;
        for cspec in &spec.cookies {
            if cspec.contains(&b'=') {
                cookies.add_inline(cspec);
            } else if cspec != b"none" {
                if let Ok(data) = sys_cell.borrow().read_file(cspec) {
                    cookies.load_file(
                        &data,
                        b"",
                        b"/",
                        spec.junk_session_cookies,
                        now_sec,
                    );
                }
            }
        }
    }

    let effective_spec_out;
    let eff_spec: &TransferSpec = if let Some(ov) = output_override {
        let mut s2 = spec.clone();
        s2.output = Some(ov.to_vec());
        effective_spec_out = s2;
        &effective_spec_out
    } else {
        spec
    };

    if eff_spec.skip_existing && !eff_spec.out_null && !eff_spec.remote_header_name {
        if let Ok(Some(out_p)) = resolve_output_target(eff_spec, &parsed, None) {
            if sys_cell.borrow().stat(&out_p, true).is_ok() {
                res.filename_effective = out_p.clone();
                if !eff_spec.silent {
                    let mut nmsg = b"Note: skips transfer, \"".to_vec();
                    nmsg.extend_from_slice(&out_p);
                    nmsg.extend_from_slice(b"\" exists locally\n");
                    emit_diag(*sys_cell.borrow_mut(), eff_spec.stderr_path.as_deref(), &nmsg);
                }
                res.exit_code = CURLE_OK;
                return res;
            }
        }
    }

    let resolved_continue_at = if let Some(off) = spec.continue_at {
        if off == 0 {
            None
        } else {
            Some(off)
        }
    } else if spec.continue_auto {
        if let Ok(Some(out_p)) = resolve_output_target(eff_spec, &parsed, None) {
            sys_cell
                .borrow()
                .stat(&out_p, true)
                .ok()
                .filter(|st| st.size > 0)
                .map(|st| st.size as u64)
        } else {
            None
        }
    } else {
        None
    };

    let use_http_proxy_for_proto = matches!(parsed.scheme.as_slice(), b"ftp" | b"gopher")
        && !spec.proxy_tunnel
        && select_proxy(*sys_cell.borrow(), spec, &parsed).is_some()
        && select_socks_proxy(*sys_cell.borrow(), spec, &parsed).is_none();

    let transfer_out: Result<(Vec<u8>, Vec<u8>, Option<Vec<u8>>, ParsedUrl), i32> = {
        let mut dispatch_spec_owned: Option<TransferSpec> = None;
        let mut cur_parsed = parsed.clone();
        let mut cross_proto_hdrs: Vec<u8> = Vec::new();
        loop {
            let active_spec = dispatch_spec_owned.as_ref().unwrap_or(spec);
            let use_http_proxy = matches!(cur_parsed.scheme.as_slice(), b"ftp" | b"gopher")
                && !active_spec.proxy_tunnel
                && select_proxy(*sys_cell.borrow(), active_spec, &cur_parsed).is_some()
                && select_socks_proxy(*sys_cell.borrow(), active_spec, &cur_parsed).is_none();
            let step: Result<(Vec<u8>, Vec<u8>, Option<Vec<u8>>, ParsedUrl), i32> = match cur_parsed.scheme.as_slice() {
                b"file" => {
                    file_transfer(*sys_cell.borrow_mut(), active_spec, &cur_parsed, &mut res)
                        .map(|(h, b)| (h, b, None, cur_parsed))
                }
                b"http" | b"https" => {
                    match http_transfer(
                        sys_cell,
                        active_spec,
                        cur_parsed.clone(),
                        resolved_continue_at,
                        &mut res,
                        cookies,
                        conn_pool,
                    ) {
                        Ok(HttpTransferOut::Done(h, b, cd, final_u)) => {
                            Ok((h, b, cd, final_u))
                        }
                        Ok(HttpTransferOut::CrossProtoRedirect(next_u, interim_raw_hdrs)) => {
                            cross_proto_hdrs.extend_from_slice(&interim_raw_hdrs);
                            if !active_spec.location_trusted {
                                let mut s2 = active_spec.clone();
                                s2.oauth2_bearer = None;
                                s2.user_pass = None;
                                dispatch_spec_owned = Some(s2);
                            }
                            cur_parsed = next_u;
                            continue;
                        }
                        Err(e) => Err(e),
                    }
                }
                b"ftp" if use_http_proxy => {
                    match http_transfer(
                        sys_cell,
                        active_spec,
                        cur_parsed.clone(),
                        resolved_continue_at,
                        &mut res,
                        cookies,
                        conn_pool,
                    ) {
                        Ok(HttpTransferOut::Done(h, b, cd, final_u)) => {
                            Ok((h, b, cd, final_u))
                        }
                        Ok(HttpTransferOut::CrossProtoRedirect(next_u, interim_raw_hdrs)) => {
                            cross_proto_hdrs.extend_from_slice(&interim_raw_hdrs);
                            cur_parsed = next_u;
                            continue;
                        }
                        Err(e) => Err(e),
                    }
                }
                b"gopher" if use_http_proxy => {
                    match http_transfer(
                        sys_cell,
                        active_spec,
                        cur_parsed.clone(),
                        resolved_continue_at,
                        &mut res,
                        cookies,
                        conn_pool,
                    ) {
                        Ok(HttpTransferOut::Done(h, b, cd, final_u)) => {
                            Ok((h, b, cd, final_u))
                        }
                        Ok(HttpTransferOut::CrossProtoRedirect(next_u, interim_raw_hdrs)) => {
                            cross_proto_hdrs.extend_from_slice(&interim_raw_hdrs);
                            cur_parsed = next_u;
                            continue;
                        }
                        Err(e) => Err(e),
                    }
                }
                b"ftp" | b"ftps" => {
                    ftp_transfer(
                        sys_cell,
                        active_spec,
                        &cur_parsed,
                        resolved_continue_at,
                        &mut res,
                        conn_pool,
                    )
                    .map(|(h, b)| (h, b, None, cur_parsed))
                }
                b"tftp" => {
                    tftp_transfer(*sys_cell.borrow_mut(), active_spec, &cur_parsed, &mut res)
                        .map(|b| (Vec::new(), b, None, cur_parsed))
                }
                b"dict" | b"gopher" | b"telnet" | b"mqtt" | b"pop3" | b"pop3s" | b"smtp"
                | b"smtps" | b"imap" | b"imaps" | b"rtsp" | b"ws" | b"wss" => {
                    proto_transfer(sys_cell, active_spec, &cur_parsed, &mut res, conn_pool)
                        .map(|(h, b)| (h, b, None, cur_parsed))
                }
                _ => Err(CURLE_UNSUPPORTED_PROTOCOL),
            };
            break match step {
                Ok((mut h, b, cd, fu)) => {
                    if !cross_proto_hdrs.is_empty() {
                        let mut merged = cross_proto_hdrs;
                        merged.extend_from_slice(&h);
                        h = merged;
                    }
                    Ok((h, b, cd, fu))
                }
                Err(e) => {
                    if !cross_proto_hdrs.is_empty() {
                        let mut merged = cross_proto_hdrs;
                        merged.extend_from_slice(&res.partial_headers);
                        res.partial_headers = merged;
                    }
                    Err(e)
                }
            };
        }
    };
    let _ = use_http_proxy_for_proto;

    let (raw_hdrs, body, cd_fname, final_parsed) = match transfer_out {
        Ok(v) => v,
        Err(code) => {
            if !spec.out_null && !spec.remove_on_error {
                let mut part_payload = Vec::new();
                let mut has_body = false;
                if spec.include_headers {
                    part_payload.extend_from_slice(&res.partial_headers);
                }
                if code != CURLE_RANGE_ERROR && (!spec.fail || spec.fail_with_body) {
                    if !spec.head && !res.partial_body.is_empty() {
                        part_payload.extend_from_slice(&res.partial_body);
                        has_body = true;
                    } else if spec.head && !spec.include_headers {
                        part_payload.extend_from_slice(&res.partial_headers);
                    }
                }
                if !part_payload.is_empty() {
                    if let Ok(out_p_opt) = resolve_output_target(eff_spec, &parsed, None) {
                        if let Some(out_p) = out_p_opt {
                            let mut s = sys_cell.borrow_mut();
                            let do_app = (spec.append
                                || append_retry
                                || resolved_continue_at.is_some())
                                && s.stat(&out_p, true).is_ok();
                            let wr = if do_app {
                                write_file_append(*s, &out_p, &part_payload)
                            } else {
                                write_file_trunc(*s, &out_p, &part_payload, spec.create_dirs)
                            };
                            if wr.is_ok() {
                                res.wrote_file = true;
                                res.wrote_file_body = has_body;
                            }
                        } else {
                            let _ = write_stdout_checked(*sys_cell.borrow_mut(), prog, &part_payload, CURLE_WRITE_ERROR);
                        }
                    }
                }
            }
            res.exit_code = code;
            let emsg = match code {
                CURLE_URL_MALFORMAT => b"URL using bad/illegal format or missing URL".as_slice(),
                CURLE_COULDNT_RESOLVE_HOST => b"Could not resolve host".as_slice(),
                CURLE_COULDNT_RESOLVE_PROXY => b"Could not resolve proxy".as_slice(),
                CURLE_COULDNT_CONNECT => b"Failed to connect to host".as_slice(),
                CURLE_PROXY => b"Proxy handshake error".as_slice(),
                CURLE_WEIRD_SERVER_REPLY => b"Invalid response header".as_slice(),
                CURLE_FTP_ACCEPT_FAILED => b"FTP accept failed".as_slice(),
                CURLE_FTP_WEIRD_227_FORMAT => b"Weird 227 format".as_slice(),
                CURLE_INTERFACE_FAILED => b"Interface error".as_slice(),
                CURLE_REMOTE_DISK_FULL => b"Remote disk full".as_slice(),
                CURLE_OPERATION_TIMEDOUT => b"Operation timed out".as_slice(),
                CURLE_RANGE_ERROR => b"HTTP server doesn't seem to support byte ranges. Cannot resume.".as_slice(),
                CURLE_BAD_DOWNLOAD_RESUME => b"Couldn't resume download".as_slice(),
                CURLE_BAD_FUNCTION_ARGUMENT => b"Bad function argument".as_slice(),
                CURLE_TOO_MANY_REDIRECTS => b"Maximum redirects followed".as_slice(),
                CURLE_SSL_CONNECT_ERROR => b"SSL connect error".as_slice(),
                CURLE_PEER_FAILED_VERIFICATION => b"SSL certificate problem".as_slice(),
                CURLE_USE_SSL_FAILED => b"Requested SSL level failed".as_slice(),
                CURLE_SSL_CACERT_BADFILE => b"Problem with the SSL CA cert".as_slice(),
                CURLE_FILE_COULDNT_READ_FILE => b"Couldn't open file".as_slice(),
                CURLE_REMOTE_ACCESS_DENIED => b"Access denied to remote resource".as_slice(),
                CURLE_FTP_COULDNT_SET_TYPE => b"Failed to set FTP type".as_slice(),
                CURLE_FTP_COULDNT_RETR_FILE => b"FTP: couldn't retrieve file".as_slice(),
                CURLE_FTP_PORT_FAILED => b"FTP PORT command failed".as_slice(),
                CURLE_QUOT_ERROR => b"Quote command returned error".as_slice(),
                CURLE_BAD_CONTENT_ENCODING => b"Unrecognized content encoding".as_slice(),
                CURLE_GOT_NOTHING => b"Empty reply from server".as_slice(),
                CURLE_PARTIAL_FILE => b"Transferred a partial file".as_slice(),
                CURLE_FILESIZE_EXCEEDED => b"Maximum file size exceeded".as_slice(),
                CURLE_LOGIN_DENIED => b"Login denied".as_slice(),
                CURLE_TFTP_PERM => b"TFTP: Access Violation".as_slice(),
                CURLE_REMOTE_FILE_NOT_FOUND => b"Remote file not found".as_slice(),
                CURLE_FTP_PRET_FAILED => b"PRET command not accepted".as_slice(),
                CURLE_TOO_LARGE => b"HTTP request too large".as_slice(),
                _ => b"Transfer error".as_slice(),
            };
            if res.errormsg.is_empty() {
                res.errormsg = emsg.to_vec();
            }
            if !(can_retry && is_transient_failure(spec, &res)) {
                let mut full = format!("curl: ({code}) ").into_bytes();
                full.extend_from_slice(&res.errormsg);
                full.push(b'\n');
                emit_err_if_allowed(*sys_cell.borrow_mut(), spec, &full);
            }
            return res;
        }
    };

    // Dump headers (-D) and handle -D - + -i line-by-line interleaving
    let mut interleave_dump_and_include = false;
    if let Some(dh_path) = &spec.dump_header {
        let mut dump_bytes = raw_hdrs.clone();
        dump_bytes.extend_from_slice(&res.dump_only_headers);
        dump_bytes.extend_from_slice(&res.trailers);
        let target_is_stdout = resolve_output_target(eff_spec, &final_parsed, cd_fname.as_deref())
            .ok()
            .flatten()
            .is_none();
        if dh_path == b"-" && spec.include_headers && target_is_stdout {
            interleave_dump_and_include = true;
        } else {
            let mut s = sys_cell.borrow_mut();
            if dh_path == b"-" {
                let _ = write_stdout_checked(*s, prog, &dump_bytes, CURLE_WRITE_ERROR);
            } else if dh_path == b"%" {
                emit_diag(*s, spec.stderr_path.as_deref(), &dump_bytes);
            } else {
                let wr = if dump_truncate {
                    write_file_trunc(*s, dh_path, &dump_bytes, spec.create_dirs)
                } else {
                    write_file_append(*s, dh_path, &dump_bytes)
                };
                if wr.is_err() {
                    res.exit_code = CURLE_WRITE_ERROR;
                    return res;
                }
            }
        }
    }

    // Handle -f / --fail and --fail-with-body
    let range_already_done = resolved_continue_at.filter(|&o| o > 0).is_some()
        && !spec.head
        && (res.http_code == 416
            || (res.http_code == 200
                && header_get(&res.resp_headers, b"content-length")
                    .and_then(parse_u64_ascii)
                    == resolved_continue_at));
    let is_http_err = (final_parsed.scheme == b"http" || final_parsed.scheme == b"https")
        && res.http_code >= 400
        && !range_already_done;
    if spec.fail && is_http_err {
        if !spec.out_null && !spec.remove_on_error && spec.include_headers && !raw_hdrs.is_empty() {
            if let Ok(out_p_opt) = resolve_output_target(eff_spec, &final_parsed, cd_fname.as_deref())
            {
                if let Some(out_p) = out_p_opt {
                    let mut s = sys_cell.borrow_mut();
                    let do_app = (spec.append || append_retry || resolved_continue_at.is_some())
                        && s.stat(&out_p, true).is_ok();
                    let wr = if do_app {
                        write_file_append(*s, &out_p, &raw_hdrs)
                    } else {
                        write_file_trunc(*s, &out_p, &raw_hdrs, spec.create_dirs)
                    };
                    if wr.is_ok() {
                        res.wrote_file = true;
                        res.wrote_file_body = false;
                    }
                } else {
                    let _ = write_stdout_checked(*sys_cell.borrow_mut(), prog, &raw_hdrs, CURLE_WRITE_ERROR);
                }
            }
        }
        res.exit_code = CURLE_HTTP_RETURNED_ERROR;
        res.errormsg = format!("The requested URL returned error: {}", res.http_code).into_bytes();
        if !(can_retry && is_transient_failure(spec, &res)) {
            let mut msg = b"curl: (22) ".to_vec();
            msg.extend_from_slice(&res.errormsg);
            msg.push(b'\n');
            emit_err_if_allowed(*sys_cell.borrow_mut(), spec, &msg);
        }
        return res;
    }

    let body_non_empty = !body.is_empty();
    let payload = if !interleave_dump_and_include
        && !spec.include_headers
        && !spec.head
        && res.trailers.is_empty()
    {
        body
    } else {
        let mut p = Vec::new();
        if interleave_dump_and_include {
            let mut combined_hdrs = raw_hdrs.clone();
            combined_hdrs.extend_from_slice(&res.dump_only_headers);
            for line in combined_hdrs.split_inclusive(|&b| b == b'\n') {
                p.extend_from_slice(line);
                p.extend_from_slice(line);
            }
        } else if spec.include_headers {
            p.extend_from_slice(&raw_hdrs);
        }
        if !spec.head {
            p.extend_from_slice(&body);
        } else if !spec.include_headers {
            p.extend_from_slice(&raw_hdrs);
        }
        if spec.include_headers && !res.trailers.is_empty() {
            p.extend_from_slice(&res.trailers);
        }
        p
    };

    if !spec.out_null {
        let out_path_opt = match resolve_output_target(eff_spec, &final_parsed, cd_fname.as_deref()) {
            Ok(p) => p,
            Err(code) => {
                res.exit_code = code;
                emit_err_if_allowed(*sys_cell.borrow_mut(), spec, b"curl: (23) Remote file name has no length\n");
                return res;
            }
        };

        if let Some(mut out_path) = out_path_opt {
            let mut s = sys_cell.borrow_mut();
            if spec.skip_existing && s.stat(&out_path, true).is_ok() {
                res.filename_effective = out_path.clone();
                let mut nmsg = b"Note: skips transfer, \"".to_vec();
                nmsg.extend_from_slice(&out_path);
                nmsg.extend_from_slice(b"\" exists locally\n");
                emit_diag(*s, spec.stderr_path.as_deref(), &nmsg);
                res.exit_code = CURLE_OK;
                return res;
            }
            let do_append = (spec.append && spec.upload_file.is_none())
                || ((resolved_continue_at.is_some() || append_retry)
                    && !spec.head
                    && spec.upload_file.is_none());
            let skip_unmodified_overwrite = ((res.http_code == 304 && spec.etag_compare.is_some())
                || res.timecond_unmet)
                && payload.is_empty();
            let skip_empty_resume_overwrite = (resolved_continue_at.is_some() || skip_unmodified_overwrite)
                && !spec.head
                && payload.is_empty()
                && s.stat(&out_path, true).is_ok();
            let write_res = if skip_empty_resume_overwrite || skip_unmodified_overwrite {
                res.filename_effective = out_path.clone();
                Ok(())
            } else if spec.no_clobber {
                match open_noclobber_excl(*s, &out_path, spec.create_dirs) {
                    Ok((cand, fd)) => {
                        out_path = cand;
                        res.filename_effective = out_path.clone();
                        write_fd_all_and_close(*s, fd, &payload)
                    }
                    Err(code) => {
                        res.filename_effective = out_path.clone();
                        Err(code)
                    }
                }
            } else if spec.remote_header_name && !spec.explicit_clobber {
                res.filename_effective = out_path.clone();
                match open_excl_exact(*s, &out_path, spec.create_dirs) {
                    Ok(fd) => write_fd_all_and_close(*s, fd, &payload),
                    Err(code) => Err(code),
                }
            } else if do_append && s.stat(&out_path, true).is_ok() {
                res.filename_effective = out_path.clone();
                write_file_append(*s, &out_path, &payload)
            } else {
                res.filename_effective = out_path.clone();
                write_file_trunc(*s, &out_path, &payload, spec.create_dirs)
            };
            if write_res.is_err() {
                if spec.remove_on_error && !spec.no_clobber && !(spec.remote_header_name && !spec.explicit_clobber) {
                    let _ = s.unlink(&out_path);
                }
                res.exit_code = CURLE_WRITE_ERROR;
                emit_err_if_allowed(*s, spec, b"curl: (23) Failed writing body\n");
                return res;
            }
            if !skip_empty_resume_overwrite && !skip_unmodified_overwrite {
                res.wrote_file = true;
                res.wrote_file_body = !spec.head && body_non_empty;
            }
            if spec.remote_time {
                if let Some(mtime) = res.remote_mtime {
                    let _ = s.utimensat_path(
                        None,
                        Some(&out_path),
                        Some([(mtime, 0), (mtime, 0)]),
                        false,
                    );
                }
            }
        } else if !payload.is_empty() {
            if let Err(c) = write_stdout_checked(*sys_cell.borrow_mut(), prog, &payload, CURLE_WRITE_ERROR) {
                res.exit_code = c;
                return res;
            }
        }
    }

    if spec.fail_with_body && is_http_err {
        res.exit_code = CURLE_HTTP_RETURNED_ERROR;
        res.errormsg = format!("The requested URL returned error: {}", res.http_code).into_bytes();
        let mut msg = b"curl: (22) ".to_vec();
        msg.extend_from_slice(&res.errormsg);
        msg.push(b'\n');
        emit_err_if_allowed(*sys_cell.borrow_mut(), spec, &msg);
        return res;
    }

    res
}

fn is_transient_failure(spec: &TransferSpec, res: &TransferResult) -> bool {
    if spec.retry_all_errors && res.exit_code != 0 {
        return true;
    }
    if res.exit_code == CURLE_WRITE_ERROR || res.exit_code == CURLE_RANGE_ERROR {
        return false;
    }
    if matches!(res.http_code, 408 | 429 | 500 | 502 | 503 | 504) {
        return true;
    }
    match res.exit_code {
        CURLE_OPERATION_TIMEDOUT | CURLE_PARTIAL_FILE | CURLE_GOT_NOTHING | CURLE_RECV_ERROR | CURLE_SEND_ERROR => true,
        CURLE_COULDNT_CONNECT if spec.retry_connrefused => true,
        _ if res.ftp_transient => true,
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

fn execute_single_url<'a, 's>(
    sys_cell: &'a RefCell<&'s mut dyn Sys>,
    prog: &[u8],
    spec: &TransferSpec,
    raw_url: &[u8],
    output_override: Option<&[u8]>,
    urlnum: usize,
    dump_truncate: bool,
    cookies: &mut CookieStore,
    conn_pool: &mut Vec<ActiveConn<'a, 's>>,
) -> i32 {
    let start_us = now_us(*sys_cell.borrow());
    let mut attempts = 0u32;
    let mut backoff = 1u64;
    let mut append_retry = false;

    let mut res = loop {
        let mut r = execute_single_url_once(
            sys_cell,
            prog,
            spec,
            raw_url,
            output_override,
            urlnum,
            dump_truncate && attempts == 0,
            append_retry,
            attempts < spec.retry,
            cookies,
            conn_pool,
        );
        r.num_retries = attempts;
        if attempts >= spec.retry || !is_transient_failure(spec, &r) {
            break r;
        }
        let (sleep_s, sleep_ns) = if let Some(ra) = r.retry_after_secs {
            (ra, 0u32)
        } else if spec.retry_delay_ms > 0 {
            (
                spec.retry_delay_ms / 1000,
                ((spec.retry_delay_ms % 1000) * 1_000_000) as u32,
            )
        } else {
            let cur = backoff;
            backoff = (backoff * 2).min(600);
            (cur, 0u32)
        };
        if spec.retry_max_time > 0 {
            let elapsed_s = now_us(*sys_cell.borrow()).saturating_sub(start_us) / 1_000_000;
            if elapsed_s >= spec.retry_max_time || elapsed_s.saturating_add(sleep_s) > spec.retry_max_time {
                break r;
            }
        }
        append_retry = r.wrote_file && !r.wrote_file_body;
        let _ = sys_cell.borrow_mut().nanosleep(sleep_s, sleep_ns);
        attempts += 1;
    };
    res.num_retries = attempts;

    if spec.progress_bar && !spec.silent && res.exit_code == 0 {
        let bar = b"\r######################################################################## 100.0%\n";
        emit_diag(*sys_cell.borrow_mut(), spec.stderr_path.as_deref(), bar);
    }

    let elapsed_us = now_us(*sys_cell.borrow()).saturating_sub(start_us);
    if let Some(wo) = &spec.write_out {
        let (out_s, err_s) =
            format_write_out_inner(Some(*sys_cell.borrow_mut()), wo, &res, elapsed_us);
        if !out_s.is_empty() {
            if let Err(c) = write_stdout_checked(*sys_cell.borrow_mut(), prog, &out_s, CURLE_WRITE_ERROR) {
                return c;
            }
        }
        if !err_s.is_empty() {
            emit_diag(*sys_cell.borrow_mut(), spec.stderr_path.as_deref(), &err_s);
        }
    }

    res.exit_code
}

const HELP_CATEGORIES: &[(&[u8], &[u8])] = &[
    (b"auth", b"Authentication methods"),
    (b"connection", b"Manage connections"),
    (b"curl", b"The command line tool itself"),
    (b"deprecated", b"Legacy"),
    (b"dns", b"Names and resolving"),
    (b"file", b"FILE protocol"),
    (b"ftp", b"FTP protocol"),
    (b"global", b"Global options"),
    (b"http", b"HTTP and HTTPS protocol"),
    (b"imap", b"IMAP protocol"),
    (b"ldap", b"LDAP protocol"),
    (b"mqtt", b"MQTT protocol"),
    (b"output", b"File system output"),
    (b"pop3", b"POP3 protocol"),
    (b"post", b"HTTP POST specific"),
    (b"proxy", b"Options for proxies"),
    (b"scp", b"SCP protocol"),
    (b"sftp", b"SFTP protocol"),
    (b"smtp", b"SMTP protocol"),
    (b"ssh", b"SSH protocol"),
    (b"telnet", b"TELNET protocol"),
    (b"tftp", b"TFTP protocol"),
    (b"timeout", b"Timeouts and delays"),
    (b"tls", b"TLS/SSL related"),
    (b"upload", b"Upload, sending data"),
    (b"verbose", b"Tracing, logging etc"),
];

fn format_help_categories_table() -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, desc) in HELP_CATEGORIES {
        let ns = core::str::from_utf8(name).unwrap_or("");
        let ds = core::str::from_utf8(desc).unwrap_or("");
        out.extend_from_slice(format!(" {:<11} {}\n", ns, ds).as_bytes());
    }
    out
}

fn format_help_category(cat_idx: usize, cols: usize) -> Vec<u8> {
    let (cat, desc) = HELP_CATEGORIES[cat_idx];
    let cat_bit = 1u32 << (cat_idx + 1);
    let mut longopt = 5usize;
    let mut longdesc = 5usize;
    for &(opt_s, desc_s, mask) in CURL_HELP_ENTRIES {
        if (mask & cat_bit) == 0 {
            continue;
        }
        longopt = longopt.max(opt_s.len());
        longdesc = longdesc.max(desc_s.len());
    }
    if longdesc > cols {
        longopt = 0;
    } else if longopt + longdesc > cols {
        longopt = cols.saturating_sub(longdesc);
    }

    let cs = core::str::from_utf8(cat).unwrap_or("");
    let ds = core::str::from_utf8(desc).unwrap_or("");
    let mut out = format!("{cs}: {ds}\n").into_bytes();
    for &(opt_s, desc_s, mask) in CURL_HELP_ENTRIES {
        if (mask & cat_bit) == 0 {
            continue;
        }
        let mut opt_w = longopt;
        if cols >= 2 && opt_w + desc_s.len() >= cols - 2 {
            if desc_s.len() < cols - 2 {
                opt_w = (cols - 3).saturating_sub(desc_s.len());
            } else {
                opt_w = 0;
            }
        }
        out.extend_from_slice(format!(" {:<opt_w$}  {}\n", opt_s, desc_s).as_bytes());
    }
    out
}

fn emit_curl_help(sys: &mut dyn Sys, prog: &[u8], topic_opt: Option<&[u8]>) -> Result<(), i32> {
    let cols = sys
        .env_var(b"COLUMNS")
        .and_then(|v| parse_u64_ascii(&v))
        .filter(|&n| n >= 20)
        .unwrap_or(79) as usize;
    match topic_opt {
        None => {
            if let Ok(text) = zlib_decompress(CURL_HELP_ZLIB, CURL_HELP_LEN) {
                write_stdout_checked(sys, prog, &text, 1)?;
            }
        }
        Some(arg) if arg.eq_ignore_ascii_case(b"all") => {
            if let Ok(text) = zlib_decompress(CURL_HELP_ALL_ZLIB, CURL_HELP_ALL_LEN) {
                write_stdout_checked(sys, prog, &text, 1)?;
            }
        }
        Some(arg) if arg.eq_ignore_ascii_case(b"category") => {
            let table = format_help_categories_table();
            write_stdout_checked(sys, prog, &table, 1)?;
        }
        Some(arg) if arg.starts_with(b"-") => {
            let valid_opt = if arg.starts_with(b"--") {
                if long_option_kind_with_extras(arg).is_some() {
                    true
                } else if let Some(s) = arg.strip_prefix(b"--no-") {
                    let base = [b"--", s].concat();
                    long_option_kind_with_extras(&base).is_some()
                } else {
                    false
                }
            } else if arg.len() == 2 {
                short_to_long(arg[1]).is_some()
            } else {
                false
            };
            let block = if valid_opt {
                zlib_decompress(CURL_MANUAL_ZLIB, CURL_MANUAL_LEN)
                    .ok()
                    .and_then(|man| find_manual_option_block(&man, arg))
            } else {
                None
            };
            if let Some(b) = block {
                write_stdout_checked(sys, prog, &b, 1)?;
            } else {
                emit_stderr(
                    sys,
                    b"Incorrect option name to show help for, see curl -h\n",
                );
            }
        }
        Some(arg) => {
            if let Some(cat_idx) = HELP_CATEGORIES
                .iter()
                .position(|(c, _)| c.eq_ignore_ascii_case(arg))
            {
                let out = format_help_category(cat_idx, cols);
                write_stdout_checked(sys, prog, &out, 1)?;
            } else {
                let mut out =
                    b"Unknown category provided, here is a list of all categories:\n\n".to_vec();
                out.extend_from_slice(&format_help_categories_table());
                write_stdout_checked(sys, prog, &out, 1)?;
            }
        }
    }
    Ok(())
}

fn find_manual_option_block(manual: &[u8], opt: &[u8]) -> Option<Vec<u8>> {
    let start_scan = manual
        .windows(14)
        .position(|w| w == b"\nALL OPTIONS\n")
        .unwrap_or(0);
    let hay = &manual[start_scan..];
    let is_long = opt.starts_with(b"--");
    let short_ch = if !is_long && opt.len() == 2 && opt[0] == b'-' {
        Some(opt[1])
    } else {
        None
    };

    let mut pos = 0usize;
    let mut match_start: Option<usize> = None;
    while pos < hay.len() {
        let line_end = hay[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|r| pos + r)
            .unwrap_or(hay.len());
        let line = &hay[pos..line_end];
        if let Some(after_indent) = line.strip_prefix(b"    -") {
            let full_opt_part = trim_ascii(&line[4..]);
            let matched = if is_long {
                let mut hit = false;
                if let Some(rest) = full_opt_part.strip_prefix(opt) {
                    hit = rest.is_empty()
                        || matches!(rest[0], b' ' | b'\t' | b',' | b'<' | b'[' | b'=');
                } else if after_indent.len() >= 3 && after_indent[1] == b',' && after_indent[2] == b' ' {
                    let after_comma = &after_indent[3..];
                    if let Some(rest) = after_comma.strip_prefix(opt) {
                        hit = rest.is_empty()
                            || matches!(rest[0], b' ' | b'\t' | b',' | b'<' | b'[' | b'=');
                    }
                }
                hit
            } else if let Some(ch) = short_ch {
                after_indent.first() == Some(&ch)
                    && after_indent
                        .get(1)
                        .map(|&b| matches!(b, b',' | b' ' | b'\t' | b'<'))
                        .unwrap_or(true)
            } else {
                false
            };
            if matched {
                match_start = Some(pos);
                pos = if line_end < hay.len() { line_end + 1 } else { hay.len() };
                break;
            }
        }
        pos = if line_end < hay.len() { line_end + 1 } else { hay.len() };
    }
    let mstart = match_start?;
    let mut mend = hay.len();
    let mut cur_p = pos;
    while cur_p < hay.len() {
        let line_end = hay[cur_p..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|r| cur_p + r)
            .unwrap_or(hay.len());
        let line = &hay[cur_p..line_end];
        if line.starts_with(b"    -") || line == b"FILES" {
            mend = cur_p;
            break;
        }
        cur_p = if line_end < hay.len() { line_end + 1 } else { hay.len() };
    }
    Some(hay[mstart..mend].to_vec())
}

fn find_startup_curlrc_path(sys: &dyn Sys) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    let curl_home = sys.env_var(b"CURL_HOME").filter(|v| !v.is_empty());
    let xdg = sys.env_var(b"XDG_CONFIG_HOME").filter(|v| !v.is_empty());
    let home = sys.env_var(b"HOME").filter(|v| !v.is_empty());
    if let Some(ch) = &curl_home {
        let mut p = ch.clone();
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend_from_slice(b".curlrc");
        candidates.push(p);
    }
    if let Some(x) = &xdg {
        let mut p = x.clone();
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend_from_slice(b"curlrc");
        candidates.push(p);
    }
    if curl_home.is_none() {
        if let Some(h) = &home {
            let mut p = h.clone();
            if !p.ends_with(b"/") {
                p.push(b'/');
            }
            p.extend_from_slice(b".curlrc");
            candidates.push(p);
        }
    }
    if xdg.is_none() {
        if let Some(base) = curl_home.as_ref().or(home.as_ref()) {
            let mut p = base.clone();
            if !p.ends_with(b"/") {
                p.push(b'/');
            }
            p.extend_from_slice(b".config/curlrc");
            candidates.push(p);
        }
    }
    for path in candidates {
        if let Ok(bytes) = sys.read_file(&path) {
            return Some((path, bytes));
        }
    }
    None
}

fn form_hdrs_to_vec(sys: &mut dyn Sys, headers_specs: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for hs in headers_specs {
        let u = unquote_form_val(hs);
        if let Some(p) = u.strip_prefix(b"@") {
            if let Ok(hdr_bytes) = read_input_or_stdin(p, sys) {
                for (hn, hv) in parse_mime_headers_file_bytes(&hdr_bytes) {
                    let mut line = hn;
                    line.extend_from_slice(b": ");
                    line.extend_from_slice(&hv);
                    out.push(line);
                }
            }
        } else {
            out.push(u);
        }
    }
    out
}

fn form_items_to_libcurl_mime(sys: &mut dyn Sys, items: &[FormItem]) -> Vec<LibcurlMimeField> {
    let mut fields = Vec::new();
    for item in items {
        let Some(eq) = item.spec.iter().position(|&b| b == b'=') else {
            continue;
        };
        let name = item.spec[..eq].to_vec();
        let val = &item.spec[eq + 1..];
        if !item.literal && (val.starts_with(b"@") || val.starts_with(b"<")) {
            let is_file_upload = val.starts_with(b"@");
            let rest = &val[1..];
            let multi_files = if is_file_upload {
                split_form_commas_outside_quotes(rest)
            } else {
                vec![rest]
            };
            if is_file_upload && multi_files.len() > 1 {
                let mut subparts = Vec::with_capacity(multi_files.len());
                for sub_spec in multi_files {
                    let parts = split_form_params(sub_spec);
                    let path = unquote_form_val(parts[0]);
                    let (ctype, custom_fname, encoder, headers_specs) =
                        parse_form_kv_params(&parts[1..]);
                    subparts.push(LibcurlMimeSubPart {
                        data_or_file: path,
                        is_file: true,
                        filename: custom_fname,
                        mime_type: ctype,
                        encoder,
                        headers: form_hdrs_to_vec(sys, &headers_specs),
                    });
                }
                fields.push(LibcurlMimeField::Multi { name, subparts });
            } else {
                let parts = split_form_params(rest);
                let path = unquote_form_val(parts[0]);
                let (ctype, custom_fname, encoder, headers_specs) =
                    parse_form_kv_params(&parts[1..]);
                let (data_or_file, is_file) = if is_file_upload {
                    (path, true)
                } else {
                    (read_input_or_stdin(&path, sys).unwrap_or_default(), false)
                };
                fields.push(LibcurlMimeField::Single {
                    name,
                    part: LibcurlMimeSubPart {
                        data_or_file,
                        is_file,
                        filename: custom_fname,
                        mime_type: ctype,
                        encoder,
                        headers: form_hdrs_to_vec(sys, &headers_specs),
                    },
                });
            }
        } else if item.literal {
            fields.push(LibcurlMimeField::Single {
                name,
                part: LibcurlMimeSubPart {
                    data_or_file: val.to_vec(),
                    is_file: false,
                    filename: None,
                    mime_type: None,
                    encoder: None,
                    headers: Vec::new(),
                },
            });
        } else {
            let parts = split_form_params(val);
            let field_val = unquote_form_val(parts[0]);
            let (ctype, custom_fname, encoder, headers_specs) =
                parse_form_kv_params(&parts[1..]);
            fields.push(LibcurlMimeField::Single {
                name,
                part: LibcurlMimeSubPart {
                    data_or_file: field_val,
                    is_file: false,
                    filename: custom_fname,
                    mime_type: ctype,
                    encoder,
                    headers: form_hdrs_to_vec(sys, &headers_specs),
                },
            });
        }
    }
    fields
}

pub fn run_curl(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"curl");
    let mut transfers: Vec<TransferSpec> = Vec::new();
    let mut cur = TransferSpec::default();
    let mut vars = CurlVars::default();

    let first_arg = args.get(1).copied();
    let disable_curlrc = first_arg
        .map(|a| a.starts_with(b"-q") || a == b"--disable")
        .unwrap_or(false);
    let mut startup_curlrc_path: Option<Vec<u8>> = None;
    if !disable_curlrc {
        if let Some((rc_path, rc_bytes)) = find_startup_curlrc_path(sys) {
            let rc_toks = parse_curlrc_bytes_with_diag(&rc_bytes, &rc_path, Some(&mut *sys));
            let rc_refs: Vec<&[u8]> = rc_toks.iter().map(|v| v.as_slice()).collect();
            match parse_args_slice(sys, &rc_refs, &mut cur, &mut transfers, 1, &mut vars) {
                ParseOutcome::Continue => startup_curlrc_path = Some(rc_path),
                ParseOutcome::Next => {
                    if !cur.urls.is_empty() {
                        transfers.push(cur);
                    }
                    cur = TransferSpec::default();
                    startup_curlrc_path = Some(rc_path);
                }
                ParseOutcome::Err(c) => return c,
                _ => startup_curlrc_path = Some(rc_path),
            }
        }
    }

    match parse_args_slice(sys, &args[1..], &mut cur, &mut transfers, 0, &mut vars) {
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
        ParseOutcome::Help(topic_opt) => {
            if let Err(c) = emit_curl_help(sys, prog, topic_opt.as_deref()) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        ParseOutcome::Next => {
            if !cur.urls.is_empty() {
                transfers.push(cur.clone());
            } else {
                emit_stderr(
                    sys,
                    b"curl: missing URL before --next\ncurl: option --next: is badly used here\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
                );
                return CURLE_FAILED_INIT;
            }
            reset_op_keeping_globals(&mut cur);
        }
        ParseOutcome::Err(code) => return code,
    }
    let has_prev_transfers = !transfers.is_empty();
    let cur_urls_empty = cur.urls.is_empty();
    let final_globals = cur.clone();
    transfers.push(cur);
    for tr in &mut transfers {
        tr.silent = final_globals.silent;
        tr.show_error = final_globals.show_error;
        tr.verbose = final_globals.verbose;
        tr.trace_enabled = final_globals.trace_enabled;
        tr.stderr_path = final_globals.stderr_path.clone();
        tr.fail_early = final_globals.fail_early;
        tr.libcurl_path = final_globals.libcurl_path.clone();
        tr.parallel = final_globals.parallel;
        tr.parallel_max = final_globals.parallel_max;
    }

    if let Some(rc_path) = startup_curlrc_path {
        if let Some(t0) = transfers.first() {
            if (t0.verbose || t0.trace_enabled) && !t0.silent {
                let msg = format!("Note: Read config file from '{}'\n", StringLossy(&rc_path));
                emit_diag(sys, t0.stderr_path.as_deref(), msg.as_bytes());
            }
        }
    }

    if (has_prev_transfers && cur_urls_empty) || transfers.iter().all(|t| t.urls.is_empty()) {
        emit_stderr(
            sys,
            b"curl: (2) no URL specified\ncurl: try 'curl --help' or 'curl --manual' for more information\n",
        );
        return CURLE_FAILED_INIT;
    }

    // Handle --libcurl before/alongside execution if requested
    if let Some(first_tr) = transfers.first() {
        if let Some(lc_path) = &first_tr.libcurl_path {
            let mut lc_ops_storage: Vec<(
                Vec<u8>,
                Option<Vec<u8>>,
                Option<Vec<u8>>,
                Option<Vec<u8>>,
                bool,
                Option<u64>,
                bool,
                Vec<LibcurlMimeField>,
            )> = Vec::with_capacity(transfers.len());
            for tr in &transfers {
                if let Some(u) = tr.urls.first() {
                    let eff_url: Vec<u8> = if tr.get_mode && !tr.data_items.is_empty() {
                        let mut q = u.clone();
                        let mut first_q = !u.contains(&b'?');
                        for it in &tr.data_items {
                            if let Ok(b) = read_data_spec_bytes(sys, it) {
                                q.push(if first_q { b'?' } else { b'&' });
                                first_q = false;
                                q.extend_from_slice(&b);
                            }
                        }
                        q
                    } else {
                        u.clone()
                    };
                    let postfields_buf: Option<Vec<u8>> =
                        if !tr.data_items.is_empty() && !tr.get_mode {
                            let mut combined = Vec::new();
                            for (idx, it) in tr.data_items.iter().enumerate() {
                                if idx > 0 {
                                    combined.push(b'&');
                                }
                                if let Ok(b) = read_data_spec_bytes(sys, it) {
                                    combined.extend_from_slice(&b);
                                }
                            }
                            Some(combined)
                        } else {
                            None
                        };
                    let upload_sz = tr
                        .upload_file
                        .as_deref()
                        .filter(|p| *p != b"-" && *p != b".")
                        .and_then(|p| sys.stat(p, true).ok())
                        .map(|st| st.size.max(0) as u64);
                    let is_ftp = u.len() >= 6
                        && (u[..6].eq_ignore_ascii_case(b"ftp://")
                            || u[..7.min(u.len())].eq_ignore_ascii_case(b"ftps://"));
                    let ssl_expr = match (&tr.ssl_version, &tr.ssl_max_version) {
                        (Some(a), Some(b)) => {
                            Some([b"(", a.as_slice(), b" | ", b.as_slice(), b")"].concat())
                        }
                        (Some(a), None) => Some(a.clone()),
                        (None, Some(b)) => Some(
                            [b"(CURL_SSLVERSION_TLSv1_2 | ".as_slice(), b.as_slice(), b")"].concat(),
                        ),
                        (None, None) => None,
                    };
                    let mime_fields = form_items_to_libcurl_mime(sys, &tr.form_items);
                    lc_ops_storage.push((
                        eff_url,
                        postfields_buf,
                        ssl_expr,
                        tr.proxy_ssl_version.clone(),
                        is_ftp,
                        upload_sz,
                        tr.upload_file.is_some(),
                        mime_fields,
                    ));
                }
            }
            if !lc_ops_storage.is_empty() {
                let mut lc_opts: Vec<LibcurlDumpOpts<'_>> = Vec::with_capacity(lc_ops_storage.len());
                let mut st_idx = 0usize;
                for tr in &transfers {
                    if tr.urls.is_empty() {
                        continue;
                    }
                    let st = &lc_ops_storage[st_idx];
                    st_idx += 1;
                    lc_opts.push(LibcurlDumpOpts {
                        url: &st.0,
                        user_agent: tr.user_agent.as_deref(),
                        userpwd: tr.user_pass.as_deref(),
                        httpauth_basic: tr.explicit_basic,
                        cookies: &tr.cookies,
                        proto_spec: tr.proto_spec.as_deref(),
                        custom_request: tr.method.as_deref(),
                        headers: &tr.headers,
                        verbose: tr.verbose || tr.trace_enabled,
                        insecure: tr.insecure,
                        max_redirs: tr.max_redirs,
                        postfields: st.1.as_deref(),
                        mime_fields: &st.7,
                        upload: st.6,
                        upload_size: st.5,
                        dirlistonly: tr.list_only,
                        ftp_skip_pasv_ip: st.4 && tr.ftp_skip_pasv_ip,
                        mail_from: tr.mail_from.as_deref(),
                        mail_rcpt: &tr.mail_rcpt,
                        quote_cmds: &tr.quote_cmds,
                        proxy: tr.proxy.as_deref(),
                        proxy_service_name: tr.proxy_service_name.as_deref(),
                        ssl_version_expr: st.2.as_deref(),
                        proxy_ssl_version_expr: st.3.as_deref(),
                    });
                }
                let code = build_libcurl_c(&lc_opts);
                let _ = write_file_trunc(sys, lc_path, &code, first_tr.create_dirs);
            }
        }
    }

    for tr in &transfers {
        if tr.explicit_req_arg && !tr.silent {
            if let Some(m) = &tr.method {
                let dflt_opt = match tr.req_kind {
                    HttpReqKind::Head => Some(b"HEAD".as_slice()),
                    HttpReqKind::Upload => Some(b"PUT".as_slice()),
                    HttpReqKind::Post | HttpReqKind::Form => Some(b"POST".as_slice()),
                    HttpReqKind::Unset => None,
                };
                if let Some(dflt) = dflt_opt {
                    if m.eq_ignore_ascii_case(dflt) {
                        let dflt_s = core::str::from_utf8(dflt).unwrap_or("GET");
                        let msg = format!(
                            "Note: Unnecessary use of -X or --request, {dflt_s} is already inferred.\n"
                        );
                        emit_diag(sys, tr.stderr_path.as_deref(), msg.as_bytes());
                    }
                }
            }
        }
    }

    {
        let sys_cell = RefCell::new(&mut *sys);
        let mut conn_pool: Vec<ActiveConn<'_, '_>> = Vec::new();
        let mut fc = 0i32;
        let mut url_idx = 0usize;

        'outer: for tr in &transfers {
            fc = 0;
            let mut cookies = CookieStore::default();
            let mut total_expanded_urls = 0usize;
            for (local_idx, raw_url) in tr.urls.iter().enumerate() {
                let expanded = match expand_url_glob(raw_url, tr.globoff) {
                    Ok(v) => v,
                    Err((code, msg)) => {
                        total_expanded_urls += 1;
                        fc = code;
                        emit_err_if_allowed(*sys_cell.borrow_mut(), tr, &msg);
                        if tr.fail_early {
                            break 'outer;
                        }
                        continue;
                    }
                };
                total_expanded_urls += expanded.len();

                let slot_opt: Option<&OutputSlot> = if tr.output_slots.len() == 1 && tr.urls.len() == 1 {
                    tr.output_slots.first()
                } else if !tr.output_slots.is_empty() {
                    tr.output_slots.get(local_idx)
                } else {
                    None
                };

                let mut base_slot_tr = tr.clone();
                let mut slot_out_template: Option<Vec<u8>> = None;
                match slot_opt {
                    Some(OutputSlot::Null) => {
                        base_slot_tr.out_null = true;
                        base_slot_tr.output = None;
                        base_slot_tr.remote_name = false;
                    }
                    Some(OutputSlot::Stdout) => {
                        base_slot_tr.out_null = false;
                        base_slot_tr.output = Some(b"-".to_vec());
                        slot_out_template = Some(b"-".to_vec());
                    }
                    Some(OutputSlot::File(p)) => {
                        base_slot_tr.out_null = false;
                        base_slot_tr.output = Some(p.clone());
                        slot_out_template = Some(p.clone());
                    }
                    Some(OutputSlot::RemoteName) => {
                        base_slot_tr.out_null = false;
                        base_slot_tr.output = None;
                        base_slot_tr.remote_name = true;
                    }
                    None => {
                        if !tr.output_slots.is_empty() {
                            base_slot_tr.out_null = false;
                            base_slot_tr.output = None;
                            base_slot_tr.remote_name = tr.remote_name_all;
                        }
                    }
                }

                let expanded_uploads: Vec<(Option<Vec<u8>>, Vec<(Option<Vec<u8>>, Vec<u8>)>)> =
                    if !tr.upload_files.is_empty() {
                        if local_idx < tr.upload_files.len() {
                            match expand_url_glob(&tr.upload_files[local_idx], tr.globoff) {
                                Ok(list) => list
                                    .into_iter()
                                    .map(|g| (Some(g.url), g.vars))
                                    .collect(),
                                Err((code, msg)) => {
                                    fc = code;
                                    emit_err_if_allowed(*sys_cell.borrow_mut(), tr, &msg);
                                    if tr.fail_early {
                                        break 'outer;
                                    }
                                    continue;
                                }
                            }
                        } else {
                            vec![(None, Vec::new())]
                        }
                    } else {
                        vec![(tr.upload_file.clone(), Vec::new())]
                    };

                for (u_sub_idx, (up_item, up_vars)) in expanded_uploads.iter().enumerate() {
                    let mut run_tr = base_slot_tr.clone();
                    if !tr.upload_files.is_empty() {
                        run_tr.upload_file = up_item.clone();
                        if up_item.is_none() && run_tr.req_kind == HttpReqKind::Upload {
                            run_tr.req_kind = HttpReqKind::Unset;
                        }
                    }
                    for (g_idx, g) in expanded.iter().enumerate() {
                        let mut merged_vars = up_vars.clone();
                        for (k_opt, v) in &g.vars {
                            if let Some(k) = k_opt {
                                if merged_vars.iter().any(|(ek, _)| ek.as_ref() == Some(k)) {
                                    let mut msg = b"curl: (3) Duplicate glob name '".to_vec();
                                    msg.extend_from_slice(k);
                                    msg.extend_from_slice(b"'\n");
                                    fc = CURLE_URL_MALFORMAT;
                                    emit_err_if_allowed(*sys_cell.borrow_mut(), tr, &msg);
                                    break 'outer;
                                }
                            }
                            merged_vars.push((k_opt.clone(), v.clone()));
                        }
                        if let Some(tpl) = slot_out_template.as_deref() {
                            if let Err((code, msg)) = validate_glob_vars(tpl, &merged_vars) {
                                fc = code;
                                emit_err_if_allowed(*sys_cell.borrow_mut(), tr, &msg);
                                break 'outer;
                            }
                        }
                        let out_ov_owned = if !merged_vars.is_empty() {
                            slot_out_template
                                .as_deref()
                                .map(|t| apply_glob_vars(t, &merged_vars))
                        } else {
                            slot_out_template.clone()
                        };
                        let dump_trunc = local_idx == 0 && u_sub_idx == 0 && g_idx == 0;
                        let code = execute_single_url(
                            &sys_cell,
                            prog,
                            &run_tr,
                            &g.url,
                            out_ov_owned.as_deref(),
                            url_idx,
                            dump_trunc,
                            &mut cookies,
                            &mut conn_pool,
                        );
                        url_idx += 1;
                        fc = code;
                        if code != 0 && tr.fail_early {
                            break 'outer;
                        }
                    }
                }
            }
            if tr.output_slots.len() > total_expanded_urls {
                emit_err_if_allowed(*sys_cell.borrow_mut(), tr, b"Warning: Got more output options than URLs\n");
            }
            if let Some(jar_path) = &tr.cookie_jar {
                let jar_bytes = cookies.serialize_netscape();
                let mut s = sys_cell.borrow_mut();
                if jar_path == b"-" {
                    let _ = write_stdout_checked(*s, prog, &jar_bytes, CURLE_WRITE_ERROR);
                } else {
                    let _ = write_file_trunc(*s, jar_path, &jar_bytes, tr.create_dirs);
                }
            }
            if fc == CURLE_UNSUPPORTED_PROTOCOL
                || fc == CURLE_FAILED_INIT
                || fc == 27
                || fc == CURLE_BAD_FUNCTION_ARGUMENT
                || fc == CURLE_SETOPT_OPTION_SYNTAX
            {
                break 'outer;
            }
        }

        for mut ac in conn_pool {
            ac.close_cleanly();
        }
        finish_stdout(*sys_cell.borrow_mut(), prog, fc, 1)
    }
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
        let three_slash = parse_url(b"http:///onlypath", None, false, false).unwrap();
        assert_eq!(three_slash.host, b"onlypath");
        assert_eq!(three_slash.path, b"/");
        assert_eq!(parse_url(b"http:///", None, false, false), Err(CURLE_URL_MALFORMAT));
        let g = parse_url(b"gopher://example.com/", None, false, false).unwrap();
        assert_eq!(g.scheme, b"gopher");
        assert_eq!(g.port, 70);
        assert_eq!(parse_url(b"unknownproto://example.com/", None, false, false), Err(CURLE_UNSUPPORTED_PROTOCOL));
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
            ..Default::default()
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
        assert!(done.is_some());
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
        assert!(s.contains("Protocols: dict file ftp gopher http https imap ipfs ipns mqtt pop3 rtsp smtp telnet tftp ws"));
        assert!(s.contains("Features: alt-svc AsynchDNS IPv6 Largefile SSL threadsafe UnixSockets libz"));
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
            } else if cmd.starts_with(b"PWD") {
                rx.extend_from_slice(b"257 \"/\"\r\n");
            } else if cmd.starts_with(b"TYPE ") {
                rx.extend_from_slice(b"200 Type set\r\n");
            } else if cmd.starts_with(b"SIZE ") {
                rx.extend_from_slice(b"213 11\r\n");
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
        assert_eq!(rc, CURLE_REMOTE_FILE_NOT_FOUND);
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

        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"--tftp-no-options", b"tftp://127.0.0.1/hello.txt"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.inner.stdout, b"tftp-ok");

        sys.inner.stdout.clear();
        let rc = run_curl(&mut sys, &[b"curl", b"-s", b"tftp://127.0.0.1/hello.txt"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.inner.stdout, b"tftp-oack-ok");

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

    #[test]
    fn test_batch9_curlrc_warnf_json_and_libcurl_mime() {
        // 1. parse_curlrc_bytes_with_diag keeps single-dash bundled `-Lfuhej:you` intact (test699)
        let toks = parse_curlrc_bytes(b"-Lfuhej:you\n");
        assert_eq!(toks, vec![b"-Lfuhej:you".to_vec()]);

        // 2. emit_curl_warnf 79-column wrapping matches test469/test470
        let mut sys = MockSys::default();
        let spec = TransferSpec::default();
        emit_curl_warnf(
            &mut sys,
            &spec,
            b"The argument '\xe2\x80\x9chost:' starts with a Unicode character. Maybe ASCII was intended?",
        );
        assert_eq!(
            sys.stderr,
            b"Warning: The argument '\xe2\x80\x9chost:' starts with a Unicode character. Maybe ASCII \nWarning: was intended?\n"
        );

        // 3. --json header ordering (Accept -> Content-Type -> Content-Length) + --libcurl mime_fields
        sys.files.insert(b"/tmp/f1".to_vec(), b"abc".to_vec());
        let fields = form_items_to_libcurl_mime(
            &mut sys,
            &[
                FormItem { literal: false, spec: b"name=value".to_vec() },
                FormItem {
                    literal: false,
                    spec: b"file=@/tmp/f1,/tmp/f1;type=magic/content;encoder=8bit".to_vec(),
                },
            ],
        );
        assert_eq!(fields.len(), 2);
        let c = build_libcurl_c(&[LibcurlDumpOpts {
            url: b"http://127.0.0.1/upload",
            proxy: None,
            proxy_service_name: None,
            user_agent: None,
            userpwd: None,
            httpauth_basic: false,
            cookies: &[],
            proto_spec: None,
            custom_request: None,
            headers: &[],
            verbose: false,
            insecure: false,
            ssl_version_expr: Some(b"(CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_3)"),
            proxy_ssl_version_expr: None,
            max_redirs: 50,
            postfields: None,
            mime_fields: &fields,
            upload: false,
            upload_size: None,
            dirlistonly: false,
            ftp_skip_pasv_ip: false,
            mail_from: None,
            mail_rcpt: &[],
            quote_cmds: &[],
        }]);
        let cs = core::str::from_utf8(&c).unwrap();
        assert!(cs.contains("curl_mime_init(curl)"));
        assert!(cs.contains("curl_mime_subparts(part1, mime2)"));
        assert!(cs.contains("(long)(CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_3)"));
    }

    #[test]
    fn test_wave_d_conn_key_isolation_and_starttls_fail_closed() {
        let sys = MockSys::default();
        let url = parse_url(b"https://example.com/a", None, false, false).unwrap();

        // C10: --insecure and verified specs MUST produce distinct ConnKeys
        let mut s_ver = TransferSpec::default();
        let mut s_ins = TransferSpec::default();
        s_ins.insecure = true;
        assert_ne!(
            desired_conn_key(&sys, &s_ver, &url),
            desired_conn_key(&sys, &s_ins, &url)
        );

        // C10: different cacert / proxy / interface / resolve / auth_identity MUST not collide
        let mut s_ca = TransferSpec::default();
        s_ca.cacert = Some(b"/ca1.pem".to_vec());
        assert_ne!(
            desired_conn_key(&sys, &s_ver, &url),
            desired_conn_key(&sys, &s_ca, &url)
        );
        let mut s_px = TransferSpec::default();
        s_px.proxy = Some(b"https://proxy.local:8443".to_vec());
        assert_ne!(
            desired_conn_key(&sys, &s_ver, &url),
            desired_conn_key(&sys, &s_px, &url)
        );
        let mut s_if = TransferSpec::default();
        s_if.interface_spec = Some(b"eth0".to_vec());
        assert_ne!(
            desired_conn_key(&sys, &s_ver, &url),
            desired_conn_key(&sys, &s_if, &url)
        );
        let mut s_res = TransferSpec::default();
        s_res.resolve_entries.push(b"example.com:443:127.0.0.1".to_vec());
        assert_ne!(
            desired_conn_key(&sys, &s_ver, &url),
            desired_conn_key(&sys, &s_res, &url)
        );
        let imap_url = parse_url(b"imap://mail.local/INBOX", None, false, false).unwrap();
        assert_ne!(
            desired_conn_key_with_auth(&sys, &s_ver, &imap_url, Some(b"alice:pw1".to_vec())),
            desired_conn_key_with_auth(&sys, &s_ver, &imap_url, Some(b"bob:pw2".to_vec()))
        );
        s_ver.ssl_reqd = true;
        let s_plain = TransferSpec::default();
        assert_ne!(
            desired_conn_key(&sys, &s_ver, &imap_url),
            desired_conn_key(&sys, &s_plain, &imap_url)
        );

        // C09: https:// proxy attempts real TLS handshake (fails on plain HTTP server)
        fn plain_proxy_srv(tx: &[u8], handled: usize, rx: &mut Vec<u8>) {
            if !tx.is_empty() && handled == 0 {
                // Must start with TLS ClientHello (0x16), NOT plaintext "GET "/"CONNECT "
                assert_eq!(tx[0], 0x16, "https:// proxy must speak TLS, got plaintext");
                rx.extend_from_slice(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        }
        let mut sys2 = NetMockSys::new();
        sys2.tcp_servers.insert(8443, plain_proxy_srv);
        let rc_px = run_curl(
            &mut sys2,
            &[
                b"curl",
                b"-s",
                b"--proxy-insecure",
                b"-x",
                b"https://127.0.0.1:8443",
                b"http://example.com/",
            ],
        );
        assert_eq!(rc_px, CURLE_SSL_CONNECT_ERROR);

        // C11: POP3 STLS, SMTP STARTTLS, IMAP STARTTLS fail closed if TLS upgrade fails
        struct PlainMockIo {
            rx: Vec<u8>,
            pos: usize,
            tx: Vec<u8>,
        }
        impl ProtoIo for PlainMockIo {
            fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
                let rem = self.rx.len() - self.pos;
                if rem == 0 {
                    return Ok(0);
                }
                let n = rem.min(buf.len());
                buf[..n].copy_from_slice(&self.rx[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
            fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
                self.tx.extend_from_slice(buf);
                Ok(())
            }
            fn log_verbose(&mut self, _msg: &[u8]) {}
        }

        let mut pop_io = PlainMockIo {
            rx: b"+OK ready\r\n+OK\r\nSTLS\r\n.\r\n+OK begin TLS\r\n".to_vec(),
            pos: 0,
            tx: Vec::new(),
        };
        let pop_res = run_pop3(
            &mut pop_io,
            b"/1",
            b"mail.local",
            110,
            false,
            false,
            true,
            Some((b"alice", b"secret")),
            None,
            false,
            None,
            None,
            None,
            false,
        );
        assert_eq!(pop_res, Err(CURLE_USE_SSL_FAILED));
        assert!(
            !pop_io.tx.windows(6).any(|w| w == b"secret"),
            "POP3 must never leak password after failed STLS upgrade"
        );

        let mut smtp_io = PlainMockIo {
            rx: b"220 ready\r\n250-mail.local\r\n250 STARTTLS\r\n220 Go ahead\r\n".to_vec(),
            pos: 0,
            tx: Vec::new(),
        };
        let smtp_res = run_smtp(
            &mut smtp_io,
            b"/",
            b"mail.local",
            25,
            false,
            false,
            true,
            Some((b"alice", b"secret")),
            Some(b"a@b"),
            &[b"c@d".to_vec()],
            false,
            Some(b"body"),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert_eq!(smtp_res, Err(CURLE_USE_SSL_FAILED));
        assert!(!smtp_io.tx.windows(6).any(|w| w == b"secret"));

        let mut imap_io = PlainMockIo {
            rx: b"* OK ready\r\nA001 OK CAPABILITY STARTTLS\r\nA002 OK begin TLS\r\n".to_vec(),
            pos: 0,
            tx: Vec::new(),
        };
        let mut imap_sess = ImapSession::default();
        let imap_res = run_imap_session(
            &mut imap_io,
            b"/INBOX",
            None,
            b"mail.local",
            143,
            false,
            false,
            true,
            Some((b"alice", b"secret")),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            &mut imap_sess,
            false,
        );
        assert_eq!(imap_res, Err(CURLE_USE_SSL_FAILED));
        assert!(!imap_io.tx.windows(6).any(|w| w == b"secret"));
    }
}
