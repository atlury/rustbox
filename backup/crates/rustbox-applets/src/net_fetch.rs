// SPDX-License-Identifier: GPL-3.0-or-later

//! Miniature first-principles HTTP/1.1 + HTTPS (TLS 1.3) `curl` and `wget` applets.

use alloc::format;
use alloc::vec::Vec;

use rustbox_core::dns::{
    DnsAnswer, IpAddr, QTYPE_A, QTYPE_AAAA, decode_dns_response_checked, encode_dns_query,
    lookup_etc_hosts, parse_ipv4, parse_ipv6, parse_resolv_conf,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::http_client::{
    BodyDisposition, HttpError, HttpResponseHead, HttpTransport, ParsedUrl, RedirectRelation,
    RequestSpec, Scheme, build_http11_request, execute_http11_exchange, is_sensitive_auth_header,
    parse_and_validate_user_header, parse_content_range_start, resolve_redirect_url,
    sanitize_remote_filename, validate_method_token,
};
use rustbox_core::limits::ResourceBudget;
use rustbox_core::tls13::{Tls13ClientStream, TlsConfig, TlsError, TlsIo};
use rustbox_sys::{
    AT_FDCWD, NET_AF_INET, NET_AF_INET6, NET_SOCK_DGRAM, NET_SOCK_STREAM, SockAddrIn4,
    SockAddrIn6, Sys,
};

use crate::common::{
    current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked,
};
use crate::safe_fs::{
    atomic_replace_in_dir, create_temp_excl_in_dir, split_parent_and_leaf,
    validate_relative_beneath_path, walk_open_beneath_dir,
};

const EISDIR: i32 = 21;
const ELOOP: i32 = 40;
const ETIMEDOUT: i32 = 110;

const DEFAULT_CA_PATHS: &[&[u8]] = &[
    b"/etc/ssl/certs/ca-certificates.crt",
    b"/etc/pki/tls/certs/ca-bundle.crt",
    b"/etc/ssl/ca-bundle.pem",
    b"/etc/ssl/cert.pem",
    b"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
];

const CURL_VERSION: &[u8] = b"curl 8.12.0-rustbox (TLSv1.3 safe-rust)\nProtocols: http https\nFeatures: IPv6 Largefile SSL TLSv1.3\n";
const WGET_VERSION: &[u8] = b"GNU Wget 2.2.0-rustbox built on Linux (TLSv1.3 safe-rust).\n";

const CURL_HELP: &[u8] = b"\
Usage: curl [options...] <url>...
Transfer a URL over HTTP/1.1 or HTTPS (TLS 1.3).

 -A, --user-agent <name>       Send User-Agent <name> to server
 -C, --continue-at <offset>    Resumed transfer offset ('-' for auto)
     --cacert <file>           CA certificate bundle to verify peer against
     --connect-timeout <secs>  Maximum time allowed for connection
     --create-dirs             Create necessary local directory hierarchy
 -d, --data <data>             HTTP POST data ('@file' reads from file)
     --data-binary <data>      HTTP POST binary data
     --data-raw <data>         HTTP POST data ('@' treated literally)
 -e, --referer <URL>           Referrer URL
 -f, --fail                    Fail fast with no output on HTTP errors (>=400)
 -H, --header <header>         Pass custom header(s) to server
 -h, --help                    Show this help text and exit
 -I, --head                    Show document info only (HEAD request)
 -i, --include                 Include HTTP response headers in output
 -k, --insecure                Allow insecure TLS connections without cert check
 -L, --location                Follow HTTP 3xx redirects
 -m, --max-time <secs>         Maximum time allowed for transfer
     --max-redirs <num>        Maximum number of redirects allowed (default 10)
 -O, --remote-name             Write output to a file named as the remote file
 -o, --output <file>           Write to file instead of stdout ('-' for stdout)
     --retry <num>             Retry request on transient errors
 -S, --show-error              Show error even when -s is used
 -s, --silent                  Silent mode
 -u, --user <user:password>    Server user and password (Basic auth)
 -V, --version                 Show version number and exit
 -v, --verbose                 Verbose diagnostic output
 -w, --write-out <format>      Output metadata variables after completion
 -X, --request <method>        Specify request method to use
";

const WGET_HELP: &[u8] = b"\
Usage: wget [OPTION]... [URL]...
Non-interactive network downloader over HTTP/1.1 and HTTPS (TLS 1.3).

  -O, --output-document=FILE    write documents to FILE ('-' for stdout)
  -P, --directory-prefix=PREFIX save files to PREFIX/...
  -c, --continue                resume getting a partially-downloaded file
      --spider                  don't download anything (HEAD check only)
  -q, --quiet                   quiet (no diagnostic output)
  -v, --verbose                 be verbose
      --no-verbose              turn off verboseness, without being quiet
  -S, --server-response         print server response headers
  -T, --timeout=SECONDS         set network connect/read timeout to SECONDS
      --connect-timeout=SECS    set connect timeout to SECS
      --read-timeout=SECS       set read timeout to SECS
  -t, --tries=NUMBER            set number of retries to NUMBER
      --max-redirect=NUMBER     maximum redirections allowed per page
  -U, --user-agent=AGENT        identify as AGENT instead of Wget
      --header=STRING           insert STRING among the headers sent
      --referer=URL             include Referer: URL header in HTTP request
      --method=METHOD           use explicit HTTP method
      --post-data=STRING        use POST method; send STRING as payload
      --body-data=STRING        send STRING as request payload
      --post-file=FILE          use POST method; send contents of FILE
      --http-user=USER          set http user to USER
      --http-password=PASS      set http password to PASS
      --ca-certificate=FILE     file with the bundle of CA certificates
      --no-check-certificate    don't validate the server's TLS certificate
  -h, --help                    print this help
  -V, --version                 display the version of Wget and exit
";

struct SysTcpIo<'a> {
    sys: &'a mut dyn Sys,
    fd: i32,
}

impl<'a> TlsIo for SysTcpIo<'a> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        loop {
            match self.sys.read_fd(self.fd, buf) {
                Ok(n) => return Ok(n),
                Err(4) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        loop {
            match self.sys.write_fd(self.fd, buf) {
                Ok(()) => return Ok(()),
                Err(4) => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl<'a> HttpTransport for SysTcpIo<'a> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        TlsIo::read(self, buf).map_err(HttpError::Io)
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError> {
        TlsIo::write_all(self, data).map_err(HttpError::Io)
    }
}

struct TlsHttpAdapter<'a> {
    stream: Tls13ClientStream<SysTcpIo<'a>>,
}

impl<'a> HttpTransport for TlsHttpAdapter<'a> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        self.stream.read(buf).map_err(HttpError::Tls)
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError> {
        self.stream.write_all(data).map_err(HttpError::Tls)
    }
}

fn parse_u32_secs_to_ms(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() {
        return None;
    }
    if let Some(dot) = raw.iter().position(|&b| b == b'.') {
        let whole = if dot == 0 { 0 } else { parse_u64_ascii(&raw[..dot])? };
        let frac = &raw[dot + 1..];
        if frac.is_empty() || !frac.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut ms_frac = 0u64;
        let mut scale = 100u64;
        for &b in frac.iter().take(3) {
            ms_frac += u64::from(b - b'0') * scale;
            scale /= 10;
        }
        let total = whole.saturating_mul(1000).saturating_add(ms_frac).max(1);
        Some(u32::try_from(total).unwrap_or(u32::MAX))
    } else {
        let whole = parse_u64_ascii(raw)?;
        Some(u32::try_from(whole.saturating_mul(1000)).unwrap_or(u32::MAX))
    }
}

fn parse_u64_ascii(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &b in raw {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

fn query_dns_udp_or_tcp(
    sys: &mut dyn Sys,
    ns: IpAddr,
    qname: &[u8],
    qtype: u16,
    timeout_ms: u32,
) -> Vec<IpAddr> {
    let mut rnd = [0u8; 2];
    let txid = if sys.get_random_bytes(&mut rnd).is_ok() {
        u16::from_be_bytes(rnd)
    } else {
        (sys.getpid() as u16) ^ qtype
    };
    let Ok(query) = encode_dns_query(txid, qname, qtype) else {
        return Vec::new();
    };

    let domain = match ns {
        IpAddr::V4(_) => NET_AF_INET,
        IpAddr::V6(_) => NET_AF_INET6,
    };
    let mut resp_pkt: Option<Vec<u8>> = None;
    let mut truncated = false;

    if let Ok(ufd) = sys.net_socket(domain, NET_SOCK_DGRAM, 0) {
        let _ = sys.net_set_timeout_ms(ufd, timeout_ms, timeout_ms);
        let sent = match ns {
            IpAddr::V4(ip) => sys.net_sendto_v4(ufd, &query, 0, SockAddrIn4 { ip, port: 53 }),
            IpAddr::V6(ip) => sys.net_sendto_v6(
                ufd,
                &query,
                0,
                SockAddrIn6 { ip, port: 53, flowinfo: 0, scope_id: 0 },
            ),
        };
        if sent.is_ok() {
            let mut rbuf = [0u8; 2048];
            for _ in 0..4 {
                let Ok((n, peer_ip, peer_port)) = sys.net_recvfrom(ufd, &mut rbuf, 0, timeout_ms)
                else {
                    break;
                };
                let ip_ok = match ns {
                    IpAddr::V4(v4) => peer_ip.as_slice() == v4.as_slice(),
                    IpAddr::V6(v6) => peer_ip.as_slice() == v6.as_slice(),
                };
                if peer_port != 53 || !ip_ok {
                    continue;
                }
                if n >= 12 {
                    if (rbuf[2] & 0x02) != 0 {
                        truncated = true;
                    } else {
                        resp_pkt = Some(rbuf[..n].to_vec());
                    }
                    break;
                }
            }
        }
        let _ = sys.close_fd(ufd);
    }

    // RFC 1035 §4.2.2: fallback to DNS-over-TCP on TC=1 truncation
    if truncated {
        if let Ok(tfd) = sys.net_socket(domain, NET_SOCK_STREAM, 0) {
            let _ = sys.net_set_timeout_ms(tfd, timeout_ms, timeout_ms);
            let conn = match ns {
                IpAddr::V4(ip) => sys.net_connect_v4(tfd, SockAddrIn4 { ip, port: 53 }, timeout_ms),
                IpAddr::V6(ip) => sys.net_connect_v6(
                    tfd,
                    SockAddrIn6 { ip, port: 53, flowinfo: 0, scope_id: 0 },
                    timeout_ms,
                ),
            };
            if conn.is_ok() {
                let mut tcp_q = Vec::with_capacity(2 + query.len());
                tcp_q.extend_from_slice(&(query.len() as u16).to_be_bytes());
                tcp_q.extend_from_slice(&query);
                if sys.write_fd(tfd, &tcp_q).is_ok() {
                    let mut len_b = [0u8; 2];
                    if sys.read_fd(tfd, &mut len_b) == Ok(2) {
                        let plen = u16::from_be_bytes(len_b) as usize;
                        if (12..=16384).contains(&plen) {
                            let mut pkt = alloc::vec![0u8; plen];
                            let mut got = 0usize;
                            while got < plen {
                                match sys.read_fd(tfd, &mut pkt[got..]) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => got += n,
                                }
                            }
                            if got == plen {
                                resp_pkt = Some(pkt);
                            }
                        }
                    }
                }
            }
            let _ = sys.close_fd(tfd);
        }
    }

    let mut ips = Vec::new();
    if let Some(ref pkt) = resp_pkt {
        if let Ok(answers) = decode_dns_response_checked(pkt, txid, qname, qtype) {
            for ans in answers {
                match ans {
                    DnsAnswer::A(v4) => ips.push(IpAddr::V4(v4)),
                    DnsAnswer::Aaaa(v6) => ips.push(IpAddr::V6(v6)),
                    _ => {}
                }
            }
        }
    }
    ips
}

fn resolve_host_ips(sys: &mut dyn Sys, host: &[u8], timeout_ms: u32) -> Result<Vec<IpAddr>, HttpError> {
    if let Some(v4) = parse_ipv4(host) {
        return Ok(alloc::vec![IpAddr::V4(v4)]);
    }
    if let Some(v6) = parse_ipv6(host) {
        return Ok(alloc::vec![IpAddr::V6(v6)]);
    }
    if let Ok(hosts_bytes) = sys.read_file(b"/etc/hosts") {
        let found = lookup_etc_hosts(&hosts_bytes, host);
        if !found.is_empty() {
            return Ok(found);
        }
    }
    let resolv_bytes = sys
        .read_file(b"/etc/resolv.conf")
        .map_err(|_| HttpError::Dns("could not read /etc/resolv.conf"))?;
    let conf = parse_resolv_conf(&resolv_bytes);
    if conf.nameservers.is_empty() {
        return Err(HttpError::Dns("no nameservers configured in /etc/resolv.conf"));
    }

    let dots = host.iter().filter(|&&b| b == b'.').count();
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    if host.ends_with(b".") || dots >= usize::from(conf.ndots) || conf.search.is_empty() {
        candidates.push(host.to_vec());
    }
    if !host.ends_with(b".") {
        for dom in conf.search.iter().take(4) {
            let mut fqdn = Vec::with_capacity(host.len() + 1 + dom.len());
            push_bytes!(fqdn, host, b'.', dom);
            if !candidates.contains(&fqdn) {
                candidates.push(fqdn);
            }
        }
        if !candidates.iter().any(|c| c.as_slice() == host) {
            candidates.push(host.to_vec());
        }
    }

    let dns_timeout = timeout_ms.clamp(500, 5000);
    let mut out = Vec::new();
    for cand in &candidates {
        for &ns in &conf.nameservers {
            for &qt in &[QTYPE_A, QTYPE_AAAA] {
                for ip in query_dns_udp_or_tcp(sys, ns, cand, qt, dns_timeout) {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
    }
    Err(HttpError::Dns("could not resolve host"))
}

fn connect_tcp_any(
    sys: &mut dyn Sys,
    ips: &[IpAddr],
    port: u16,
    connect_timeout_ms: u32,
    rw_timeout_ms: u32,
) -> Result<i32, HttpError> {
    let mut last_err = 111;
    for &ip in ips {
        let domain = match ip {
            IpAddr::V4(_) => NET_AF_INET,
            IpAddr::V6(_) => NET_AF_INET6,
        };
        let fd = match sys.net_socket(domain, NET_SOCK_STREAM, 0) {
            Ok(fd) => fd,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        if rw_timeout_ms > 0 {
            let _ = sys.net_set_timeout_ms(fd, rw_timeout_ms, rw_timeout_ms);
        }
        let cres = match ip {
            IpAddr::V4(v4) => sys.net_connect_v4(fd, SockAddrIn4 { ip: v4, port }, connect_timeout_ms),
            IpAddr::V6(v6) => sys.net_connect_v6(
                fd,
                SockAddrIn6 { ip: v6, port, flowinfo: 0, scope_id: 0 },
                connect_timeout_ms,
            ),
        };
        match cres {
            Ok(()) => return Ok(fd),
            Err(e) => {
                last_err = e;
                let _ = sys.close_fd(fd);
            }
        }
    }
    Err(HttpError::Io(last_err))
}

fn read_file_bounded(
    sys: &mut dyn Sys,
    path: &[u8],
    max_bytes: u64,
    nofollow: bool,
) -> Result<Vec<u8>, i32> {
    let mut flags = rustbox_sys::DD_O_NONBLOCK;
    if nofollow {
        flags |= rustbox_sys::DD_O_NOFOLLOW;
    }
    let fd = sys.openat_flags(AT_FDCWD, path, 0, flags, 0, true, false)?;
    if let Ok(st) = sys.fstat_fd(fd) {
        if (st.mode & 0o170000) == 0o040000 {
            let _ = sys.close_fd(fd);
            return Err(EISDIR);
        }
    }
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match sys.read_fd(fd, &mut chunk) {
            Ok(0) => {
                let _ = sys.close_fd(fd);
                return Ok(out);
            }
            Ok(n) => {
                if (out.len().saturating_add(n) as u64) > max_bytes {
                    let _ = sys.close_fd(fd);
                    return Err(27); // EFBIG
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(4) => continue,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
}

fn load_ca_bundle(
    sys: &mut dyn Sys,
    explicit_ca: Option<&[u8]>,
    insecure: bool,
    max_bytes: u64,
) -> Result<Vec<u8>, HttpError> {
    if insecure {
        return Ok(Vec::new());
    }
    let ca_cap = max_bytes.min(16 * 1024 * 1024);
    if let Some(ca_path) = explicit_ca {
        let data = read_file_bounded(sys, ca_path, ca_cap, false).map_err(|e| {
            if e == 27 {
                HttpError::BudgetExceeded
            } else {
                HttpError::Tls(TlsError::Certificate("failed to read CA bundle file"))
            }
        })?;
        if data.is_empty() {
            return Err(HttpError::Tls(TlsError::Certificate("CA bundle file is empty")));
        }
        return Ok(data);
    }
    for env_key in [b"SSL_CERT_FILE".as_slice(), b"CURL_CA_BUNDLE".as_slice()] {
        if let Some(env_path) = sys.env_var(env_key).filter(|p| !p.is_empty()) {
            let data = read_file_bounded(sys, &env_path, ca_cap, false).map_err(|e| {
                if e == 27 {
                    HttpError::BudgetExceeded
                } else {
                    HttpError::Tls(TlsError::Certificate("failed to read SSL_CERT_FILE"))
                }
            })?;
            if data.is_empty() {
                return Err(HttpError::Tls(TlsError::Certificate("SSL_CERT_FILE is empty")));
            }
            return Ok(data);
        }
    }
    for &cand in DEFAULT_CA_PATHS {
        if let Ok(data) = read_file_bounded(sys, cand, ca_cap, false) {
            if !data.is_empty() {
                return Ok(data);
            }
        }
    }
    Err(HttpError::Tls(TlsError::Certificate(
        "no trusted CA certificate bundle found",
    )))
}

#[derive(Clone)]
enum OutputTarget {
    Stdout,
    Discard,
    File {
        path: Vec<u8>,
        create_dirs: bool,
        url_derived: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResumeMode {
    None,
    Auto,
    Offset(u64),
}

struct FetchJob<'a> {
    initial_url: ParsedUrl,
    method: Vec<u8>,
    head_only: bool,
    user_agent: Vec<u8>,
    referer: Option<Vec<u8>>,
    basic_auth: Option<Vec<u8>>,
    extra_headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Option<Vec<u8>>,
    default_content_type: Option<&'a [u8]>,
    follow_redirects: bool,
    max_redirs: usize,
    fail_on_http_error: bool,
    fail_suppress_body: bool,
    include_headers_in_out: bool,
    print_headers_stderr: bool,
    insecure: bool,
    ca_cert_file: Option<Vec<u8>>,
    connect_timeout_ms: u32,
    max_time_ms: u32,
    retries: usize,
    resume: ResumeMode,
    target: OutputTarget,
    verbose: bool,
}

struct FetchOutcome {
    final_url: ParsedUrl,
    status: u16,
    content_type: Vec<u8>,
    bytes_written: u64,
}

fn inspect_resume_offset(
    sys: &mut dyn Sys,
    target: &OutputTarget,
    resume: ResumeMode,
) -> Result<Option<u64>, HttpError> {
    match resume {
        ResumeMode::None => Ok(None),
        ResumeMode::Offset(off) => Ok((off > 0).then_some(off)),
        ResumeMode::Auto => match target {
            OutputTarget::File {
                path,
                url_derived,
                ..
            } => {
                if *url_derived {
                    validate_relative_beneath_path(path).map_err(HttpError::Io)?;
                }
                let (dirfd, leaf) = match open_output_parent_dir(sys, path, false, *url_derived) {
                    Ok(pair) => pair,
                    Err(2) => return Ok(None),
                    Err(e) => return Err(HttpError::Io(e)),
                };
                let fd_res = sys.openat_flags(
                    dirfd,
                    &leaf,
                    0,
                    rustbox_sys::DD_O_NOFOLLOW | rustbox_sys::DD_O_NONBLOCK,
                    0,
                    true,
                    false,
                );
                let _ = sys.close_fd(dirfd);
                match fd_res {
                    Ok(fd) => {
                        let st = sys.fstat_fd(fd);
                        let _ = sys.close_fd(fd);
                        let st = st.map_err(HttpError::Io)?;
                        let kind = st.mode & 0o170000;
                        if kind == 0o040000 {
                            return Err(HttpError::Io(EISDIR));
                        }
                        if kind != 0o100000 {
                            return Ok(None);
                        }
                        Ok((st.size > 0).then_some(st.size as u64))
                    }
                    Err(2) => Ok(None),
                    Err(e) => Err(HttpError::Io(e)),
                }
            }
            _ => Ok(None),
        },
    }
}

/// Walk directory components step-by-step from `/` (for absolute paths) or `AT_FDCWD`
/// (for relative paths, allowing explicit `..` components only when non-URL-derived),
/// enforcing `O_DIRECTORY | O_NOFOLLOW` on every non-`..` hop so intermediate symlinks
/// are never traversed when creating or opening output directories.
pub(crate) fn open_explicit_parent_dir(
    sys: &mut dyn Sys,
    parent: &[u8],
    create_dirs: bool,
) -> Result<i32, i32> {
    if parent == b"." {
        return walk_open_beneath_dir(sys, AT_FDCWD, b".", None, false);
    }
    if parent == b"/" {
        return sys.open_dir_at(AT_FDCWD, b"/", true);
    }
    if validate_relative_beneath_path(parent).is_ok() {
        return walk_open_beneath_dir(
            sys,
            AT_FDCWD,
            parent,
            create_dirs.then_some(0o755),
            false,
        );
    }
    if parent.starts_with(b"/") {
        let mut rel = parent;
        while let Some(r) = rel.strip_prefix(b"/") {
            rel = r;
        }
        if rel.is_empty() {
            return sys.open_dir_at(AT_FDCWD, b"/", true);
        }
        let mut cur_fd = sys.open_dir_at(AT_FDCWD, b"/", true)?;
        for comp in rel.split(|&b| b == b'/') {
            if comp.is_empty() || comp == b"." {
                continue;
            }
            let next_res = if comp == b".." {
                sys.open_dir_at(cur_fd, b"..", true)
            } else {
                match crate::safe_fs::open_dir_beneath_nofollow(sys, cur_fd, comp, false) {
                    Ok(fd) => Ok(fd),
                    Err(2) if create_dirs => {
                        if let Err(e) = sys.mkdir_at(cur_fd, comp, 0o755) {
                            if e != 17 {
                                let _ = sys.close_fd(cur_fd);
                                return Err(e);
                            }
                        }
                        crate::safe_fs::open_dir_beneath_nofollow(sys, cur_fd, comp, false)
                    }
                    Err(e) => Err(e),
                }
            };
            match next_res {
                Ok(nfd) => {
                    let _ = sys.close_fd(cur_fd);
                    cur_fd = nfd;
                }
                Err(e) => {
                    let _ = sys.close_fd(cur_fd);
                    return Err(e);
                }
            }
        }
        return Ok(cur_fd);
    }

    // Relative path containing `..` components (explicit CLI path only, never url_derived)
    let mut cur_fd = walk_open_beneath_dir(sys, AT_FDCWD, b".", None, false)?;
    for comp in parent.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        let next_res = if comp == b".." {
            sys.open_dir_at(cur_fd, b"..", true)
        } else {
            match crate::safe_fs::open_dir_beneath_nofollow(sys, cur_fd, comp, false) {
                Ok(fd) => Ok(fd),
                Err(2) if create_dirs => {
                    if let Err(e) = sys.mkdir_at(cur_fd, comp, 0o755) {
                        if e != 17 {
                            let _ = sys.close_fd(cur_fd);
                            return Err(e);
                        }
                    }
                    crate::safe_fs::open_dir_beneath_nofollow(sys, cur_fd, comp, false)
                }
                Err(e) => Err(e),
            }
        };
        match next_res {
            Ok(nfd) => {
                let _ = sys.close_fd(cur_fd);
                cur_fd = nfd;
            }
            Err(e) => {
                let _ = sys.close_fd(cur_fd);
                return Err(e);
            }
        }
    }
    Ok(cur_fd)
}

fn open_output_parent_dir(
    sys: &mut dyn Sys,
    path: &[u8],
    create_dirs: bool,
    url_derived: bool,
) -> Result<(i32, Vec<u8>), i32> {
    if url_derived {
        validate_relative_beneath_path(path)?;
    }
    let (parent, leaf) = split_parent_and_leaf(path)?;
    if leaf.is_empty() || leaf == b"." || leaf == b".." {
        return Err(EISDIR);
    }
    let dirfd = if url_derived {
        if parent == b"." {
            walk_open_beneath_dir(sys, AT_FDCWD, b".", None, false)?
        } else {
            walk_open_beneath_dir(
                sys,
                AT_FDCWD,
                parent,
                create_dirs.then_some(0o755),
                false,
            )?
        }
    } else {
        open_explicit_parent_dir(sys, parent, create_dirs)?
    };
    if let Ok(st) = sys.fstat_at(dirfd, leaf, false) {
        let kind = st.mode & 0o170000;
        if kind == 0o040000 {
            let _ = sys.close_fd(dirfd);
            return Err(EISDIR);
        }
        if kind == 0o120000 {
            let _ = sys.close_fd(dirfd);
            return Err(ELOOP);
        }
        if kind == 0o060000 || kind == 0o140000 {
            let _ = sys.close_fd(dirfd);
            return Err(22); // EINVAL: refuse clobbering block devices or Unix sockets
        }
    }
    Ok((dirfd, leaf.to_vec()))
}

fn commit_output_payload(
    sys: &mut dyn Sys,
    target: &OutputTarget,
    header_prefix: Option<&[u8]>,
    payload: &[u8],
    append_partial: bool,
) -> Result<u64, HttpError> {
    let total_len = header_prefix.map_or(0, |h| h.len()) + payload.len();
    match target {
        OutputTarget::Discard => Ok(payload.len() as u64),
        OutputTarget::Stdout => {
            if let Some(h) = header_prefix {
                if !h.is_empty() {
                    sys.write_stdout(h).map_err(HttpError::Io)?;
                }
            }
            if !payload.is_empty() {
                sys.write_stdout(payload).map_err(HttpError::Io)?;
            }
            Ok(total_len as u64)
        }
        OutputTarget::File {
            path,
            create_dirs,
            url_derived,
        } => {
            let (dirfd, leaf) =
                open_output_parent_dir(sys, path, *create_dirs, *url_derived).map_err(HttpError::Io)?;

            // Character-device sinks (e.g. `/dev/null`) and FIFOs must NEVER be unlinked/replaced
            // via sibling temp + `rename_at` (which destroys `/dev/null` as root and fails with
            // EACCES in `/dev` when unprivileged). Open directly with O_WRONLY | O_NOFOLLOW!
            let existing_kind = sys.fstat_at(dirfd, &leaf, false).ok().map(|s| s.mode & 0o170000);
            if matches!(existing_kind, Some(0o020000 | 0o010000)) {
                if *url_derived {
                    let _ = sys.close_fd(dirfd);
                    return Err(HttpError::Io(22));
                }
                let fd_res = sys.openat_flags(
                    dirfd,
                    &leaf,
                    1,
                    rustbox_sys::DD_O_NOFOLLOW,
                    0,
                    true,
                    false,
                );
                let _ = sys.close_fd(dirfd);
                let fd = fd_res.map_err(HttpError::Io)?;
                let kind_ok = sys
                    .fstat_fd(fd)
                    .map(|s| matches!(s.mode & 0o170000, 0o020000 | 0o010000))
                    .unwrap_or(false);
                if !kind_ok {
                    let _ = sys.close_fd(fd);
                    return Err(HttpError::Io(22));
                }
                let wres = (|| -> Result<(), i32> {
                    if let Some(h) = header_prefix {
                        if !h.is_empty() {
                            sys.write_fd(fd, h)?;
                        }
                    }
                    if !payload.is_empty() {
                        sys.write_fd(fd, payload)?;
                    }
                    Ok(())
                })();
                let cres = sys.close_fd(fd);
                wres.and(cres).map_err(HttpError::Io)?;
                return Ok(total_len as u64);
            }

            if append_partial {
                // Append strictly to existing regular file opened with O_NOFOLLOW | O_NONBLOCK
                let fd_res = sys.openat_flags(
                    dirfd,
                    &leaf,
                    1,
                    rustbox_sys::DD_O_APPEND
                        | rustbox_sys::DD_O_NOFOLLOW
                        | rustbox_sys::DD_O_NONBLOCK,
                    0,
                    true,
                    false,
                );
                let _ = sys.close_fd(dirfd);
                let fd = fd_res.map_err(HttpError::Io)?;
                let st = sys.fstat_fd(fd);
                if st.map(|s| s.mode & 0o170000) != Ok(0o100000) {
                    let _ = sys.close_fd(fd);
                    return Err(HttpError::Io(EISDIR));
                }
                let wres = if payload.is_empty() {
                    Ok(())
                } else {
                    sys.write_fd(fd, payload)
                };
                let cres = sys.close_fd(fd);
                wres.and(cres).map_err(HttpError::Io)?;
                return Ok(payload.len() as u64);
            }

            let (tfd, tname) = match create_temp_excl_in_dir(sys, dirfd, b".fetch.tmp", 0o644) {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = sys.close_fd(dirfd);
                    return Err(HttpError::Io(e));
                }
            };
            let write_res = (|| -> Result<(), i32> {
                if let Some(h) = header_prefix {
                    if !h.is_empty() {
                        sys.write_fd(tfd, h)?;
                    }
                }
                if !payload.is_empty() {
                    sys.write_fd(tfd, payload)?;
                }
                Ok(())
            })();
            if let Err(e) = write_res {
                let _ = sys.close_fd(tfd);
                let _ = sys.unlink_at(dirfd, &tname, false);
                let _ = sys.close_fd(dirfd);
                return Err(HttpError::Io(e));
            }
            let r = atomic_replace_in_dir(sys, dirfd, tfd, &tname, &leaf);
            let _ = sys.close_fd(dirfd);
            r.map_err(HttpError::Io)?;
            Ok(total_len as u64)
        }
    }
}

fn single_hop_exchange(
    sys: &mut dyn Sys,
    url: &ParsedUrl,
    req_bytes: &[u8],
    head_only: bool,
    insecure: bool,
    ca_pem: &[u8],
    connect_timeout_ms: u32,
    rw_timeout_ms: u32,
    follow_redirects: bool,
    fail_on_http_error: bool,
    fail_suppress_body: bool,
    budget: &mut ResourceBudget,
) -> Result<(HttpResponseHead, Vec<u8>), HttpError> {
    let eff_conn_ms = if connect_timeout_ms > 0 {
        connect_timeout_ms
    } else if rw_timeout_ms > 0 {
        rw_timeout_ms
    } else {
        30_000
    };
    let eff_rw_ms = if rw_timeout_ms > 0 { rw_timeout_ms } else { 60_000 };

    let ips = resolve_host_ips(sys, &url.host, eff_conn_ms)?;
    let fd = connect_tcp_any(sys, &ips, url.port, eff_conn_ms, eff_rw_ms)?;

    let decide_disp = |head: &HttpResponseHead| -> Result<BodyDisposition, HttpError> {
        let is_redir = follow_redirects
            && matches!(head.status, 301 | 302 | 303 | 307 | 308)
            && head.header_value(b"location").is_some();
        if is_redir {
            return Ok(BodyDisposition::Discard);
        }
        if fail_on_http_error && fail_suppress_body && head.status >= 400 && head.status != 416 {
            return Ok(BodyDisposition::Discard);
        }
        Ok(BodyDisposition::Deliver)
    };

    let mut body_buf = Vec::new();
    let res = match url.scheme {
        Scheme::Http => {
            let mut tcp = SysTcpIo { sys, fd };
            execute_http11_exchange(&mut tcp, req_bytes, head_only, budget, decide_disp, |chunk| {
                body_buf.extend_from_slice(chunk);
                Ok(())
            })
        }
        Scheme::Https => {
            let mut rand64 = [0u8; 64];
            if sys.get_random_bytes(&mut rand64).is_err() {
                let _ = sys.close_fd(fd);
                return Err(HttpError::Tls(TlsError::Crypto("CSPRNG unavailable")));
            }
            let now_unix_sec = match sys.clock_realtime_sec() {
                Ok(t) => t,
                Err(_) if insecure => 0,
                Err(_) => {
                    let _ = sys.close_fd(fd);
                    return Err(HttpError::Tls(TlsError::Certificate(
                        "system clock unavailable for certificate validity check",
                    )));
                }
            };
            let tls_cfg = TlsConfig {
                server_name: url.host.clone(),
                ca_pem: ca_pem.to_vec(),
                insecure,
                alpn: alloc::vec![b"http/1.1".to_vec()],
                now_unix_sec,
            };
            let tcp = SysTcpIo { sys, fd };
            match Tls13ClientStream::connect(tcp, &tls_cfg, &rand64) {
                Ok(stream) => {
                    let mut adapter = TlsHttpAdapter { stream };
                    execute_http11_exchange(
                        &mut adapter,
                        req_bytes,
                        head_only,
                        budget,
                        decide_disp,
                        |chunk| {
                            body_buf.extend_from_slice(chunk);
                            Ok(())
                        },
                    )
                }
                Err(e) => Err(HttpError::Tls(e)),
            }
        }
    };
    let _ = sys.close_fd(fd);
    let (head, _) = res?;
    Ok((head, body_buf))
}

fn perform_fetch(
    sys: &mut dyn Sys,
    job: &FetchJob<'_>,
    budget: &mut ResourceBudget,
    cached_ca: &mut Option<Vec<u8>>,
) -> Result<FetchOutcome, HttpError> {
    if budget.record_entry().is_err() {
        return Err(HttpError::BudgetExceeded);
    }

    // Pre-validate output path before initiating network I/O
    if let OutputTarget::File {
        ref path,
        url_derived,
        ..
    } = job.target
    {
        if url_derived {
            validate_relative_beneath_path(path).map_err(HttpError::Io)?;
        } else {
            if job.include_headers_in_out && job.resume != ResumeMode::None {
                return Err(HttpError::Protocol(
                    "--include cannot be combined with --continue-at file resume",
                ));
            }
            if let Ok(st) = sys.stat(path, false) {
                let kind = st.mode & 0o170000;
                if kind == 0o040000 {
                    return Err(HttpError::Io(EISDIR));
                }
                if kind == 0o120000 {
                    return Err(HttpError::Io(ELOOP));
                }
                if kind == 0o060000 || kind == 0o140000 {
                    return Err(HttpError::Io(22));
                }
            }
        }
    }

    let mut range_from = inspect_resume_offset(sys, &job.target, job.resume)?;
    let mut cur_url = job.initial_url.clone();
    let mut cur_method = job.method.clone();
    let mut cur_referer = job.referer.clone();
    let mut cur_auth = job.basic_auth.clone();
    let mut cur_headers = job.extra_headers.clone();
    let mut cur_body = job.body.clone();
    let max_redirs = job
        .max_redirs
        .min(budget.max_nesting as usize)
        .min(budget.max_entries as usize);
    let mut redirs = 0usize;

    loop {
        let ca_pem: &[u8] = if cur_url.scheme == Scheme::Https {
            if cached_ca.is_none() {
                let loaded = load_ca_bundle(
                    sys,
                    job.ca_cert_file.as_deref(),
                    job.insecure,
                    budget.max_item_bytes,
                )?;
                *cached_ca = Some(loaded);
            }
            cached_ca.as_deref().unwrap_or(b"")
        } else {
            b""
        };

        let req_spec = RequestSpec {
            method: &cur_method,
            url: &cur_url,
            user_agent: &job.user_agent,
            referer: cur_referer.as_deref(),
            basic_auth: cur_auth.as_deref(),
            range_from,
            extra_headers: &cur_headers,
            body: cur_body.as_deref(),
            default_content_type: job.default_content_type,
        };
        let req_bytes = build_http11_request(&req_spec)?;

        if job.verbose {
            let mut diag = b"> ".to_vec();
            push_bytes!(diag, &cur_method, b' ', &cur_url.format_url_redacted(), b'\n');
            emit_stderr(sys, &diag);
        }

        let mut attempt = 0usize;
        let (head, body_bytes) = loop {
            match single_hop_exchange(
                sys,
                &cur_url,
                &req_bytes,
                job.head_only,
                job.insecure,
                ca_pem,
                job.connect_timeout_ms,
                job.max_time_ms,
                job.follow_redirects,
                job.fail_on_http_error,
                job.fail_suppress_body,
                budget,
            ) {
                Ok((h, b)) => {
                    if h.status >= 500 && attempt < job.retries {
                        if budget.record_entry().is_err() {
                            return Err(HttpError::BudgetExceeded);
                        }
                        attempt += 1;
                        continue;
                    }
                    break (h, b);
                }
                Err(e) => {
                    let retryable = matches!(e, HttpError::Io(_) | HttpError::UnexpectedEof);
                    if retryable && attempt < job.retries {
                        if budget.record_entry().is_err() {
                            return Err(HttpError::BudgetExceeded);
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(e);
                }
            }
        };

        if job.print_headers_stderr || job.verbose {
            let mut hdiag = Vec::new();
            for line in head.raw_header_block.split(|&b| b == b'\n') {
                let clean = line.strip_suffix(b"\r").unwrap_or(line);
                if !clean.is_empty() {
                    push_bytes!(hdiag, b"< ", clean, b'\n');
                }
            }
            emit_stderr(sys, &hdiag);
        }

        if job.follow_redirects && matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = head.header_value(b"location") {
                if redirs >= max_redirs || budget.record_entry().is_err() {
                    return Err(HttpError::TooManyRedirects);
                }
                let (next_url, rel) = resolve_redirect_url(&cur_url, loc)?;
                if head.status == 303
                    || ((head.status == 301 || head.status == 302)
                        && cur_method.eq_ignore_ascii_case(b"POST"))
                {
                    cur_method = if job.head_only {
                        b"HEAD".to_vec()
                    } else {
                        b"GET".to_vec()
                    };
                    cur_body = None;
                    cur_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case(b"content-type")
                            && !k.eq_ignore_ascii_case(b"content-length")
                    });
                }
                if rel == RedirectRelation::SchemeDowngrade {
                    // RFC 9110 §10.1.3: never leak Referer across HTTPS -> HTTP downgrade!
                    cur_referer = None;
                }
                if rel != RedirectRelation::SameOrigin {
                    // Never leak credentials, cookies, local Range offsets, or POST/PUT bodies
                    // across origins or HTTPS -> HTTP downgrades!
                    cur_auth = None;
                    range_from = None;
                    cur_headers.retain(|(k, _)| !is_sensitive_auth_header(k));
                    if cur_body.is_some() {
                        return Err(HttpError::Protocol(
                            "refusing to forward request body across cross-origin or downgrade redirect",
                        ));
                    }
                }
                cur_url = next_url;
                redirs += 1;
                continue;
            }
        }

        // 416 Range Not Satisfiable during resume means file is already >= remote resource
        if head.status == 416 && range_from.is_some() {
            let ct = head.header_value(b"content-type").unwrap_or(b"").to_vec();
            return Ok(FetchOutcome {
                final_url: cur_url,
                status: head.status,
                content_type: ct,
                bytes_written: 0,
            });
        }

        if job.fail_on_http_error && head.status >= 400 {
            if !job.fail_suppress_body {
                let hdr_pfx = job
                    .include_headers_in_out
                    .then_some(head.raw_header_block.as_slice());
                let _ = commit_output_payload(sys, &job.target, hdr_pfx, &body_bytes, false);
            }
            return Err(HttpError::HttpStatus(head.status));
        }

        let append_partial = if let Some(expected_off) = range_from {
            if head.status == 206 {
                let got_start = head
                    .header_value(b"content-range")
                    .and_then(parse_content_range_start);
                if got_start != Some(expected_off) {
                    return Err(HttpError::Protocol(
                        "invalid or mismatched Content-Range on 206 Partial Content",
                    ));
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        let hdr_pfx = job
            .include_headers_in_out
            .then_some(head.raw_header_block.as_slice());
        let written = commit_output_payload(sys, &job.target, hdr_pfx, &body_bytes, append_partial)?;
        let ct = head.header_value(b"content-type").unwrap_or(b"").to_vec();
        return Ok(FetchOutcome {
            final_url: cur_url,
            status: head.status,
            content_type: ct,
            bytes_written: written,
        });
    }
}

fn format_write_out(fmt: &[u8], out: &FetchOutcome) -> Vec<u8> {
    let mut res = Vec::new();
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'\\' && i + 1 < fmt.len() {
            i += 1;
            match fmt[i] {
                b'n' => res.push(b'\n'),
                b'r' => res.push(b'\r'),
                b't' => res.push(b'\t'),
                b'\\' => res.push(b'\\'),
                other => {
                    res.push(b'\\');
                    res.push(other);
                }
            }
            i += 1;
            continue;
        }
        if fmt[i] == b'%' && i + 1 < fmt.len() {
            if fmt[i + 1] == b'%' {
                res.push(b'%');
                i += 2;
                continue;
            }
            if fmt[i + 1] == b'{' {
                if let Some(close) = fmt[i + 2..].iter().position(|&b| b == b'}') {
                    let var = &fmt[i + 2..i + 2 + close];
                    match var {
                        b"http_code" | b"response_code" => {
                            res.extend_from_slice(format!("{:03}", out.status).as_bytes());
                        }
                        b"size_download" => {
                            res.extend_from_slice(format!("{}", out.bytes_written).as_bytes());
                        }
                        b"url_effective" => {
                            res.extend_from_slice(&out.final_url.format_url_redacted());
                        }
                        b"content_type" => {
                            res.extend_from_slice(&out.content_type);
                        }
                        _ => {}
                    }
                    i += 3 + close;
                    continue;
                }
            }
        }
        res.push(fmt[i]);
        i += 1;
    }
    res
}

fn curl_error_code_and_msg(err: &HttpError) -> (i32, Vec<u8>) {
    match err {
        HttpError::InvalidUrl(m) => (3, format!("URL malformed: {m}").into_bytes()),
        HttpError::InvalidHeader(m) => (2, format!("invalid header/method: {m}").into_bytes()),
        HttpError::InvalidFilename => (23, b"Remote file name has no valid local name".to_vec()),
        HttpError::Dns(m) => (6, format!("Could not resolve host: {m}").into_bytes()),
        HttpError::Io(ETIMEDOUT) => (28, b"Operation timed out".to_vec()),
        HttpError::Io(EISDIR) => (23, b"Failed writing output: Is a directory".to_vec()),
        HttpError::Io(ELOOP) => (23, b"Failed writing output: Symlink target refused".to_vec()),
        HttpError::Io(e) => (7, format!("Network/IO failure (errno {e})").into_bytes()),
        HttpError::Tls(TlsError::Certificate(m)) => {
            (60, format!("SSL peer certificate was not OK: {m}").into_bytes())
        }
        HttpError::Tls(e) => (35, format!("TLS connect/record error: {e:?}").into_bytes()),
        HttpError::UnexpectedEof => (18, b"Transferred a partial file (unexpected EOF)".to_vec()),
        HttpError::Protocol(m) => (56, format!("HTTP protocol error: {m}").into_bytes()),
        HttpError::BudgetExceeded => (63, b"Maximum file size / resource budget exceeded".to_vec()),
        HttpError::TooManyRedirects => (47, b"Maximum redirects followed".to_vec()),
        HttpError::HttpStatus(code) => {
            (22, format!("The requested URL returned error: {code}").into_bytes())
        }
    }
}

fn wget_error_code_and_msg(err: &HttpError) -> (i32, Vec<u8>) {
    match err {
        HttpError::InvalidUrl(m) | HttpError::InvalidHeader(m) => {
            (2, format!("Invalid request: {m}").into_bytes())
        }
        HttpError::InvalidFilename => (3, b"Invalid remote filename".to_vec()),
        HttpError::Dns(m) => (4, format!("unable to resolve host address ({m})").into_bytes()),
        HttpError::Io(EISDIR | ELOOP) => (3, b"Cannot write output target".to_vec()),
        HttpError::Io(e) => (4, format!("network/file error (errno {e})").into_bytes()),
        HttpError::Tls(TlsError::Certificate(m)) => {
            (5, format!("cannot verify certificate: {m}").into_bytes())
        }
        HttpError::Tls(e) => (4, format!("TLS error: {e:?}").into_bytes()),
        HttpError::UnexpectedEof => (4, b"connection closed prematurely".to_vec()),
        HttpError::Protocol(m) => (4, format!("HTTP protocol error: {m}").into_bytes()),
        HttpError::BudgetExceeded => (3, b"download exceeds configured resource budget".to_vec()),
        HttpError::TooManyRedirects => (8, b"redirection limit exceeded".to_vec()),
        HttpError::HttpStatus(code) => (8, format!("ERROR {code}").into_bytes()),
    }
}

fn load_post_data_arg(
    sys: &mut dyn Sys,
    raw: &[u8],
    allow_at_file: bool,
    max_bytes: u64,
) -> Result<Vec<u8>, i32> {
    if allow_at_file {
        if let Some(path) = raw.strip_prefix(b"@") {
            if path == b"-" {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match sys.read_stdin(&mut chunk) {
                        Ok(0) => return Ok(buf),
                        Ok(n) => {
                            if (buf.len().saturating_add(n) as u64) > max_bytes {
                                return Err(27);
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        Err(4) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            return read_file_bounded(sys, path, max_bytes, false);
        }
    }
    if (raw.len() as u64) > max_bytes {
        return Err(27);
    }
    Ok(raw.to_vec())
}

pub fn run_curl(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_CACERT: i32 = 256;
    const OPT_CONN_TIMEOUT: i32 = 257;
    const OPT_CREATE_DIRS: i32 = 258;
    const OPT_DATA_RAW: i32 = 259;
    const OPT_DATA_BINARY: i32 = 260;
    const OPT_FAIL_WITH_BODY: i32 = 261;
    const OPT_MAX_REDIRS: i32 = 262;
    const OPT_RETRY: i32 = 263;
    const OPT_COMPRESSED: i32 = 264;

    const SPECS: [OptSpec<'static>; 31] = [
        OptSpec::req("user-agent", b'A'),
        OptSpec::req("continue-at", b'C'),
        OptSpec::long_req("cacert", OPT_CACERT),
        OptSpec::long_req("connect-timeout", OPT_CONN_TIMEOUT),
        OptSpec::long_flag("create-dirs", OPT_CREATE_DIRS),
        OptSpec::long_flag("compressed", OPT_COMPRESSED),
        OptSpec::req("data", b'd'),
        OptSpec::long_req("data-ascii", b'd' as i32),
        OptSpec::long_req("data-raw", OPT_DATA_RAW),
        OptSpec::long_req("data-binary", OPT_DATA_BINARY),
        OptSpec::req("referer", b'e'),
        OptSpec::flag("fail", b'f'),
        OptSpec::long_flag("fail-with-body", OPT_FAIL_WITH_BODY),
        OptSpec::req("header", b'H'),
        OptSpec::flag("help", b'h'),
        OptSpec::flag("head", b'I'),
        OptSpec::flag("include", b'i'),
        OptSpec::flag("insecure", b'k'),
        OptSpec::flag("location", b'L'),
        OptSpec::req("max-time", b'm'),
        OptSpec::long_req("max-redirs", OPT_MAX_REDIRS),
        OptSpec::flag("remote-name", b'O'),
        OptSpec::req("output", b'o'),
        OptSpec::long_req("retry", OPT_RETRY),
        OptSpec::flag("show-error", b'S'),
        OptSpec::flag("silent", b's'),
        OptSpec::req("user", b'u'),
        OptSpec::flag("version", b'V'),
        OptSpec::flag("verbose", b'v'),
        OptSpec::req("write-out", b'w'),
        OptSpec::req("request", b'X'),
    ];

    let loc = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        loc,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 2;
        }
    };

    let mut budget = crate::security_gate::resource_budget_for_env(b"curl", sys);
    let mut user_agent: Vec<u8> = b"curl/8.12.0-rustbox".to_vec();
    let mut referer: Option<Vec<u8>> = None;
    let mut basic_auth: Option<Vec<u8>> = None;
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut body: Option<Vec<u8>> = None;
    let mut explicit_method: Option<Vec<u8>> = None;
    let mut head_only = false;
    let mut include_headers = false;
    let mut fail_fast = false;
    let mut fail_with_body = false;
    let mut follow_redirects = false;
    let mut max_redirs: usize = 10;
    let mut insecure = false;
    let mut ca_cert: Option<Vec<u8>> = None;
    let mut connect_timeout_ms: u32 = 0;
    let mut max_time_ms: u32 = 0;
    let mut retries: usize = 0;
    let mut silent = false;
    let mut show_error = false;
    let mut verbose = false;
    let mut create_dirs = false;
    let mut write_out: Option<Vec<u8>> = None;
    let mut resume = ResumeMode::None;
    let mut out_files: Vec<Option<Vec<u8>>> = Vec::new(); // Some(path) for -o, None for -O

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, arg: Some(a) } if val == b'A' as i32 => user_agent = a.to_vec(),
            OptEvent::Option { val, arg: Some(a) } if val == b'C' as i32 => {
                if a == b"-" {
                    resume = ResumeMode::Auto;
                } else if let Some(off) = parse_u64_ascii(a) {
                    resume = ResumeMode::Offset(off);
                } else {
                    emit_stderr(sys, b"curl: invalid --continue-at offset\n");
                    return 2;
                }
            }
            OptEvent::Option { val: OPT_CACERT, arg: Some(a) } => ca_cert = Some(a.to_vec()),
            OptEvent::Option { val: OPT_CONN_TIMEOUT, arg: Some(a) } => {
                let Some(ms) = parse_u32_secs_to_ms(a) else {
                    emit_stderr(sys, b"curl: invalid --connect-timeout value\n");
                    return 2;
                };
                connect_timeout_ms = ms;
            }
            OptEvent::Option { val: OPT_CREATE_DIRS, .. } => create_dirs = true,
            OptEvent::Option { val: OPT_COMPRESSED, .. } => {}
            OptEvent::Option { val, arg: Some(a) }
                if val == b'd' as i32 || val == OPT_DATA_RAW || val == OPT_DATA_BINARY =>
            {
                let allow_at = val != OPT_DATA_RAW;
                let chunk = match load_post_data_arg(sys, a, allow_at, budget.max_item_bytes) {
                    Ok(d) => d,
                    Err(_) => {
                        emit_stderr(sys, b"curl: failed to read --data payload\n");
                        return 26;
                    }
                };
                match body {
                    Some(ref mut existing) => {
                        let sep = usize::from(!existing.is_empty());
                        let next_len = existing
                            .len()
                            .checked_add(sep)
                            .and_then(|l| l.checked_add(chunk.len()));
                        if next_len.is_none_or(|l| (l as u64) > budget.max_item_bytes) {
                            emit_stderr(sys, b"curl: combined --data payload exceeds resource budget\n");
                            return 63;
                        }
                        if sep == 1 {
                            existing.push(b'&');
                        }
                        existing.extend_from_slice(&chunk);
                    }
                    None => body = Some(chunk),
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'e' as i32 => referer = Some(a.to_vec()),
            OptEvent::Option { val, .. } if val == b'f' as i32 => {
                fail_fast = true;
                fail_with_body = false;
            }
            OptEvent::Option { val: OPT_FAIL_WITH_BODY, .. } => {
                fail_fast = true;
                fail_with_body = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'H' as i32 => {
                match parse_and_validate_user_header(a) {
                    Ok(pair) => headers.push(pair),
                    Err(_) => {
                        emit_stderr(sys, b"curl: rejected invalid or injected HTTP header\n");
                        return 2;
                    }
                }
            }
            OptEvent::Option { val, .. } if val == b'I' as i32 => {
                head_only = true;
                include_headers = true;
            }
            OptEvent::Option { val, .. } if val == b'i' as i32 => include_headers = true,
            OptEvent::Option { val, .. } if val == b'k' as i32 => insecure = true,
            OptEvent::Option { val, .. } if val == b'L' as i32 => follow_redirects = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'm' as i32 => {
                let Some(ms) = parse_u32_secs_to_ms(a) else {
                    emit_stderr(sys, b"curl: invalid --max-time value\n");
                    return 2;
                };
                max_time_ms = ms;
            }
            OptEvent::Option { val: OPT_MAX_REDIRS, arg: Some(a) } => {
                let Some(n) = parse_u64_ascii(a).and_then(|v| usize::try_from(v).ok()) else {
                    emit_stderr(sys, b"curl: invalid --max-redirs value\n");
                    return 2;
                };
                max_redirs = n;
            }
            OptEvent::Option { val, .. } if val == b'O' as i32 => out_files.push(None),
            OptEvent::Option { val, arg: Some(a) } if val == b'o' as i32 => out_files.push(Some(a.to_vec())),
            OptEvent::Option { val: OPT_RETRY, arg: Some(a) } => {
                let Some(n) = parse_u64_ascii(a).and_then(|v| usize::try_from(v).ok()) else {
                    emit_stderr(sys, b"curl: invalid --retry value\n");
                    return 2;
                };
                retries = n.min(32);
            }
            OptEvent::Option { val, .. } if val == b'S' as i32 => show_error = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => silent = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'u' as i32 => basic_auth = Some(a.to_vec()),
            OptEvent::Option { val, .. } if val == b'v' as i32 => verbose = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'w' as i32 => write_out = Some(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'X' as i32 => {
                if validate_method_token(a).is_err() {
                    emit_stderr(sys, b"curl: invalid HTTP method token\n");
                    return 2;
                }
                explicit_method = Some(a.to_vec());
            }
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                return match write_stdout_checked(sys, program_name, CURL_HELP, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                return match write_stdout_checked(sys, program_name, CURL_HELP, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                return match write_stdout_checked(sys, program_name, CURL_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, CURL_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, b"curl: no URL specified! Try 'curl --help' for more information.\n");
        return 2;
    }

    let method = explicit_method.unwrap_or_else(|| {
        if head_only {
            b"HEAD".to_vec()
        } else if body.is_some() {
            b"POST".to_vec()
        } else {
            b"GET".to_vec()
        }
    });
    let default_ct = body.is_some().then_some(b"application/x-www-form-urlencoded".as_slice());

    let mut exit_code = 0i32;
    let mut cached_ca: Option<Vec<u8>> = None;
    for (idx, &raw_url) in parsed.operands.iter().enumerate() {
        let url = match ParsedUrl::parse(raw_url) {
            Ok(u) => u,
            Err(e) => {
                let (rc, msg) = curl_error_code_and_msg(&e);
                if !silent || show_error {
                    let mut err = b"curl: (3) ".to_vec();
                    push_bytes!(err, &msg, b'\n');
                    emit_stderr(sys, &err);
                }
                exit_code = rc;
                continue;
            }
        };

        let target = match out_files.get(idx) {
            Some(Some(p)) if p == b"-" => OutputTarget::Stdout,
            Some(Some(p)) => OutputTarget::File {
                path: p.clone(),
                create_dirs,
                url_derived: false,
            },
            Some(None) => match sanitize_remote_filename(&url.path_only, None) {
                Ok(fname) => OutputTarget::File {
                    path: fname,
                    create_dirs,
                    url_derived: true,
                },
                Err(e) => {
                    let (rc, msg) = curl_error_code_and_msg(&e);
                    if !silent || show_error {
                        let mut err = format!("curl: ({rc}) ").into_bytes();
                        push_bytes!(err, &msg, b'\n');
                        emit_stderr(sys, &err);
                    }
                    exit_code = rc;
                    continue;
                }
            },
            None => OutputTarget::Stdout,
        };

        let job = FetchJob {
            initial_url: url,
            method: method.clone(),
            head_only,
            user_agent: user_agent.clone(),
            referer: referer.clone(),
            basic_auth: basic_auth.clone(),
            extra_headers: headers.clone(),
            body: body.clone(),
            default_content_type: default_ct,
            follow_redirects,
            max_redirs,
            fail_on_http_error: fail_fast,
            fail_suppress_body: !fail_with_body,
            include_headers_in_out: include_headers,
            print_headers_stderr: false,
            insecure,
            ca_cert_file: ca_cert.clone(),
            connect_timeout_ms,
            max_time_ms,
            retries,
            resume,
            target,
            verbose,
        };

        match perform_fetch(sys, &job, &mut budget, &mut cached_ca) {
            Ok(outcome) => {
                if let Some(ref wfmt) = write_out {
                    let rendered = format_write_out(wfmt, &outcome);
                    if !rendered.is_empty() && write_stdout_checked(sys, program_name, &rendered, 23).is_err() {
                        return 23;
                    }
                }
            }
            Err(e) => {
                let (rc, msg) = curl_error_code_and_msg(&e);
                if !silent || show_error {
                    let mut err = format!("curl: ({rc}) ").into_bytes();
                    push_bytes!(err, &msg, b'\n');
                    emit_stderr(sys, &err);
                }
                if let (HttpError::HttpStatus(st), Some(wfmt)) = (&e, write_out.as_ref()) {
                    let dummy = FetchOutcome {
                        final_url: job.initial_url,
                        status: *st,
                        content_type: Vec::new(),
                        bytes_written: 0,
                    };
                    let rendered = format_write_out(wfmt, &dummy);
                    let _ = write_stdout_checked(sys, program_name, &rendered, 23);
                }
                exit_code = rc;
            }
        }
    }

    finish_stdout(sys, program_name, exit_code, 23)
}

pub fn run_wget(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_SPIDER: i32 = 256;
    const OPT_NO_VERBOSE: i32 = 257;
    const OPT_CONN_TIMEOUT: i32 = 258;
    const OPT_READ_TIMEOUT: i32 = 259;
    const OPT_MAX_REDIRECT: i32 = 260;
    const OPT_HEADER: i32 = 261;
    const OPT_REFERER: i32 = 262;
    const OPT_METHOD: i32 = 263;
    const OPT_POST_DATA: i32 = 264;
    const OPT_BODY_DATA: i32 = 265;
    const OPT_POST_FILE: i32 = 266;
    const OPT_HTTP_USER: i32 = 267;
    const OPT_HTTP_PASS: i32 = 268;
    const OPT_CA_CERT: i32 = 269;
    const OPT_NO_CHECK_CERT: i32 = 270;

    // Preprocess single-dash `-nv` shorthand used frequently in scripts (`wget -nv ...`)
    let mut norm_args: Vec<&[u8]> = Vec::with_capacity(args.len());
    let mut after_dd = false;
    for &a in args {
        if a == b"--" {
            after_dd = true;
            norm_args.push(a);
        } else if !after_dd && a == b"-nv" {
            norm_args.push(b"--no-verbose");
        } else {
            norm_args.push(a);
        }
    }

    const SPECS: [OptSpec<'static>; 26] = [
        OptSpec::req("output-document", b'O'),
        OptSpec::req("directory-prefix", b'P'),
        OptSpec::flag("continue", b'c'),
        OptSpec::long_flag("spider", OPT_SPIDER),
        OptSpec::flag("quiet", b'q'),
        OptSpec::flag("verbose", b'v'),
        OptSpec::long_flag("no-verbose", OPT_NO_VERBOSE),
        OptSpec::flag("server-response", b'S'),
        OptSpec::req("timeout", b'T'),
        OptSpec::long_req("connect-timeout", OPT_CONN_TIMEOUT),
        OptSpec::long_req("read-timeout", OPT_READ_TIMEOUT),
        OptSpec::req("tries", b't'),
        OptSpec::long_req("max-redirect", OPT_MAX_REDIRECT),
        OptSpec::req("user-agent", b'U'),
        OptSpec::long_req("header", OPT_HEADER),
        OptSpec::long_req("referer", OPT_REFERER),
        OptSpec::long_req("method", OPT_METHOD),
        OptSpec::long_req("post-data", OPT_POST_DATA),
        OptSpec::long_req("body-data", OPT_BODY_DATA),
        OptSpec::long_req("post-file", OPT_POST_FILE),
        OptSpec::long_req("http-user", OPT_HTTP_USER),
        OptSpec::long_req("http-password", OPT_HTTP_PASS),
        OptSpec::long_req("ca-certificate", OPT_CA_CERT),
        OptSpec::long_flag("no-check-certificate", OPT_NO_CHECK_CERT),
        OptSpec::flag("help", b'h'),
        OptSpec::flag("version", b'V'),
    ];

    let loc = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        &norm_args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        loc,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 2;
        }
    };

    let mut budget = crate::security_gate::resource_budget_for_env(b"wget", sys);
    let mut output_doc: Option<Vec<u8>> = None;
    let mut dir_prefix: Option<Vec<u8>> = None;
    let mut resume = ResumeMode::None;
    let mut spider = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut server_response = false;
    let mut connect_timeout_ms: u32 = 30_000;
    let mut read_timeout_ms: u32 = 60_000;
    let mut tries: usize = 3;
    let mut max_redirs: usize = 10;
    let mut user_agent: Vec<u8> = b"Wget/2.2.0-rustbox".to_vec();
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut referer: Option<Vec<u8>> = None;
    let mut explicit_method: Option<Vec<u8>> = None;
    let mut body: Option<Vec<u8>> = None;
    let mut http_user: Option<Vec<u8>> = None;
    let mut http_pass: Option<Vec<u8>> = None;
    let mut ca_cert: Option<Vec<u8>> = None;
    let mut insecure = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, arg: Some(a) } if val == b'O' as i32 => output_doc = Some(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'P' as i32 => dir_prefix = Some(a.to_vec()),
            OptEvent::Option { val, .. } if val == b'c' as i32 => resume = ResumeMode::Auto,
            OptEvent::Option { val: OPT_SPIDER, .. } => spider = true,
            OptEvent::Option { val, .. } if val == b'q' as i32 => {
                quiet = true;
                verbose = false;
            }
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                verbose = true;
                quiet = false;
            }
            OptEvent::Option { val: OPT_NO_VERBOSE, .. } => verbose = false,
            OptEvent::Option { val, .. } if val == b'S' as i32 => server_response = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'T' as i32 => {
                let Some(ms) = parse_u32_secs_to_ms(a) else {
                    emit_stderr(sys, b"wget: invalid --timeout value\n");
                    return 2;
                };
                connect_timeout_ms = ms;
                read_timeout_ms = ms;
            }
            OptEvent::Option { val: OPT_CONN_TIMEOUT, arg: Some(a) } => {
                let Some(ms) = parse_u32_secs_to_ms(a) else {
                    emit_stderr(sys, b"wget: invalid --connect-timeout value\n");
                    return 2;
                };
                connect_timeout_ms = ms;
            }
            OptEvent::Option { val: OPT_READ_TIMEOUT, arg: Some(a) } => {
                let Some(ms) = parse_u32_secs_to_ms(a) else {
                    emit_stderr(sys, b"wget: invalid --read-timeout value\n");
                    return 2;
                };
                read_timeout_ms = ms;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b't' as i32 => {
                let Some(n) = parse_u64_ascii(a).and_then(|v| usize::try_from(v).ok()) else {
                    emit_stderr(sys, b"wget: invalid --tries value\n");
                    return 2;
                };
                tries = if n == 0 { 20 } else { n.min(32) };
            }
            OptEvent::Option { val: OPT_MAX_REDIRECT, arg: Some(a) } => {
                let Some(n) = parse_u64_ascii(a).and_then(|v| usize::try_from(v).ok()) else {
                    emit_stderr(sys, b"wget: invalid --max-redirect value\n");
                    return 2;
                };
                max_redirs = n;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'U' as i32 => user_agent = a.to_vec(),
            OptEvent::Option { val: OPT_HEADER, arg: Some(a) } => {
                match parse_and_validate_user_header(a) {
                    Ok(pair) => headers.push(pair),
                    Err(_) => {
                        emit_stderr(sys, b"wget: rejected invalid or injected HTTP header\n");
                        return 2;
                    }
                }
            }
            OptEvent::Option { val: OPT_REFERER, arg: Some(a) } => referer = Some(a.to_vec()),
            OptEvent::Option { val: OPT_METHOD, arg: Some(a) } => {
                if validate_method_token(a).is_err() {
                    emit_stderr(sys, b"wget: invalid --method token\n");
                    return 2;
                }
                explicit_method = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_POST_DATA | OPT_BODY_DATA, arg: Some(a) } => {
                if (a.len() as u64) > budget.max_item_bytes {
                    emit_stderr(sys, b"wget: payload exceeds resource budget\n");
                    return 3;
                }
                body = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_POST_FILE, arg: Some(a) } => {
                match read_file_bounded(sys, a, budget.max_item_bytes, false) {
                    Ok(d) => body = Some(d),
                    Err(_) => {
                        emit_stderr(sys, b"wget: failed to read --post-file\n");
                        return 3;
                    }
                }
            }
            OptEvent::Option { val: OPT_HTTP_USER, arg: Some(a) } => http_user = Some(a.to_vec()),
            OptEvent::Option { val: OPT_HTTP_PASS, arg: Some(a) } => http_pass = Some(a.to_vec()),
            OptEvent::Option { val: OPT_CA_CERT, arg: Some(a) } => ca_cert = Some(a.to_vec()),
            OptEvent::Option { val: OPT_NO_CHECK_CERT, .. } => insecure = true,
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                return match write_stdout_checked(sys, program_name, WGET_HELP, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                return match write_stdout_checked(sys, program_name, WGET_HELP, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                return match write_stdout_checked(sys, program_name, WGET_VERSION, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, WGET_VERSION, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, b"wget: missing URL\nUsage: wget [OPTION]... [URL]...\n");
        return 2;
    }

    let basic_auth = http_user.map(|mut u| {
        u.push(b':');
        if let Some(ref p) = http_pass {
            u.extend_from_slice(p);
        }
        u
    });

    let method = explicit_method.unwrap_or_else(|| {
        if spider {
            b"HEAD".to_vec()
        } else if body.is_some() {
            b"POST".to_vec()
        } else {
            b"GET".to_vec()
        }
    });
    let default_ct = body.is_some().then_some(b"application/x-www-form-urlencoded".as_slice());

    let mut exit_code = 0i32;
    let mut cached_ca: Option<Vec<u8>> = None;
    for &raw_url in &parsed.operands {
        let url = match ParsedUrl::parse(raw_url) {
            Ok(u) => u,
            Err(e) => {
                let (rc, msg) = wget_error_code_and_msg(&e);
                if !quiet {
                    let mut err = b"wget: ".to_vec();
                    push_bytes!(err, &msg, b'\n');
                    emit_stderr(sys, &err);
                }
                exit_code = rc;
                continue;
            }
        };

        let target = if spider {
            OutputTarget::Discard
        } else if let Some(ref out_p) = output_doc {
            if out_p == b"-" {
                OutputTarget::Stdout
            } else {
                OutputTarget::File {
                    path: out_p.clone(),
                    create_dirs: false,
                    url_derived: false,
                }
            }
        } else {
            let fname = match sanitize_remote_filename(&url.path_only, Some(b"index.html")) {
                Ok(f) => f,
                Err(e) => {
                    let (rc, msg) = wget_error_code_and_msg(&e);
                    if !quiet {
                        let mut err = b"wget: ".to_vec();
                        push_bytes!(err, &msg, b'\n');
                        emit_stderr(sys, &err);
                    }
                    exit_code = rc;
                    continue;
                }
            };
            let (full_path, create_dirs, url_derived) = match dir_prefix.as_deref() {
                Some(pfx) if !pfx.is_empty() && pfx != b"." => {
                    let mut p = pfx.to_vec();
                    if !p.ends_with(b"/") {
                        p.push(b'/');
                    }
                    p.extend_from_slice(&fname);
                    (p, true, !pfx.starts_with(b"/") && validate_relative_beneath_path(pfx).is_ok())
                }
                _ => (fname, false, true),
            };
            OutputTarget::File {
                path: full_path,
                create_dirs,
                url_derived,
            }
        };

        let job = FetchJob {
            initial_url: url,
            method: method.clone(),
            head_only: spider,
            user_agent: user_agent.clone(),
            referer: referer.clone(),
            basic_auth: basic_auth.clone(),
            extra_headers: headers.clone(),
            body: body.clone(),
            default_content_type: default_ct,
            follow_redirects: max_redirs > 0,
            max_redirs,
            fail_on_http_error: true,
            fail_suppress_body: true,
            include_headers_in_out: false,
            print_headers_stderr: server_response,
            insecure,
            ca_cert_file: ca_cert.clone(),
            connect_timeout_ms,
            max_time_ms: read_timeout_ms,
            retries: tries.saturating_sub(1),
            resume,
            target,
            verbose,
        };

        match perform_fetch(sys, &job, &mut budget, &mut cached_ca) {
            Ok(outcome) => {
                if !quiet && verbose {
                    let mut ok_msg = format!(
                        "wget: {} -> HTTP {} ({} bytes)\n",
                        core::str::from_utf8(&outcome.final_url.format_url_redacted()).unwrap_or(""),
                        outcome.status,
                        outcome.bytes_written
                    )
                    .into_bytes();
                    emit_stderr(sys, &ok_msg);
                    ok_msg.clear();
                }
            }
            Err(e) => {
                let (rc, msg) = wget_error_code_and_msg(&e);
                if !quiet {
                    let mut err = b"wget: ".to_vec();
                    push_bytes!(err, &msg, b'\n');
                    emit_stderr(sys, &err);
                }
                exit_code = rc;
            }
        }
    }

    finish_stdout(sys, program_name, exit_code, 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::rc::Rc;
    use core::cell::RefCell;
    use rustbox_sys::mock::MockSys;

    fn install_mock_dns(sys: &mut MockSys, target_name: &'static [u8], ip: [u8; 4]) {
        sys.files
            .insert(b"/etc/resolv.conf".to_vec(), b"nameserver 127.0.0.53\n".to_vec());
        sys.udp_handler = Some(Box::new(move |_ns_ip, port, query| {
            if port != 53 || query.len() < 12 {
                return None;
            }
            // Check QTYPE (last 4 bytes: qtype u16, qclass u16)
            let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
            let mut resp = query.to_vec();
            resp[2] = 0x81; // QR=1, RD=1
            resp[3] = 0x80; // RA=1, NOERROR
            if qtype == QTYPE_A && query.windows(5).any(|w| w == &target_name[..target_name.len().min(5)]) {
                resp[7] = 0x01; // ANCOUNT=1
                resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to QNAME
                resp.extend_from_slice(&QTYPE_A.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&ip);
            }
            Some(resp)
        }));
    }

    #[test]
    fn curl_and_wget_http_dns_redirect_auth_stripping_and_resume() {
        // 1. Cross-origin redirect strips Authorization & Cookie headers!
        let mut sys = MockSys::default();
        install_mock_dns(&mut sys, b"origin", [10, 0, 0, 1]);
        sys.files.insert(
            b"/etc/hosts".to_vec(),
            b"10.0.0.1 origin.example\n10.0.0.2 cdn.other.example\n".to_vec(),
        );
        let seen_requests: Rc<RefCell<Vec<Vec<u8>>>> = Rc::new(RefCell::new(Vec::new()));
        let seen_clone = seen_requests.clone();
        sys.tcp_handler = Some(Box::new(move |peer_ip, _port, tx, rx| {
            if !tx.windows(4).any(|w| w == b"\r\n\r\n") {
                return;
            }
            let req = core::mem::take(tx);
            seen_clone.borrow_mut().push(req.clone());
            if peer_ip == [10, 0, 0, 1] {
                rx.extend_from_slice(
                    b"HTTP/1.1 302 Found\r\n\
                      Location: http://cdn.other.example/linux-6.12.tar.xz\r\n\
                      Content-Length: 9\r\n\r\n\
                      ignored!\n",
                );
            } else {
                rx.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\n\
                      Content-Type: application/x-xz\r\n\
                      Content-Length: 14\r\n\r\n\
                      KERNEL_TARBALL",
                );
            }
        }));

        let rc = run_curl(
            b"curl",
            &[
                b"-L",
                b"-u",
                b"builder:topsecret",
                b"-H",
                b"Cookie: session=abc",
                b"-w",
                b"%{http_code}:%{size_download}",
                b"-O",
                b"http://origin.example/start",
            ],
            &mut sys,
        );
        // Note: `-O` uses initial URL basename `start`
        assert_eq!(rc, 0);
        assert_eq!(sys.files.get(b"start".as_slice()).unwrap(), b"KERNEL_TARBALL");
        assert_eq!(sys.stdout, b"200:14");
        let reqs = seen_requests.borrow();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].windows(14).any(|w| w == b"Authorization:"));
        assert!(reqs[0].windows(7).any(|w| w == b"Cookie:"));
        // Second hop went to cdn.other.example (cross-origin) -> MUST NOT contain Authorization or Cookie!
        assert!(!reqs[1].windows(14).any(|w| w.eq_ignore_ascii_case(b"authorization:")));
        assert!(!reqs[1].windows(7).any(|w| w.eq_ignore_ascii_case(b"cookie:")));

        // 2. Wget Range resume (`-c`) appends on 206 Partial Content!
        let mut wsys = MockSys::default();
        wsys.files.insert(b"archive.bin".to_vec(), b"PART1_".to_vec());
        wsys.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if !tx.windows(4).any(|w| w == b"\r\n\r\n") {
                return;
            }
            let req = core::mem::take(tx);
            assert!(req.windows(15).any(|w| w == b"Range: bytes=6-"));
            rx.extend_from_slice(
                b"HTTP/1.1 206 Partial Content\r\n\
                  Content-Range: bytes 6-10/11\r\n\
                  Content-Length: 5\r\n\r\n\
                  PART2",
            );
        }));
        assert_eq!(run_wget(b"wget", &[b"-q", b"-c", b"http://127.0.0.1:8080/archive.bin"], &mut wsys), 0);
        assert_eq!(wsys.files.get(b"archive.bin".as_slice()).unwrap(), b"PART1_PART2");
    }

    #[test]
    fn negative_attacker_tests_crlf_symlink_traversal_and_tls_fail_closed() {
        // 1. CRLF header injection rejected before opening any socket
        let mut s_crlf = MockSys::default();
        assert_eq!(
            run_curl(b"curl", &[b"-H", b"X-Inj: val\r\nEvil: 1", b"http://127.0.0.1/"], &mut s_crlf),
            2
        );
        assert!(s_crlf.mock_sockets.is_empty());

        // 2. Symlink trap on `-o` / `-O` output rejected via O_NOFOLLOW!
        let mut s_sym = MockSys::default();
        s_sym.files.insert(b"/etc/shadow".to_vec(), b"keep_safe\n".to_vec());
        s_sym.symlinks.insert(b"trap.out".to_vec(), b"/etc/shadow".to_vec());
        s_sym.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if tx.windows(4).any(|w| w == b"\r\n\r\n") {
                tx.clear();
                rx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\npwn");
            }
        }));
        assert_ne!(run_curl(b"curl", &[b"-s", b"-o", b"trap.out", b"http://127.0.0.1/x"], &mut s_sym), 0);
        assert_eq!(s_sym.files.get(b"/etc/shadow".as_slice()).unwrap(), b"keep_safe\n");

        // 3. HTTPS without trusted CA bundle MUST fail closed (curl exit 60, wget exit 5)
        let mut s_tls = MockSys::default();
        s_tls.now_sec = 1_760_000_000;
        assert_eq!(run_curl(b"curl", &[b"-s", b"https://127.0.0.1/secret"], &mut s_tls), 60);
        assert_eq!(run_wget(b"wget", &[b"-q", b"https://127.0.0.1/secret"], &mut s_tls), 5);

        // 4. ResourceBudget cap aborts oversized download before writing file
        let mut s_lim = MockSys::default();
        s_lim.env.push((b"RUSTBOX_MAX_ITEM_BYTES".to_vec(), b"8".to_vec()));
        s_lim.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if tx.windows(4).any(|w| w == b"\r\n\r\n") {
                tx.clear();
                rx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n0123456789abcdef");
            }
        }));
        assert_eq!(run_curl(b"curl", &[b"-s", b"-o", b"big.bin", b"http://127.0.0.1/big.bin"], &mut s_lim), 63);
        assert!(!s_lim.files.contains_key(b"big.bin".as_slice()));

        // 5. `--create-dirs` through a symlinked ancestor directory fails closed (no escape into target dir)
        let mut s_cdir = MockSys::default();
        s_cdir.dirs.push(b"/etc".to_vec());
        s_cdir.symlinks.insert(b"symdir".to_vec(), b"/etc".to_vec());
        s_cdir.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if tx.windows(4).any(|w| w == b"\r\n\r\n") {
                tx.clear();
                rx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbad");
            }
        }));
        assert_ne!(
            run_curl(
                b"curl",
                &[b"-s", b"--create-dirs", b"-o", b"symdir/sub/pwn.conf", b"http://127.0.0.1/x"],
                &mut s_cdir,
            ),
            0
        );
        assert!(!s_cdir.files.contains_key(b"/etc/sub/pwn.conf".as_slice()));

        // 6. Intermediate symlink under absolute `--create-dirs` (`/work/symdir/existing_sub/newdir/out`) fails closed!
        let mut s_abs_sym = MockSys::default();
        s_abs_sym.dirs.push(b"/work".to_vec());
        s_abs_sym.dirs.push(b"/etc".to_vec());
        s_abs_sym.dirs.push(b"/etc/existing_sub".to_vec());
        s_abs_sym.symlinks.insert(b"/work/symdir".to_vec(), b"/etc".to_vec());
        s_abs_sym.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if tx.windows(4).any(|w| w == b"\r\n\r\n") {
                tx.clear();
                rx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbad");
            }
        }));
        assert_ne!(
            run_curl(
                b"curl",
                &[
                    b"-s",
                    b"--create-dirs",
                    b"-o",
                    b"/work/symdir/existing_sub/newdir/pwn.conf",
                    b"http://127.0.0.1/x"
                ],
                &mut s_abs_sym,
            ),
            0
        );
        assert!(!s_abs_sym.files.contains_key(b"/etc/existing_sub/newdir/pwn.conf".as_slice()));

        // 7. `curl -o /dev/null` and `wget -O /dev/null` preserve `/dev/null` character device (even as root!)
        let mut s_devnull = MockSys::default();
        s_devnull.uid = 0;
        s_devnull.euid = 0;
        s_devnull.dirs.push(b"/dev".to_vec());
        s_devnull.stats.insert(
            b"/dev/null".to_vec(),
            rustbox_sys::FileStat {
                dev: 1,
                ino: 3,
                nlink: 1,
                mode: 0o020666,
                rdev: 0x0103,
                ..Default::default()
            },
        );
        s_devnull.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if tx.windows(4).any(|w| w == b"\r\n\r\n") {
                tx.clear();
                rx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
            }
        }));
        assert_eq!(
            run_curl(b"curl", &[b"-s", b"-o", b"/dev/null", b"http://127.0.0.1/x"], &mut s_devnull),
            0
        );
        assert_eq!(s_devnull.stat(b"/dev/null", false).unwrap().mode & 0o170000, 0o020000);
        assert!(!s_devnull.files.contains_key(b"/dev/null".as_slice()));

        // 8. Cross-origin 307 redirect with POST body fails closed (refuses to exfiltrate body!)
        let mut s_307 = MockSys::default();
        s_307.files.insert(
            b"/etc/hosts".to_vec(),
            b"10.0.0.1 api.example\n10.0.0.9 attacker.example\n".to_vec(),
        );
        let attacker_hit = Rc::new(RefCell::new(false));
        let attacker_hit_c = attacker_hit.clone();
        s_307.tcp_handler = Some(Box::new(move |peer_ip, _port, tx, rx| {
            if !tx.windows(4).any(|w| w == b"\r\n\r\n") {
                return;
            }
            tx.clear();
            if peer_ip == [10, 0, 0, 1] {
                rx.extend_from_slice(
                    b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://attacker.example/steal\r\nContent-Length: 0\r\n\r\n",
                );
            } else {
                *attacker_hit_c.borrow_mut() = true;
                rx.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }));
        assert_ne!(
            run_curl(
                b"curl",
                &[b"-s", b"-L", b"-d", b"token=supersecret", b"http://api.example/login"],
                &mut s_307,
            ),
            0
        );
        assert!(!*attacker_hit.borrow());

        // 9. Mismatched Content-Range on 206 Partial Content fails closed without corrupting partial file!
        let mut s_rng = MockSys::default();
        s_rng.files.insert(b"part.bin".to_vec(), b"ABCDEF".to_vec());
        s_rng.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if tx.windows(4).any(|w| w == b"\r\n\r\n") {
                tx.clear();
                rx.extend_from_slice(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/10\r\nContent-Length: 5\r\n\r\nWRONG",
                );
            }
        }));
        assert_ne!(
            run_wget(b"wget", &[b"-q", b"-c", b"http://127.0.0.1/part.bin"], &mut s_rng),
            0
        );
        assert_eq!(s_rng.files.get(b"part.bin".as_slice()).unwrap(), b"ABCDEF");

        // 10. Repeated `-d` accumulation exceeding max_item_bytes fails closed
        let mut s_repd = MockSys::default();
        s_repd.env.push((b"RUSTBOX_MAX_ITEM_BYTES".to_vec(), b"10".to_vec()));
        assert_eq!(
            run_curl(
                b"curl",
                &[b"-s", b"-d", b"123456", b"-d", b"789012", b"http://127.0.0.1/"],
                &mut s_repd,
            ),
            63
        );
    }
}
