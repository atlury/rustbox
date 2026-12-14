// SPDX-License-Identifier: GPL-3.0-or-later

//! Compact, first-principles HTTP/1.1 client protocol engine for `curl` and `wget`.
//!
//! Enforces strict RFC 9110 / RFC 9112 framing and anti-smuggling invariants:
//! - rejects CR/LF/NUL/control bytes in URLs, methods, header names, and header values
//! - rejects simultaneous `Transfer-Encoding` and `Content-Length` or conflicting `Content-Length`
//! - bounds response header size/count and body size via `ResourceBudget`
//! - classifies cross-origin and `https -> http` scheme-downgrade redirects so callers
//!   strip `Authorization`, `Cookie`, `Proxy-Authorization`, and URL credentials
//! - sanitizes URL-derived output filenames against path traversal and leading-dash injection

use alloc::format;
use alloc::vec::Vec;

use crate::encode_raw;
use crate::dns::parse_ipv6;
use crate::limits::ResourceBudget;
use crate::tls13::TlsError;

pub const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_HTTP_HEADERS: usize = 128;
pub const MAX_HTTP_TRAILER_BYTES: usize = 16 * 1024;
pub const MAX_CHUNK_LINE_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpError {
    InvalidUrl(&'static str),
    InvalidHeader(&'static str),
    InvalidFilename,
    Io(i32),
    Tls(TlsError),
    Dns(&'static str),
    UnexpectedEof,
    Protocol(&'static str),
    BudgetExceeded,
    TooManyRedirects,
    HttpStatus(u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: Scheme,
    pub userinfo: Option<Vec<u8>>,
    pub host: Vec<u8>,
    pub is_ipv6_literal: bool,
    pub port: u16,
    pub explicit_port: bool,
    pub path_and_query: Vec<u8>,
    pub path_only: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectRelation {
    SameOrigin,
    CrossOrigin,
    SchemeDowngrade,
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

fn parse_port_strict(s: &[u8]) -> Option<u16> {
    if s.is_empty() || s.len() > 5 {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(b - b'0');
    }
    if v == 0 || v > 65535 {
        None
    } else {
        Some(v as u16)
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn percent_decode(input: &[u8]) -> Vec<u8> {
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

impl ParsedUrl {
    pub fn parse(raw: &[u8]) -> Result<Self, HttpError> {
        if raw.is_empty() {
            return Err(HttpError::InvalidUrl("empty URL"));
        }
        for &b in raw {
            if b <= 0x20 || b == 0x7f {
                return Err(HttpError::InvalidUrl("control or whitespace byte in URL"));
            }
        }
        // Strip `#fragment` (never transmitted on wire)
        let without_frag = match raw.iter().position(|&b| b == b'#') {
            Some(pos) => &raw[..pos],
            None => raw,
        };
        let Some(scheme_sep) = without_frag.windows(3).position(|w| w == b"://") else {
            return Err(HttpError::InvalidUrl("missing scheme '://'"));
        };
        let scheme_raw = &without_frag[..scheme_sep];
        let scheme = if scheme_raw.eq_ignore_ascii_case(b"http") {
            Scheme::Http
        } else if scheme_raw.eq_ignore_ascii_case(b"https") {
            Scheme::Https
        } else {
            return Err(HttpError::InvalidUrl("unsupported URL scheme (only http/https)"));
        };

        let rest = &without_frag[scheme_sep + 3..];
        let (authority, tail) = match rest.iter().position(|&b| b == b'/' || b == b'?') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, &b""[..]),
        };
        if authority.is_empty() {
            return Err(HttpError::InvalidUrl("empty URL authority"));
        }

        let (userinfo, hostport) = match authority.iter().rposition(|&b| b == b'@') {
            Some(at) => {
                let decoded = percent_decode(&authority[..at]);
                if decoded.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
                    return Err(HttpError::InvalidUrl("invalid userinfo bytes"));
                }
                (Some(decoded), &authority[at + 1..])
            }
            None => (None, authority),
        };
        if hostport.is_empty() {
            return Err(HttpError::InvalidUrl("empty host"));
        }

        let (host, is_ipv6_literal, port, explicit_port) = if hostport.starts_with(b"[") {
            let Some(close) = hostport.iter().position(|&b| b == b']') else {
                return Err(HttpError::InvalidUrl("unclosed IPv6 bracket"));
            };
            let v6_slice = &hostport[1..close];
            if parse_ipv6(v6_slice).is_none() {
                return Err(HttpError::InvalidUrl("invalid IPv6 literal in URL"));
            }
            let after = &hostport[close + 1..];
            if after.is_empty() {
                (v6_slice.to_vec(), true, scheme.default_port(), false)
            } else if let Some(p_str) = after.strip_prefix(b":") {
                let p = parse_port_strict(p_str).ok_or(HttpError::InvalidUrl("invalid port"))?;
                (v6_slice.to_vec(), true, p, true)
            } else {
                return Err(HttpError::InvalidUrl("trailing characters after IPv6 literal"));
            }
        } else {
            let (h, p, exp) = match hostport.iter().rposition(|&b| b == b':') {
                Some(colon) => {
                    let p_str = &hostport[colon + 1..];
                    if p_str.is_empty() {
                        (&hostport[..colon], scheme.default_port(), false)
                    } else {
                        let p = parse_port_strict(p_str)
                            .ok_or(HttpError::InvalidUrl("invalid port"))?;
                        (&hostport[..colon], p, true)
                    }
                }
                None => (hostport, scheme.default_port(), false),
            };
            if h.is_empty()
                || h.iter()
                    .any(|&b| matches!(b, b'/' | b'\\' | b'?' | b'@' | b'[' | b']' | b':'))
            {
                return Err(HttpError::InvalidUrl("invalid hostname characters"));
            }
            (h.to_vec(), false, p, exp)
        };

        let mut path_and_query = Vec::new();
        if tail.is_empty() {
            path_and_query.push(b'/');
        } else if tail.starts_with(b"?") {
            path_and_query.push(b'/');
            path_and_query.extend_from_slice(tail);
        } else {
            path_and_query.extend_from_slice(tail);
        }
        let path_only = match path_and_query.iter().position(|&b| b == b'?') {
            Some(q) => path_and_query[..q].to_vec(),
            None => path_and_query.clone(),
        };

        Ok(Self {
            scheme,
            userinfo,
            host,
            is_ipv6_literal,
            port,
            explicit_port,
            path_and_query,
            path_only,
        })
    }

    pub fn host_header_value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.is_ipv6_literal {
            out.push(b'[');
            out.extend_from_slice(&self.host);
            out.push(b']');
        } else {
            out.extend_from_slice(&self.host);
        }
        if self.port != self.scheme.default_port() {
            out.extend_from_slice(format!(":{}", self.port).as_bytes());
        }
        out
    }

    pub fn format_url_redacted(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(match self.scheme {
            Scheme::Http => b"http://",
            Scheme::Https => b"https://",
        });
        out.extend_from_slice(&self.host_header_value());
        out.extend_from_slice(&self.path_and_query);
        out
    }
}

fn normalize_dot_segments(path: &[u8]) -> Vec<u8> {
    // Empty segments are meaningful. Only a literal "." or ".." is special.
    let mut stack = Vec::new();
    for seg in path[1..].split(|&b| b == b'/') {
        match seg {
            b"." => (),
            b".." => { stack.pop(); }
            _ => stack.push(seg),
        }
    }
    if path.ends_with(b"/.") || path.ends_with(b"/..") {
        stack.push(&[]);
    }
    let mut out = Vec::with_capacity(path.len());
    out.push(b'/');
    out.extend_from_slice(&stack.join(&b'/'));
    out
}

pub fn resolve_redirect_url(
    base: &ParsedUrl,
    raw_location: &[u8],
) -> Result<(ParsedUrl, RedirectRelation), HttpError> {
    let mut loc = raw_location;
    while let Some(&b) = loc.first() {
        if matches!(b, b' ' | b'\t') {
            loc = &loc[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = loc.last() {
        if matches!(b, b' ' | b'\t') {
            loc = &loc[..loc.len() - 1];
        } else {
            break;
        }
    }
    if loc.is_empty() {
        return Err(HttpError::InvalidUrl("empty Location header"));
    }
    for &b in loc {
        if b <= 0x20 || b == 0x7f {
            return Err(HttpError::InvalidUrl("control or whitespace byte in Location header"));
        }
    }

    let first = loc.split(|b| matches!(*b, b'/' | b'?' | b'#')).next().unwrap_or_default();
    let mut next = if first.contains(&b':') {
        ParsedUrl::parse(loc)?
    } else if let Some(after_slashes) = loc.strip_prefix(b"//") {
        let mut full = Vec::new();
        full.extend_from_slice(match base.scheme {
            Scheme::Http => b"http://",
            Scheme::Https => b"https://",
        });
        full.extend_from_slice(after_slashes);
        ParsedUrl::parse(&full)?
    } else {
        let loc_no_frag = match loc.iter().position(|&b| b == b'#') {
            Some(p) => &loc[..p],
            None => loc,
        };
        let (raw_path, query_opt) = match loc_no_frag.iter().position(|&b| b == b'?') {
            Some(q) => (&loc_no_frag[..q], Some(&loc_no_frag[q..])),
            None => (loc_no_frag, None),
        };
        let joined_path = if raw_path.is_empty() {
            base.path_only.clone()
        } else if raw_path.starts_with(b"/") {
            normalize_dot_segments(raw_path)
        } else {
            let dir_end = base
                .path_only
                .iter()
                .rposition(|&b| b == b'/')
                .map_or(1, |p| p + 1);
            let mut combined = base.path_only[..dir_end].to_vec();
            combined.extend_from_slice(raw_path);
            normalize_dot_segments(&combined)
        };
        let mut pq = joined_path.clone();
        if let Some(q) = query_opt {
            pq.extend_from_slice(q);
        } else if raw_path.is_empty() {
            if let Some(qpos) = base.path_and_query.iter().position(|&b| b == b'?') {
                pq.extend_from_slice(&base.path_and_query[qpos..]);
            }
        }
        ParsedUrl {
            scheme: base.scheme,
            userinfo: None,
            host: base.host.clone(),
            is_ipv6_literal: base.is_ipv6_literal,
            port: base.port,
            explicit_port: base.explicit_port,
            path_and_query: pq,
            path_only: joined_path,
        }
    };

    if first.contains(&b':') || loc.starts_with(b"//") {
        let old_len = next.path_only.len();
        let mut path = normalize_dot_segments(&next.path_only);
        next.path_only = path.clone();
        path.extend_from_slice(&next.path_and_query[old_len..]);
        next.path_and_query = path;
    }

    let rel = if base.scheme == Scheme::Https && next.scheme == Scheme::Http {
        RedirectRelation::SchemeDowngrade
    } else if base.scheme == next.scheme
        && base.port == next.port
        && base.host.eq_ignore_ascii_case(&next.host)
    {
        RedirectRelation::SameOrigin
    } else {
        RedirectRelation::CrossOrigin
    };

    if next.userinfo.is_some() {
        return Err(HttpError::InvalidUrl("credentials in redirect"));
    }
    Ok((next, rel))
}

pub fn validate_method_token(method: &[u8]) -> Result<(), HttpError> {
    if method.is_empty() || !method.iter().all(|&b| is_tchar(b)) {
        return Err(HttpError::InvalidHeader("invalid HTTP method token"));
    }
    Ok(())
}

pub fn validate_header_value(val: &[u8]) -> Result<(), HttpError> {
    for &b in val {
        if b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f {
            return Err(HttpError::InvalidHeader("control or CR/LF byte in HTTP header value"));
        }
    }
    Ok(())
}

pub fn parse_and_validate_user_header(line: &[u8]) -> Result<(Vec<u8>, Vec<u8>), HttpError> {
    if line.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(HttpError::InvalidHeader("CR/LF/NUL injection in header"));
    }
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return Err(HttpError::InvalidHeader("missing ':' in HTTP header"));
    };
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
        return Err(HttpError::InvalidHeader("invalid HTTP header field name"));
    }
    let mut val = &line[colon + 1..];
    while let Some(&b) = val.first() {
        if matches!(b, b' ' | b'\t') {
            val = &val[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = val.last() {
        if matches!(b, b' ' | b'\t') {
            val = &val[..val.len() - 1];
        } else {
            break;
        }
    }
    validate_header_value(val)?;
    Ok((name.to_vec(), val.to_vec()))
}

pub fn is_sensitive_auth_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"authorization")
        || name.eq_ignore_ascii_case(b"cookie")
        || name.eq_ignore_ascii_case(b"proxy-authorization")
}

pub fn encode_basic_auth_value(user_pass: &[u8]) -> Result<Vec<u8>, HttpError> {
    if user_pass.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(HttpError::InvalidHeader("CR/LF/NUL in Basic credentials"));
    }
    let b64 = encode_raw(user_pass);
    let mut out = Vec::with_capacity(6 + b64.len());
    out.extend_from_slice(b"Basic ");
    out.extend_from_slice(&b64);
    Ok(out)
}

pub struct RequestSpec<'a> {
    pub method: &'a [u8],
    pub url: &'a ParsedUrl,
    pub user_agent: &'a [u8],
    pub referer: Option<&'a [u8]>,
    pub basic_auth: Option<&'a [u8]>,
    pub range_from: Option<u64>,
    pub extra_headers: &'a [(Vec<u8>, Vec<u8>)],
    pub body: Option<&'a [u8]>,
    pub default_content_type: Option<&'a [u8]>,
}

pub fn build_http11_request(spec: &RequestSpec<'_>) -> Result<Vec<u8>, HttpError> {
    validate_method_token(spec.method)?;
    validate_header_value(spec.user_agent)?;
    if let Some(r) = spec.referer {
        validate_header_value(r)?;
    }

    let has_user_hdr = |target: &[u8]| -> bool {
        spec.extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(target))
    };

    let mut out = Vec::with_capacity(256 + spec.body.map_or(0, |b| b.len()));
    out.extend_from_slice(spec.method);
    out.push(b' ');
    out.extend_from_slice(&spec.url.path_and_query);
    out.extend_from_slice(b" HTTP/1.1\r\n");

    if !has_user_hdr(b"host") {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(&spec.url.host_header_value());
        out.extend_from_slice(b"\r\n");
    }
    if !has_user_hdr(b"user-agent") && !spec.user_agent.is_empty() {
        out.extend_from_slice(b"User-Agent: ");
        out.extend_from_slice(spec.user_agent);
        out.extend_from_slice(b"\r\n");
    }
    if !has_user_hdr(b"accept") {
        out.extend_from_slice(b"Accept: */*\r\n");
    }
    if !has_user_hdr(b"connection") {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    if let Some(r) = spec.referer {
        if !has_user_hdr(b"referer") {
            out.extend_from_slice(b"Referer: ");
            out.extend_from_slice(r);
            out.extend_from_slice(b"\r\n");
        }
    }
    if let Some(off) = spec.range_from {
        if off > 0 && !has_user_hdr(b"range") {
            out.extend_from_slice(format!("Range: bytes={off}-\r\n").as_bytes());
        }
    }
    let auth_creds = spec.basic_auth.or(spec.url.userinfo.as_deref());
    if let Some(creds) = auth_creds {
        if !has_user_hdr(b"authorization") {
            let auth_val = encode_basic_auth_value(creds)?;
            out.extend_from_slice(b"Authorization: ");
            out.extend_from_slice(&auth_val);
            out.extend_from_slice(b"\r\n");
        }
    }
    if let Some(body) = spec.body {
        if let Some(ct) = spec.default_content_type {
            if !has_user_hdr(b"content-type") {
                validate_header_value(ct)?;
                out.extend_from_slice(b"Content-Type: ");
                out.extend_from_slice(ct);
                out.extend_from_slice(b"\r\n");
            }
        }
        if !has_user_hdr(b"content-length") {
            out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
    }
    for (k, v) in spec.extra_headers {
        if k.is_empty() || !k.iter().all(|&b| is_tchar(b)) {
            return Err(HttpError::InvalidHeader("invalid HTTP header field name"));
        }
        validate_header_value(v)?;
        out.extend_from_slice(k);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if let Some(body) = spec.body {
        out.extend_from_slice(body);
    }
    Ok(out)
}

pub trait HttpTransport {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError>;
    fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponseHead {
    pub version_minor: u8,
    pub status: u16,
    pub reason: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub raw_header_block: Vec<u8>,
}

impl HttpResponseHead {
    pub fn header_value(&self, name: &[u8]) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

struct BufferedReader<'a, T: HttpTransport> {
    transport: &'a mut T,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    wire_bytes: u64,
}

impl<'a, T: HttpTransport> BufferedReader<'a, T> {
    fn new(transport: &'a mut T) -> Self {
        Self {
            transport,
            buf: alloc::vec![0u8; 16384],
            pos: 0,
            filled: 0,
            wire_bytes: 0,
        }
    }

    fn fill(&mut self, budget: &mut ResourceBudget) -> Result<usize, HttpError> {
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos > 0 && self.filled == self.buf.len() {
            self.buf.copy_within(self.pos..self.filled, 0);
            self.filled -= self.pos;
            self.pos = 0;
        }
        if self.filled == self.buf.len() {
            self.buf.resize(self.buf.len() + 8192, 0);
        }
        let n = self.transport.read(&mut self.buf[self.filled..])?;
        if n > 0 {
            self.wire_bytes = self
                .wire_bytes
                .checked_add(n as u64)
                .ok_or(HttpError::BudgetExceeded)?;
            budget
                .record_io_and_check_ratio(n as u64, n as u64)
                .map_err(|_| HttpError::BudgetExceeded)?;
            self.filled += n;
        }
        Ok(n)
    }

    fn read_header_block(
        &mut self,
        max_bytes: usize,
        budget: &mut ResourceBudget,
    ) -> Result<Vec<u8>, HttpError> {
        let mut scan = 0;
        loop {
            let avail = &self.buf[self.pos..self.filled];
            // The parser accepts LF as well as CRLF. Stop at the first empty
            // line even if the next buffered bytes contain another delimiter.
            while scan < avail.len().min(max_bytes) {
                if avail[scan] == b'\n' && (avail[..scan].ends_with(b"\n")
                    || avail[..scan].ends_with(b"\n\r"))
                {
                    self.pos += scan + 1;
                    return Ok(avail[..=scan].to_vec());
                }
                scan += 1;
            }
            if scan == max_bytes {
                return Err(HttpError::BudgetExceeded);
            }
            if self.fill(budget)? == 0 {
                return Err(HttpError::UnexpectedEof);
            }
        }
    }

    fn read_crlf_line(
        &mut self,
        max_len: usize,
        budget: &mut ResourceBudget,
    ) -> Result<Vec<u8>, HttpError> {
        loop {
            let avail = &self.buf[self.pos..self.filled];
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                if nl > max_len {
                    return Err(HttpError::Protocol("chunk line exceeds maximum length"));
                }
                let line_slice = &avail[..nl];
                let clean = line_slice
                    .strip_suffix(b"\r")
                    .ok_or(HttpError::Protocol("missing CR before LF in chunked framing"))?
                    .to_vec();
                self.pos += nl + 1;
                return Ok(clean);
            }
            if avail.len() > max_len {
                return Err(HttpError::Protocol("chunk line exceeds maximum length"));
            }
            if self.fill(budget)? == 0 {
                return Err(HttpError::UnexpectedEof);
            }
        }
    }

    fn read_exact_to_sink<F>(
        &mut self,
        mut remaining: u64,
        total_out: &mut u64,
        budget: &mut ResourceBudget,
        sink: &mut F,
    ) -> Result<(), HttpError>
    where
        F: FnMut(&[u8]) -> Result<(), HttpError>,
    {
        while remaining > 0 {
            if self.pos < self.filled {
                let avail = (self.filled - self.pos) as u64;
                let take = avail.min(remaining) as usize;
                let next_total = total_out
                    .checked_add(take as u64)
                    .ok_or(HttpError::BudgetExceeded)?;
                if next_total > budget.max_item_bytes {
                    return Err(HttpError::BudgetExceeded);
                }
                sink(&self.buf[self.pos..self.pos + take])?;
                self.pos += take;
                *total_out = next_total;
                remaining -= take as u64;
                continue;
            }
            if self.fill(budget)? == 0 {
                return Err(HttpError::UnexpectedEof);
            }
        }
        Ok(())
    }

    fn expect_crlf(&mut self, budget: &mut ResourceBudget) -> Result<(), HttpError> {
        while self.filled - self.pos < 2 {
            if self.fill(budget)? == 0 {
                return Err(HttpError::UnexpectedEof);
            }
        }
        if &self.buf[self.pos..self.pos + 2] != b"\r\n" {
            return Err(HttpError::Protocol("missing CRLF after chunk payload"));
        }
        self.pos += 2;
        Ok(())
    }
}

fn parse_response_head(
    block: Vec<u8>,
    budget: &mut ResourceBudget,
) -> Result<HttpResponseHead, HttpError> {
    let mut lines = block.split(|&b| b == b'\n');
    let Some(first_raw) = lines.next() else {
        return Err(HttpError::Protocol("empty HTTP response"));
    };
    let status_line = first_raw.strip_suffix(b"\r").unwrap_or(first_raw);
    let Some(after_ver) = status_line.strip_prefix(b"HTTP/1.") else {
        return Err(HttpError::Protocol("unsupported HTTP response version"));
    };
    if after_ver.len() < 5 || !matches!(after_ver[0], b'0' | b'1') || after_ver[1] != b' ' {
        return Err(HttpError::Protocol("malformed HTTP status line"));
    }
    let version_minor = after_ver[0] - b'0';
    let code_bytes = &after_ver[2..5];
    if !code_bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::Protocol("non-numeric HTTP status code"));
    }
    let status = u16::from(code_bytes[0] - b'0') * 100
        + u16::from(code_bytes[1] - b'0') * 10
        + u16::from(code_bytes[2] - b'0');
    if !(100..=599).contains(&status) {
        return Err(HttpError::Protocol("HTTP status code out of range"));
    }
    let reason = if after_ver.len() > 5 {
        if after_ver[5] != b' ' {
            return Err(HttpError::Protocol("malformed HTTP status reason"));
        }
        after_ver[6..].to_vec()
    } else {
        Vec::new()
    };

    let mut headers = Vec::new();
    while let Some(raw_line) = lines.next() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            if lines.next() != Some(&[][..]) || lines.next().is_some() {
                return Err(HttpError::Protocol("invalid response header boundary"));
            }
            break;
        }
        if headers.len() >= MAX_HTTP_HEADERS || budget.record_entry().is_err() {
            return Err(HttpError::BudgetExceeded);
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(HttpError::Protocol("malformed response header line"));
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return Err(HttpError::Protocol("invalid response header name"));
        }
        let mut val = &line[colon + 1..];
        while let Some(&b) = val.first() {
            if matches!(b, b' ' | b'\t') {
                val = &val[1..];
            } else {
                break;
            }
        }
        while let Some(&b) = val.last() {
            if matches!(b, b' ' | b'\t') {
                val = &val[..val.len() - 1];
            } else {
                break;
            }
        }
        validate_header_value(val)
            .map_err(|_| HttpError::Protocol("control or CR/LF byte in response header"))?;
        headers.push((name.to_vec(), val.to_vec()));
    }

    Ok(HttpResponseHead {
        version_minor,
        status,
        reason,
        headers,
        raw_header_block: block,
    })
}

fn parse_u64_decimal_strict(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_chunk_size_line(line: &[u8]) -> Result<u64, HttpError> {
    let size_part = match line.iter().position(|&b| b == b';') {
        Some(semi) => &line[..semi],
        None => line,
    };
    let mut trimmed = size_part;
    while let Some(&b) = trimmed.last() {
        if matches!(b, b' ' | b'\t') {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    if trimmed.is_empty() {
        return Err(HttpError::Protocol("empty chunk size"));
    }
    let mut val = 0u64;
    for &b in trimmed {
        let Some(d) = hex_val(b) else {
            return Err(HttpError::Protocol("invalid hex digit in chunk size"));
        };
        val = val
            .checked_mul(16)
            .and_then(|acc| acc.checked_add(u64::from(d)))
            .ok_or(HttpError::Protocol("chunk size integer overflow"))?;
    }
    Ok(val)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    Empty,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

fn determine_body_framing(head: &HttpResponseHead, head_only: bool) -> Result<BodyFraming, HttpError> {
    let mut has_te = false;
    let mut is_chunked = false;
    let mut content_len: Option<u64> = None;

    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case(b"transfer-encoding") {
            has_te = true;
            // RFC 9112 §6.1: final transfer coding must be chunked; reject unknown codings
            let mut saw_any = false;
            for tok in v.split(|&b| b == b',') {
                let mut t = tok;
                while let Some(&b) = t.first() {
                    if matches!(b, b' ' | b'\t') {
                        t = &t[1..];
                    } else {
                        break;
                    }
                }
                while let Some(&b) = t.last() {
                    if matches!(b, b' ' | b'\t') {
                        t = &t[..t.len() - 1];
                    } else {
                        break;
                    }
                }
                if t.is_empty() {
                    continue;
                }
                saw_any = true;
                if t.eq_ignore_ascii_case(b"chunked") {
                    if is_chunked {
                        return Err(HttpError::Protocol("duplicate chunked Transfer-Encoding"));
                    }
                    is_chunked = true;
                } else {
                    return Err(HttpError::Protocol("unsupported Transfer-Encoding"));
                }
            }
            if !saw_any || !is_chunked {
                return Err(HttpError::Protocol("invalid Transfer-Encoding header"));
            }
        } else if k.eq_ignore_ascii_case(b"content-length") {
            let n = parse_u64_decimal_strict(v)
                .ok_or(HttpError::Protocol("invalid Content-Length value"))?;
            if let Some(prev) = content_len {
                if prev != n {
                    return Err(HttpError::Protocol("conflicting duplicate Content-Length headers"));
                }
            }
            content_len = Some(n);
        }
    }

    // RFC 9112 §6.3: reject messages containing BOTH Transfer-Encoding and Content-Length
    if has_te && content_len.is_some() {
        return Err(HttpError::Protocol(
            "response contains both Transfer-Encoding and Content-Length",
        ));
    }

    if head_only || head.status == 204 || head.status == 304 || (100..200).contains(&head.status) {
        return Ok(BodyFraming::Empty);
    }
    if is_chunked {
        return Ok(BodyFraming::Chunked);
    }
    if let Some(n) = content_len {
        return Ok(BodyFraming::ContentLength(n));
    }
    Ok(BodyFraming::UntilEof)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyDisposition {
    Deliver,
    Discard,
}

pub fn execute_http11_exchange<T, H, F>(
    transport: &mut T,
    request_bytes: &[u8],
    head_only: bool,
    budget: &mut ResourceBudget,
    mut on_head: H,
    mut on_body_chunk: F,
) -> Result<(HttpResponseHead, u64), HttpError>
where
    T: HttpTransport,
    H: FnMut(&HttpResponseHead) -> Result<BodyDisposition, HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    transport.write_all(request_bytes)?;
    let hdr_cap = MAX_HTTP_HEADER_BYTES.min(usize::try_from(budget.max_item_bytes).unwrap_or(usize::MAX));
    let mut reader = BufferedReader::new(transport);

    let mut interim_seen = 0usize;
    let head = loop {
        let block = reader.read_header_block(hdr_cap, budget)?;
        let parsed = parse_response_head(block, budget)?;
        if (100..200).contains(&parsed.status) && parsed.status != 101 {
            interim_seen += 1;
            if interim_seen > 4 {
                return Err(HttpError::Protocol("too many 1xx interim HTTP responses"));
            }
            continue;
        }
        break parsed;
    };

    let disp = on_head(&head)?;
    let framing = determine_body_framing(&head, head_only)?;
    let mut total_body: u64 = 0;
    let mut sink = |chunk: &[u8]| -> Result<(), HttpError> {
        if disp == BodyDisposition::Deliver {
            on_body_chunk(chunk)
        } else {
            Ok(())
        }
    };

    match framing {
        BodyFraming::Empty => {}
        BodyFraming::ContentLength(len) => {
            if len > budget.max_item_bytes {
                return Err(HttpError::BudgetExceeded);
            }
            reader.read_exact_to_sink(len, &mut total_body, budget, &mut sink)?;
        }
        BodyFraming::Chunked => {
            let mut chunk_framing_overhead: u64 = 0;
            loop {
                let sz_line = reader.read_crlf_line(MAX_CHUNK_LINE_BYTES, budget)?;
                chunk_framing_overhead =
                    chunk_framing_overhead.saturating_add(sz_line.len() as u64 + 2);
                if chunk_framing_overhead > total_body.saturating_add(16 * 1024) {
                    return Err(HttpError::Protocol(
                        "excessive HTTP chunked framing overhead",
                    ));
                }
                let chunk_sz = parse_chunk_size_line(&sz_line)?;
                if chunk_sz == 0 {
                    // Drain optional trailer fields until empty CRLF line
                    let mut trailer_bytes = 0usize;
                    loop {
                        let tline = reader.read_crlf_line(MAX_CHUNK_LINE_BYTES, budget)?;
                        if tline.is_empty() {
                            break;
                        }
                        trailer_bytes = trailer_bytes.saturating_add(tline.len() + 2);
                        if trailer_bytes > MAX_HTTP_TRAILER_BYTES {
                            return Err(HttpError::Protocol("chunked trailer section too large"));
                        }
                    }
                    break;
                }
                if total_body.checked_add(chunk_sz).is_none_or(|n| n > budget.max_item_bytes) {
                    return Err(HttpError::BudgetExceeded);
                }
                reader.read_exact_to_sink(chunk_sz, &mut total_body, budget, &mut sink)?;
                reader.expect_crlf(budget)?;
            }
        }
        BodyFraming::UntilEof => {
            loop {
                if reader.pos < reader.filled {
                    let slice = &reader.buf[reader.pos..reader.filled];
                    let next_total = total_body
                        .checked_add(slice.len() as u64)
                        .ok_or(HttpError::BudgetExceeded)?;
                    if next_total > budget.max_item_bytes {
                        return Err(HttpError::BudgetExceeded);
                    }
                    sink(slice)?;
                    total_body = next_total;
                    reader.pos = reader.filled;
                }
                if reader.fill(budget)? == 0 {
                    break;
                }
            }
        }
    }

    Ok((head, total_body))
}

/// Strictly parse an RFC 9110 §14.4 `Content-Range: bytes <start>-<end>/<complete_or_star>`
/// header value and return `<start>`, rejecting unsatisfied `bytes */...` or invalid bounds.
pub fn parse_content_range_start(val: &[u8]) -> Option<u64> {
    let mut s = val;
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t') {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if matches!(b, b' ' | b'\t') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    if s.len() < 7 || !s[..5].eq_ignore_ascii_case(b"bytes") || !matches!(s[5], b' ' | b'\t') {
        return None;
    }
    let mut rest = &s[6..];
    while let Some(&b) = rest.first() {
        if matches!(b, b' ' | b'\t') {
            rest = &rest[1..];
        } else {
            break;
        }
    }
    let slash = rest.iter().position(|&b| b == b'/')?;
    let range_spec = &rest[..slash];
    let complete_spec = &rest[slash + 1..];
    let dash = range_spec.iter().position(|&b| b == b'-')?;
    let start = parse_u64_decimal_strict(&range_spec[..dash])?;
    let end = parse_u64_decimal_strict(&range_spec[dash + 1..])?;
    if start > end {
        return None;
    }
    if complete_spec != b"*" {
        let total = parse_u64_decimal_strict(complete_spec)?;
        if end >= total {
            return None;
        }
    }
    Some(start)
}

/// Sanitize a URL path into a safe single-component local filename (no `/`, `\`, `..`, `.`,
/// empty name, leading `-`, NUL, or control bytes).
pub fn sanitize_remote_filename(
    url_path: &[u8],
    fallback: Option<&[u8]>,
) -> Result<Vec<u8>, HttpError> {
    let clean_path = match url_path.iter().position(|&b| b == b'?' || b == b'#') {
        Some(p) => &url_path[..p],
        None => url_path,
    };
    let raw_base = match clean_path.iter().rposition(|&b| b == b'/') {
        Some(idx) => &clean_path[idx + 1..],
        None => clean_path,
    };
    let candidate = if raw_base.is_empty() {
        match fallback {
            Some(fb) => fb.to_vec(),
            None => return Err(HttpError::InvalidFilename),
        }
    } else {
        let decoded = percent_decode(raw_base);
        // Reject percent-encoded directory separators or NUL/control bytes!
        if decoded
            .iter()
            .any(|&b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
        {
            return Err(HttpError::InvalidFilename);
        }
        decoded
    };
    if candidate.is_empty()
        || candidate == b"."
        || candidate == b".."
        || candidate.starts_with(b"-")
        || candidate
            .iter()
            .any(|&b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return Err(HttpError::InvalidFilename);
    }
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SliceTransport {
        rx: Vec<u8>,
        rx_pos: usize,
        tx: Vec<u8>,
        chunk_read_limit: usize,
    }

    impl HttpTransport for SliceTransport {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
            if self.rx_pos >= self.rx.len() {
                return Ok(0);
            }
            let cap = buf.len().min(self.chunk_read_limit.max(1));
            let n = cap.min(self.rx.len() - self.rx_pos);
            buf[..n].copy_from_slice(&self.rx[self.rx_pos..self.rx_pos + n]);
            self.rx_pos += n;
            Ok(n)
        }

        fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError> {
            self.tx.extend_from_slice(data);
            Ok(())
        }
    }

    #[test]
    fn first_blank_line_ends_headers() {
        for end in [b"\n\r\n".as_slice(), b"\n\n", b"\r\n\r\n", b"\r\n\n"] {
            let mut wire = b"HTTP/1.1 200 OK\nConnection: close".to_vec();
            wire.extend_from_slice(end);
            let cap = wire.len();
            let body = b"one\n\ntwo\r\n\r\nthree";
            wire.extend_from_slice(body);
            for n in 1..=wire.len() {
                let mut t = SliceTransport { rx: wire.clone(), rx_pos: 0, tx: Vec::new(), chunk_read_limit: n };
                let mut budget = ResourceBudget::new(1024, 16, 128, 1);
                let mut got = Vec::new();
                execute_http11_exchange(&mut t, b"GET / HTTP/1.1\r\n\r\n", false, &mut budget,
                    |_| Ok(BodyDisposition::Deliver), |data| { got.extend_from_slice(data); Ok(()) }).unwrap();
                assert_eq!(got, body);
            }
            let mut budget = ResourceBudget::new(1024, 16, 128, 1);
            assert!(parse_response_head(wire[..cap].to_vec(), &mut budget).is_ok());
            assert!(parse_response_head(wire, &mut budget).is_err());
        }
    }

    #[test]
    fn url_parsing_redirects_and_anti_smuggling() {
        let u = ParsedUrl::parse(b"https://cdn.kernel.org:8443/pub/linux/v6.tar.xz?mirror=1#sig").unwrap();
        assert_eq!(u.scheme, Scheme::Https);
        assert_eq!(u.host, b"cdn.kernel.org");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path_and_query, b"/pub/linux/v6.tar.xz?mirror=1");
        assert_eq!(u.host_header_value(), b"cdn.kernel.org:8443");

        let v6 = ParsedUrl::parse(b"http://[::1]:8080/health").unwrap();
        assert!(v6.is_ipv6_literal);
        assert_eq!(v6.host, b"::1");
        assert_eq!(v6.port, 8080);
        assert_eq!(v6.host_header_value(), b"[::1]:8080");

        // Reject CRLF, space, and non-http schemes
        assert!(ParsedUrl::parse(b"http://evil.com/\r\nX-Injected: 1").is_err());
        assert!(ParsedUrl::parse(b"file:///etc/passwd").is_err());
        assert!(ParsedUrl::parse(b"ftp://ftp.gnu.org/gnu").is_err());

        // Cross-origin & HTTPS->HTTP downgrade detection + userinfo stripping
        let auth_url = ParsedUrl::parse(b"https://alice:secret@api.example.com/v1/items").unwrap();
        let (same, rel_same) = resolve_redirect_url(&auth_url, b"/v2/items").unwrap();
        assert_eq!(rel_same, RedirectRelation::SameOrigin);
        assert_eq!(same.path_and_query, b"/v2/items");

        let (down, rel_down) = resolve_redirect_url(&auth_url, b"http://api.example.com/v2/items").unwrap();
        assert_eq!(rel_down, RedirectRelation::SchemeDowngrade);
        assert!(down.userinfo.is_none());

        let (cross, rel_cross) = resolve_redirect_url(&auth_url, b"https://other.example.com/x").unwrap();
        assert_eq!(rel_cross, RedirectRelation::CrossOrigin);
        assert!(cross.userinfo.is_none());

        // Header CRLF smuggling rejected
        assert!(parse_and_validate_user_header(b"X-Good: value").is_ok());
        assert!(parse_and_validate_user_header(b"X-Bad: val\r\nEvil: 1").is_err());
        assert!(parse_and_validate_user_header(b"Bad Name: val").is_err());
        assert!(validate_method_token(b"GET /evil HTTP/1.1\r\n").is_err());
    }

    #[test]
    fn http11_chunked_desync_truncation_and_budget_bounds() {
        // 1. Valid chunked transfer over 3-byte reads
        let wire = b"HTTP/1.1 100 Continue\r\n\r\n\
                     HTTP/1.1 200 OK\r\n\
                     Transfer-Encoding: chunked\r\n\r\n\
                     5;ext=1\r\nhello\r\n\
                     7\r\n, world\r\n\
                     0\r\n\
                     X-Checksum: ok\r\n\r\n";
        let mut t = SliceTransport {
            rx: wire.to_vec(),
            rx_pos: 0,
            tx: Vec::new(),
            chunk_read_limit: 3,
        };
        let mut budget = ResourceBudget::new(1024, 16, 128, 1);
        let mut body = Vec::new();
        let (head, n) = execute_http11_exchange(
            &mut t,
            b"GET / HTTP/1.1\r\n\r\n",
            false,
            &mut budget,
            |_| Ok(BodyDisposition::Deliver),
            |c| {
                body.extend_from_slice(c);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(n, 12);
        assert_eq!(body, b"hello, world");

        // 2. Reject simultaneous Transfer-Encoding + Content-Length (smuggling defense)
        let smuggle = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut ts = SliceTransport { rx: smuggle.to_vec(), rx_pos: 0, tx: Vec::new(), chunk_read_limit: 64 };
        assert!(matches!(
            execute_http11_exchange(&mut ts, b"GET / HTTP/1.1\r\n\r\n", false, &mut budget, |_| Ok(BodyDisposition::Deliver), |_| Ok(())),
            Err(HttpError::Protocol(_))
        ));

        // 3. Reject integer overflow in chunk size (`fffffffffffffffff`) and over-budget Content-Length
        let overflow_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff1\r\n";
        let mut to = SliceTransport { rx: overflow_chunk.to_vec(), rx_pos: 0, tx: Vec::new(), chunk_read_limit: 64 };
        assert!(matches!(
            execute_http11_exchange(&mut to, b"GET / HTTP/1.1\r\n\r\n", false, &mut budget, |_| Ok(BodyDisposition::Deliver), |_| Ok(())),
            Err(HttpError::Protocol(_))
        ));

        let mut small_budget = ResourceBudget::new(8, 16, 128, 1);
        let over_len = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789";
        let mut tb = SliceTransport { rx: over_len.to_vec(), rx_pos: 0, tx: Vec::new(), chunk_read_limit: 64 };
        assert_eq!(
            execute_http11_exchange(&mut tb, b"GET / HTTP/1.1\r\n\r\n", false, &mut small_budget, |_| Ok(BodyDisposition::Deliver), |_| Ok(())),
            Err(HttpError::BudgetExceeded)
        );

        // 4. Reject truncated Content-Length
        let trunc = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n1234";
        let mut tt = SliceTransport { rx: trunc.to_vec(), rx_pos: 0, tx: Vec::new(), chunk_read_limit: 64 };
        assert_eq!(
            execute_http11_exchange(&mut tt, b"GET / HTTP/1.1\r\n\r\n", false, &mut budget, |_| Ok(BodyDisposition::Deliver), |_| Ok(())),
            Err(HttpError::UnexpectedEof)
        );
    }

    #[test]
    fn remote_filename_sanitization_blocks_traversal_and_dash() {
        assert_eq!(
            sanitize_remote_filename(b"/pub/linux/linux-6.12.tar.xz?sig=1", None).unwrap(),
            b"linux-6.12.tar.xz"
        );
        assert_eq!(
            sanitize_remote_filename(b"/", Some(b"index.html")).unwrap(),
            b"index.html"
        );
        assert_eq!(sanitize_remote_filename(b"/", None), Err(HttpError::InvalidFilename));
        assert_eq!(sanitize_remote_filename(b"/..", Some(b"index.html")), Err(HttpError::InvalidFilename));
        assert_eq!(sanitize_remote_filename(b"/%2e%2e", None), Err(HttpError::InvalidFilename));
        assert_eq!(sanitize_remote_filename(b"/a%2fb", None), Err(HttpError::InvalidFilename));
        assert_eq!(sanitize_remote_filename(b"/-rf", None), Err(HttpError::InvalidFilename));

        assert_eq!(parse_content_range_start(b"bytes 6-10/11"), Some(6));
        assert_eq!(parse_content_range_start(b"bytes 0-99/*"), Some(0));
        assert_eq!(parse_content_range_start(b"bytes 10-5/11"), None);
        assert_eq!(parse_content_range_start(b"bytes 0-11/11"), None);
        assert_eq!(parse_content_range_start(b"bytes */11"), None);

        // Reject 1028x chunk-extension framing amplification
        let mut amp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..24 {
            amp.extend_from_slice(b"1;");
            amp.extend_from_slice(&[b'a'; 900]);
            amp.extend_from_slice(b"\r\nX\r\n");
        }
        amp.extend_from_slice(b"0\r\n\r\n");
        let mut ta = SliceTransport { rx: amp, rx_pos: 0, tx: Vec::new(), chunk_read_limit: 4096 };
        let mut amp_budget = ResourceBudget::new(1024 * 1024, 16, 128, 1);
        assert!(matches!(
            execute_http11_exchange(
                &mut ta,
                b"GET / HTTP/1.1\r\n\r\n",
                false,
                &mut amp_budget,
                |_| Ok(BodyDisposition::Deliver),
                |_| Ok(())
            ),
            Err(HttpError::Protocol(_))
        ));
    }
}
