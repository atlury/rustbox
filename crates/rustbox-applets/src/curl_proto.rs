// SPDX-License-Identifier: GPL-3.0-or-later

//! Protocol extensions, authentication helpers, cookie jar, URL globber,
//! `.netrc` parser, SOCKS4/5 handshake, and `--libcurl` generator for `curl`.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::base64::encode_raw as base64_encode;
use rustbox_core::digest::{append_hex_lower, md5, sha256};
use rustbox_core::dns::{IpAddr, parse_ipv4, parse_ipv6};
use rustbox_sys::Sys;

pub const CURLE_OK: i32 = 0;
pub const CURLE_UNSUPPORTED_PROTOCOL: i32 = 1;
pub const CURLE_FAILED_INIT: i32 = 2;
pub const CURLE_URL_MALFORMAT: i32 = 3;
pub const CURLE_COULDNT_CONNECT: i32 = 7;
pub const CURLE_WEIRD_SERVER_REPLY: i32 = 8;
pub const CURLE_REMOTE_ACCESS_DENIED: i32 = 9;
pub const CURLE_PARTIAL_FILE: i32 = 18;
pub const CURLE_WRITE_ERROR: i32 = 23;
pub const CURLE_UPLOAD_FAILED: i32 = 25;
pub const CURLE_READ_ERROR: i32 = 26;
pub const CURLE_OPERATION_TIMEDOUT: i32 = 28;
pub const CURLE_BAD_FUNCTION_ARGUMENT: i32 = 43;
pub const CURLE_SEND_ERROR: i32 = 55;
pub const CURLE_RECV_ERROR: i32 = 56;
pub const CURLE_FILE_COULDNT_READ_FILE: i32 = 37;
pub const CURLE_BAD_CONTENT_ENCODING: i32 = 61;
pub const CURLE_FILESIZE_EXCEEDED: i32 = 63;
pub const CURLE_USE_SSL_FAILED: i32 = 64;
pub const CURLE_LOGIN_DENIED: i32 = 67;
pub const CURLE_TFTP_PERM: i32 = 69;
pub const CURLE_REMOTE_FILE_NOT_FOUND: i32 = 78;
pub const CURLE_PROXY: i32 = 97;
pub const CURLE_QUOT_ERROR: i32 = 21;

pub trait ProtoIo {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32>;
    fn log_verbose(&mut self, msg: &[u8]);
    fn upgrade_tls(&mut self, _server_name: &[u8]) -> Result<(), i32> {
        Err(CURLE_USE_SSL_FAILED)
    }
}

pub fn trim_ascii(bytes: &[u8]) -> &[u8] {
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

pub fn ascii_lower(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b.to_ascii_lowercase()).collect()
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

fn parse_i64_ascii(s: &[u8]) -> Option<i64> {
    let s = trim_ascii(s);
    if let Some(rest) = s.strip_prefix(b"-") {
        let u = parse_i64_abs(rest)?;
        Some(-u)
    } else {
        parse_i64_abs(s)
    }
}

fn parse_i64_abs(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0i64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as i64)?;
    }
    Some(val)
}

fn hex_digits_lower(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    append_hex_lower(&mut out, bytes);
    out
}

fn percent_decode_raw(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(input[i + 1]), hex_nibble(input[i + 2])) {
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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// MIME guessing by extension for multipart uploads (-F)
// ---------------------------------------------------------------------------

pub fn guess_mime_type(filename: &[u8]) -> &'static [u8] {
    let base = filename.rsplit(|&b| b == b'/' || b == b'\\').next().unwrap_or(filename);
    let Some(dot) = base.iter().rposition(|&b| b == b'.') else {
        return b"application/octet-stream";
    };
    let ext = ascii_lower(&base[dot + 1..]);
    match ext.as_slice() {
        b"txt" => b"text/plain",
        b"html" | b"htm" => b"text/html",
        b"css" => b"text/css",
        b"csv" => b"text/csv",
        b"xml" => b"application/xml",
        b"json" => b"application/json",
        b"jpg" | b"jpeg" => b"image/jpeg",
        b"gif" => b"image/gif",
        b"png" => b"image/png",
        b"svg" => b"image/svg+xml",
        b"pdf" => b"application/pdf",
        _ => b"application/octet-stream",
    }
}

// ---------------------------------------------------------------------------
// URL Globbing ({a,b,c} and [start-stop[:step]])
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct GlobbedUrl {
    pub url: Vec<u8>,
    pub vars: Vec<(Option<Vec<u8>>, Vec<u8>)>,
}

#[derive(Clone)]
enum GlobPiece {
    Literal(Vec<u8>),
    Set(Option<Vec<u8>>, Vec<Vec<u8>>),
}

fn format_glob_error(raw: &[u8], caret_offset: usize, reason: &str) -> (i32, Vec<u8>) {
    let pos1 = caret_offset + 1;
    let url_s = alloc::string::String::from_utf8_lossy(raw);
    let pad = " ".repeat(caret_offset);
    let msg = format!("curl: (3) {reason} in position {pos1}:\n{url_s}\n{pad}^\n");
    (CURLE_URL_MALFORMAT, msg.into_bytes())
}

fn format_glob_var_error(template: &[u8], caret_offset: usize, code: i32, reason: &str) -> (i32, Vec<u8>) {
    let pos1 = caret_offset + 1;
    let tmpl_s = alloc::string::String::from_utf8_lossy(template);
    let pad = " ".repeat(caret_offset);
    let msg = format!("curl: ({code}) {reason} in position {pos1}:\n{tmpl_s}\n{pad}^\n");
    (code, msg.into_bytes())
}

pub fn expand_url_glob(raw: &[u8], globoff: bool) -> Result<Vec<GlobbedUrl>, (i32, Vec<u8>)> {
    if globoff || (!raw.contains(&b'{') && !raw.contains(&b'[')) {
        return Ok(vec![GlobbedUrl {
            url: raw.to_vec(),
            vars: Vec::new(),
        }]);
    }

    const MAX_GLOB_PATTERNS: usize = 255;
    let mut pieces: Vec<GlobPiece> = Vec::new();
    let mut pat_count = 0usize;
    let mut seen_names: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    let mut c_pos = 1usize; // curl tool_urlglob.c 1-based column counter
    let mut lit = Vec::new();
    // Skip host IPv6 brackets inside http://[::1]/...
    let scheme_end = raw.windows(3).position(|w| w == b"://").map(|p| p + 3).unwrap_or(0);
    let auth_end = raw[scheme_end..]
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .map(|p| scheme_end + p)
        .unwrap_or(raw.len());

    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            if matches!(raw[i + 1], b'{' | b'}' | b'[' | b']') {
                lit.push(raw[i + 1]);
                i += 2;
                c_pos += 2;
                continue;
            }
            lit.push(raw[i]);
            lit.push(raw[i + 1]);
            i += 2;
            c_pos += 2;
            continue;
        }
        if raw[i] == b'{' {
            if !lit.is_empty() {
                pat_count += 1;
                if pat_count > MAX_GLOB_PATTERNS {
                    let msg = format!("curl: (3) too many {{}} sets in position {c_pos}:\n");
                    let mut out = msg.into_bytes();
                    let body = format!("{}\n", alloc::string::String::from_utf8_lossy(raw));
                    out.extend_from_slice(body.as_bytes());
                    return Err((CURLE_URL_MALFORMAT, out));
                }
                pieces.push(GlobPiece::Literal(core::mem::take(&mut lit)));
            }
            c_pos += 1; // past '{'
            let mut close = None;
            let mut j = i + 1;
            let mut scan_pos = c_pos;
            while j < raw.len() {
                if raw[j] == b'\\' && j + 1 < raw.len() {
                    j += 2;
                    scan_pos += 2;
                    continue;
                }
                if raw[j] == b'}' {
                    close = Some(j);
                    break;
                }
                if raw[j] == b'{' {
                    return Err(format_glob_error(raw, j, "nested brace"));
                }
                j += 1;
                scan_pos += 1;
            }
            let Some(end) = close else {
                return Err(format_glob_error(raw, i, "unmatched brace"));
            };
            let inner = &raw[i + 1..end];
            let (var_name, set_body, body_pos_start) = if inner.starts_with(b"<") {
                if let Some(gt) = inner[1..].iter().position(|&b| b == b'>') {
                    let name = inner[1..1 + gt].to_vec();
                    let end_name_col = i + 1 + 1 + gt;
                    if seen_names.iter().any(|n| n == &name) {
                        return Err(format_glob_error(raw, end_name_col, "Duplicate glob name"));
                    }
                    seen_names.push(name.clone());
                    (Some(name), &inner[1 + gt + 1..], c_pos + 1 + gt + 1)
                } else {
                    (None, inner, c_pos)
                }
            } else {
                (None, inner, c_pos)
            };
            let _ = body_pos_start;
            let mut items = Vec::new();
            let mut cur = Vec::new();
            let mut k = 0usize;
            while k < set_body.len() {
                if set_body[k] == b'\\' && k + 1 < set_body.len() {
                    cur.push(set_body[k + 1]);
                    k += 2;
                    continue;
                }
                if set_body[k] == b',' {
                    items.push(core::mem::take(&mut cur));
                } else {
                    cur.push(set_body[k]);
                }
                k += 1;
            }
            items.push(cur);
            c_pos = scan_pos;
            pat_count += 1;
            if pat_count > MAX_GLOB_PATTERNS {
                // curl tool_msgs/glob_show_error formats with char text[512], capping line
                let prefix = format!("too many {{}} sets in position {c_pos}:\n");
                let max_url = 511usize.saturating_sub(prefix.len());
                let url_slice = &raw[..raw.len().min(max_url)];
                let msg = format!(
                    "curl: (3) {}{}\n",
                    prefix,
                    alloc::string::String::from_utf8_lossy(url_slice)
                );
                return Err((CURLE_URL_MALFORMAT, msg.into_bytes()));
            }
            pieces.push(GlobPiece::Set(var_name, items));
            i = end + 1;
            continue;
        }
        if raw[i] == b'[' {
            // Check if this is an IPv6 literal in authority or empty [] literal
            let is_v6_lit = i >= scheme_end && i < auth_end && raw[i + 1..auth_end].contains(&b':');
            if is_v6_lit {
                lit.push(raw[i]);
                i += 1;
                c_pos += 1;
                continue;
            }
            if raw.get(i + 1) == Some(&b']') {
                lit.extend_from_slice(b"[]");
                i += 2;
                c_pos += 2;
                continue;
            }
            if !lit.is_empty() {
                pat_count += 1;
                if pat_count > MAX_GLOB_PATTERNS {
                    let msg = format!("curl: (3) too many {{}} sets in position {c_pos}:\n{}\n", alloc::string::String::from_utf8_lossy(raw));
                    return Err((CURLE_URL_MALFORMAT, msg.into_bytes()));
                }
                pieces.push(GlobPiece::Literal(core::mem::take(&mut lit)));
            }
            c_pos += 1; // past '['
            let Some(rel_close) = raw[i + 1..].iter().position(|&b| b == b']') else {
                return Err(format_glob_error(raw, i, "unmatched open bracket"));
            };
            let end = i + 1 + rel_close;
            let inner = &raw[i + 1..end];
            let (var_name, range_body) = if inner.starts_with(b"<") {
                if let Some(gt) = inner[1..].iter().position(|&b| b == b'>') {
                    let name = inner[1..1 + gt].to_vec();
                    let end_name_col = i + 1 + 1 + gt;
                    if seen_names.iter().any(|n| n == &name) {
                        return Err(format_glob_error(raw, end_name_col, "Duplicate glob name"));
                    }
                    seen_names.push(name.clone());
                    (Some(name), &inner[1 + gt + 1..])
                } else {
                    (None, inner)
                }
            } else {
                (None, inner)
            };
            let items = parse_bracket_range(range_body)
                .map_err(|_| format_glob_error(raw, end + 1, "bad range"))?;
            c_pos += end - (i + 1);
            pat_count += 1;
            if pat_count > MAX_GLOB_PATTERNS {
                let msg = format!("curl: (3) too many {{}} sets in position {c_pos}:\n{}\n", alloc::string::String::from_utf8_lossy(raw));
                return Err((CURLE_URL_MALFORMAT, msg.into_bytes()));
            }
            pieces.push(GlobPiece::Set(var_name, items));
            i = end + 1;
            continue;
        }
        if raw[i] == b'}' || raw[i] == b']' {
            if !(raw[i] == b']' && i >= scheme_end && i < auth_end && raw[scheme_end..i].contains(&b'[')) {
                return Err(format_glob_error(raw, i, "unmatched close brace/bracket"));
            }
        }
        lit.push(raw[i]);
        i += 1;
        c_pos += 1;
    }
    if !lit.is_empty() {
        pat_count += 1;
        if pat_count > MAX_GLOB_PATTERNS {
            let msg = format!("curl: (3) too many {{}} sets in position {c_pos}:\n{}\n", alloc::string::String::from_utf8_lossy(raw));
            return Err((CURLE_URL_MALFORMAT, msg.into_bytes()));
        }
        pieces.push(GlobPiece::Literal(lit));
    }

    let mut acc = vec![GlobbedUrl {
        url: Vec::new(),
        vars: Vec::new(),
    }];
    for piece in pieces {
        match piece {
            GlobPiece::Literal(b) => {
                for entry in &mut acc {
                    entry.url.extend_from_slice(&b);
                }
            }
            GlobPiece::Set(var_name, choices) => {
                if acc.len().saturating_mul(choices.len()) > 65536 {
                    return Err(format_glob_error(raw, 0, "too many globs"));
                }
                let mut next = Vec::with_capacity(acc.len() * choices.len());
                for base in &acc {
                    for choice in &choices {
                        let mut g = base.clone();
                        g.url.extend_from_slice(choice);
                        g.vars.push((var_name.clone(), choice.clone()));
                        next.push(g);
                    }
                }
                acc = next;
            }
        }
    }
    Ok(acc)
}

fn parse_bracket_range(inner: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    let (range_part, step) = if let Some(colon) = inner.iter().position(|&b| b == b':') {
        let s = parse_u64_ascii(&inner[colon + 1..]).filter(|&v| v > 0).ok_or(CURLE_URL_MALFORMAT)?;
        (&inner[..colon], s as usize)
    } else {
        (inner, 1usize)
    };
    let Some(dash) = range_part.iter().position(|&b| b == b'-') else {
        return Err(CURLE_URL_MALFORMAT);
    };
    let left = &range_part[..dash];
    let right = &range_part[dash + 1..];
    if left.len() == 1 && right.len() == 1 && left[0].is_ascii_alphabetic() && right[0].is_ascii_alphabetic() {
        let a = left[0];
        let b = right[0];
        if a > b || (a.is_ascii_lowercase() != b.is_ascii_lowercase()) {
            return Err(CURLE_URL_MALFORMAT);
        }
        let mut out = Vec::new();
        let mut ch = a;
        while ch <= b {
            out.push(vec![ch]);
            match ch.checked_add(step as u8) {
                Some(n) if n > ch => ch = n,
                _ => break,
            }
        }
        return Ok(out);
    }
    let start = parse_u64_ascii(left).ok_or(CURLE_URL_MALFORMAT)?;
    let stop = parse_u64_ascii(right).ok_or(CURLE_URL_MALFORMAT)?;
    if start > stop || start >= i64::MAX as u64 || stop >= i64::MAX as u64 {
        return Err(CURLE_URL_MALFORMAT);
    }
    let width = if (left.starts_with(b"0") && left.len() > 1) || (right.starts_with(b"0") && right.len() > 1) {
        left.len().max(right.len())
    } else {
        0
    };
    let mut out = Vec::new();
    let mut v = start;
    while v <= stop {
        if width > 0 {
            out.push(format!("{v:0width$}").into_bytes());
        } else {
            out.push(format!("{v}").into_bytes());
        }
        if out.len() > 65536 {
            return Err(CURLE_URL_MALFORMAT);
        }
        v = v.saturating_add(step as u64);
    }
    Ok(out)
}

pub fn validate_glob_vars(template: &[u8], vars: &[(Option<Vec<u8>>, Vec<u8>)]) -> Result<(), (i32, Vec<u8>)> {
    if !template.contains(&b'#') {
        return Ok(());
    }
    let mut i = 0usize;
    while i < template.len() {
        if template[i] == b'#' && template.get(i + 1) == Some(&b'<') {
            if let Some(rel_gt) = template[i + 2..].iter().position(|&b| b == b'>') {
                let name = &template[i + 2..i + 2 + rel_gt];
                let caret = i + 2 + rel_gt;
                if !vars.iter().any(|(n, _)| n.as_deref() == Some(name)) {
                    return Err(format_glob_var_error(
                        template,
                        caret,
                        CURLE_BAD_FUNCTION_ARGUMENT,
                        "no glob exists with this name",
                    ));
                }
                i += 2 + rel_gt + 1;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

pub fn apply_glob_vars(template: &[u8], vars: &[(Option<Vec<u8>>, Vec<u8>)]) -> Vec<u8> {
    if vars.is_empty() || !template.contains(&b'#') {
        return template.to_vec();
    }
    let mut out = Vec::with_capacity(template.len());
    let mut i = 0usize;
    while i < template.len() {
        if template[i] == b'#' {
            if template.get(i + 1) == Some(&b'<') {
                if let Some(rel_gt) = template[i + 2..].iter().position(|&b| b == b'>') {
                    let name = &template[i + 2..i + 2 + rel_gt];
                    if let Some((_, val)) = vars.iter().find(|(n, _)| n.as_deref() == Some(name)) {
                        out.extend_from_slice(val);
                        i += 2 + rel_gt + 1;
                        continue;
                    }
                }
            }
            if i + 1 < template.len() && template[i + 1].is_ascii_digit() {
                let mut j = i + 1;
                let mut idx = 0usize;
                while j < template.len() && template[j].is_ascii_digit() {
                    idx = idx * 10 + (template[j] - b'0') as usize;
                    j += 1;
                }
                if idx >= 1 && idx <= vars.len() {
                    out.extend_from_slice(&vars[idx - 1].1);
                    i = j;
                    continue;
                }
            }
        }
        out.push(template[i]);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// RFC 6265 / Netscape Cookie Store
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CookieEntry {
    pub domain: Vec<u8>,
    pub tailmatch: bool,
    pub path: Vec<u8>,
    pub secure: bool,
    pub httponly: bool,
    pub expires: i64, // 0 = session cookie
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    pub live: bool,
    pub creation_time: u64,
}

fn is_ip_literal(host: &[u8]) -> bool {
    parse_ipv4(host).is_some() || parse_ipv6(host).is_some()
}

fn has_bad_cookie_ctrl(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
}

fn trim_cookie_blanks(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn sanitize_cookie_path(raw: &[u8]) -> Vec<u8> {
    let mut p = raw;
    if p.len() >= 2 && p[0] == b'"' && p[p.len() - 1] == b'"' {
        p = &p[1..p.len() - 1];
    }
    if p.is_empty() || !p.starts_with(b"/") {
        return b"/".to_vec();
    }
    if p.len() > 1 && p.ends_with(b"/") {
        p = &p[..p.len() - 1];
    }
    p.to_vec()
}

fn default_cookie_path(req_path: &[u8]) -> Vec<u8> {
    if !req_path.starts_with(b"/") || req_path == b"/" {
        return b"/".to_vec();
    }
    let last_slash = req_path.iter().rposition(|&b| b == b'/').unwrap_or(0);
    if last_slash == 0 {
        b"/".to_vec()
    } else {
        req_path[..last_slash].to_vec()
    }
}

fn bad_domain(dom: &[u8]) -> bool {
    if dom.eq_ignore_ascii_case(b"localhost") {
        return false;
    }
    if let Some(dot) = dom.iter().position(|&b| b == b'.') {
        return dom.len() - dot <= 1;
    }
    true
}

fn is_secure_context(is_https: bool, host: &[u8]) -> bool {
    is_https
        || host.eq_ignore_ascii_case(b"localhost")
        || host == b"127.0.0.1"
        || host == b"::1"
}

fn cap_cookie_expires(exp: i64, now_sec: i64) -> i64 {
    if now_sec > 0 {
        let cap = now_sec.saturating_add(400 * 86400);
        if exp > cap {
            return (cap.saturating_add(30) / 60) * 60;
        }
    }
    exp
}

fn cookie_domain_matches(cookie_dom: &[u8], tailmatch: bool, req_host: &[u8]) -> bool {
    let cd = ascii_lower(cookie_dom);
    let rh = ascii_lower(req_host);
    if cd.is_empty() {
        return true;
    }
    if cd == rh {
        return true;
    }
    if !tailmatch || is_ip_literal(&rh) {
        return false;
    }
    if rh.len() > cd.len() {
        let off = rh.len() - cd.len();
        return rh[off - 1] == b'.' && rh[off..] == cd[..];
    }
    false
}

fn cookie_path_matches(cookie_path: &[u8], req_path: &[u8]) -> bool {
    if cookie_path.is_empty() || cookie_path == b"/" {
        return true;
    }
    let cp = cookie_path.strip_suffix(b"/").unwrap_or(cookie_path);
    if !req_path.starts_with(cp) {
        return false;
    }
    req_path.len() == cp.len() || req_path.as_bytes_at_eq(cp.len(), b'/')
}

trait BytesAt {
    fn as_bytes_at_eq(&self, idx: usize, val: u8) -> bool;
}
impl BytesAt for [u8] {
    fn as_bytes_at_eq(&self, idx: usize, val: u8) -> bool {
        self.get(idx).copied() == Some(val)
    }
}

/// Minimal HTTP date parser (`Thu, 01 Jan 1970 00:00:00 GMT` / RFC 850 / asctime) -> Unix secs.
pub fn parse_http_date_secs(raw: &[u8]) -> Option<i64> {
    let s = trim_ascii(raw);
    let toks: Vec<&[u8]> = s
        .split(|&b| b == b' ' || b == b'\t' || b == b',' || b == b'-')
        .filter(|p| !p.is_empty())
        .collect();
    // Expect day mon year hh:mm:ss
    let mut day: Option<i64> = None;
    let mut mon: Option<i64> = None;
    let mut year: Option<i64> = None;
    let mut time_hms: Option<(i64, i64, i64)> = None;
    let mut tz_off_secs: i64 = 0;
    for tok in toks {
        if tok.contains(&b':') {
            let hms: Vec<&[u8]> = tok.split(|&b| b == b':').collect();
            if hms.len() == 3 {
                if let (Some(h), Some(m), Some(sec)) = (
                    parse_i64_abs(hms[0]),
                    parse_i64_abs(hms[1]),
                    parse_i64_abs(hms[2]),
                ) {
                    if (0..=23).contains(&h) && (0..=59).contains(&m) && (0..=60).contains(&sec) {
                        time_hms = Some((h, m, sec));
                    }
                }
            }
            continue;
        }
        if (tok.starts_with(b"+") || tok.starts_with(b"-"))
            && tok.len() == 5
            && tok[1..].iter().all(|b| b.is_ascii_digit())
        {
            if let Some(hhmm) = parse_i64_abs(&tok[1..]) {
                let th = hhmm / 100;
                let tm = hhmm % 100;
                if th <= 23 && tm <= 59 {
                    let secs = (th * 3600) + (tm * 60);
                    tz_off_secs = if tok[0] == b'-' { secs } else { -secs };
                }
            }
            continue;
        }
        if let Some(m_idx) = month_name_index(tok) {
            mon = Some(m_idx);
            continue;
        }
        if let Some(num) = parse_i64_abs(tok) {
            if day.is_none() && (1..=31).contains(&num) && tok.len() <= 2 {
                day = Some(num);
            } else if year.is_none() && (num >= 1583 || (tok.len() == 2 && num >= 70) || (tok.len() == 2 && num < 70 && time_hms.is_some())) {
                year = Some(if tok.len() == 2 {
                    if num >= 70 { 1900 + num } else { 2000 + num }
                } else {
                    num
                });
            }
        }
    }
    let (y, m, d) = (year?, mon?, day?);
    let (hh, mm, ss) = time_hms.unwrap_or((0, 0, 0));
    if y < 1583 {
        return None;
    }
    // Howard Hinnant civil-from-days inverse
    let adj_y = y - if m <= 2 { 1 } else { 0 };
    let era = adj_y.div_euclid(400);
    let yoe = adj_y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hh * 3600 + mm * 60 + ss + tz_off_secs)
}

fn month_name_index(tok: &[u8]) -> Option<i64> {
    let low = ascii_lower(tok);
    match low.as_slice() {
        b"jan" | b"january" => Some(1),
        b"feb" | b"february" => Some(2),
        b"mar" | b"march" => Some(3),
        b"apr" | b"april" => Some(4),
        b"may" => Some(5),
        b"jun" | b"june" => Some(6),
        b"jul" | b"july" => Some(7),
        b"aug" | b"august" => Some(8),
        b"sep" | b"september" => Some(9),
        b"oct" | b"october" => Some(10),
        b"nov" | b"november" => Some(11),
        b"dec" | b"december" => Some(12),
        _ => None,
    }
}

#[derive(Clone, Debug, Default)]
pub struct CookieStore {
    pub active: bool,
    pub inline_chunks: Vec<Vec<u8>>,
    pub entries: Vec<CookieEntry>,
    pub next_ct: u64,
}

impl CookieStore {
    pub fn add_inline(&mut self, raw: &[u8]) {
        self.active = true;
        if !raw.is_empty() {
            self.inline_chunks.push(raw.to_vec());
        }
    }

    pub fn load_file(
        &mut self,
        data: &[u8],
        default_host: &[u8],
        default_path: &[u8],
        junk_session: bool,
        now_sec: i64,
    ) {
        self.active = true;
        for raw_line in data.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line.is_empty() {
                continue;
            }
            if let Some(sc_pos) = find_set_cookie_prefix(line) {
                let val = trim_ascii(&line[sc_pos..]);
                self.ingest_cookie_internal(val, default_host, default_path, true, now_sec, false);
                continue;
            }
            let (httponly, clean) = if let Some(rest) = line.strip_prefix(b"#HttpOnly_") {
                (true, rest)
            } else if line.starts_with(b"#") {
                continue;
            } else {
                (false, line)
            };
            let cols: Vec<&[u8]> = clean.split(|&b| b == b'\t').collect();
            if cols.len() == 6 || cols.len() >= 7 {
                let exp = parse_i64_ascii(cols[4]).unwrap_or(0);
                if junk_session && exp == 0 {
                    continue;
                }
                if exp > 0 && now_sec > 0 && exp <= now_sec {
                    continue;
                }
                let name = cols[5];
                let value = if cols.len() >= 7 { cols[6] } else { b"" };
                if name.is_empty() || has_bad_cookie_ctrl(name) || has_bad_cookie_ctrl(value) {
                    continue;
                }
                let secure_flag = cols[3].eq_ignore_ascii_case(b"TRUE");
                if (name.starts_with(b"__Secure-") || name.starts_with(b"__Host-")) && !secure_flag {
                    continue;
                }
                let dom = cols[0].strip_prefix(b".").unwrap_or(cols[0]);
                let entry = CookieEntry {
                    domain: dom.to_vec(),
                    tailmatch: cols[1].eq_ignore_ascii_case(b"TRUE"),
                    path: sanitize_cookie_path(cols[2]),
                    secure: secure_flag,
                    httponly,
                    expires: exp,
                    name: name.to_vec(),
                    value: value.to_vec(),
                    live: false,
                    creation_time: 0,
                };
                self.insert_or_replace(entry, now_sec);
            }
        }
    }

    pub fn ingest_set_cookie(
        &mut self,
        raw_val: &[u8],
        req_host: &[u8],
        req_path: &[u8],
        is_https: bool,
        now_sec: i64,
    ) {
        self.ingest_cookie_internal(raw_val, req_host, req_path, is_https, now_sec, true);
    }

    fn ingest_cookie_internal(
        &mut self,
        raw_val: &[u8],
        req_host: &[u8],
        req_path: &[u8],
        is_https: bool,
        now_sec: i64,
        live: bool,
    ) {
        if !self.active || raw_val.len() > 5000 {
            return;
        }
        let mut parts = raw_val.split(|&b| b == b';');
        let Some(first) = parts.next() else {
            return;
        };
        let Some(eq) = first.iter().position(|&b| b == b'=') else {
            return;
        };
        let name = trim_cookie_blanks(&first[..eq]);
        let value = trim_cookie_blanks(&first[eq + 1..]);
        if name.is_empty()
            || name.len() + value.len() > 4096
            || has_bad_cookie_ctrl(name)
            || has_bad_cookie_ctrl(value)
        {
            return;
        }
        let secure_ctx = if live {
            is_secure_context(is_https, req_host)
        } else {
            true
        };
        if (name.starts_with(b"__Secure-") || name.starts_with(b"__Host-")) && !secure_ctx {
            return;
        }

        let mut domain = req_host.to_vec();
        let mut tailmatch = false;
        let mut domain_invalid = false;
        let mut path = default_cookie_path(req_path);
        let mut secure = false;
        let mut httponly = false;
        let mut expires: i64 = 0;

        for attr in parts {
            let a = trim_ascii(attr);
            if a.is_empty() {
                continue;
            }
            let (ak, av, has_eq) = if let Some(aeq) = a.iter().position(|&b| b == b'=') {
                (ascii_lower(trim_ascii(&a[..aeq])), trim_ascii(&a[aeq + 1..]), true)
            } else {
                (ascii_lower(a), b"".as_slice(), false)
            };
            if has_bad_cookie_ctrl(&ak) || has_bad_cookie_ctrl(av) {
                return;
            }
            match ak.as_slice() {
                b"secure" => {
                    if !secure_ctx {
                        return;
                    }
                    secure = true;
                }
                b"httponly" => {
                    httponly = true;
                }
                b"domain" if has_eq => {
                    if av.is_empty() {
                        continue;
                    }
                    domain_invalid = false;
                    let dom = av.strip_prefix(b".").unwrap_or(av);
                    if !req_host.is_empty() && bad_domain(dom) {
                        domain_invalid = true;
                    } else if req_host.is_empty() {
                        domain = dom.to_vec();
                        tailmatch = av.starts_with(b".") || !is_ip_literal(dom);
                    } else if is_ip_literal(req_host) {
                        if dom.eq_ignore_ascii_case(req_host) {
                            domain = req_host.to_vec();
                            tailmatch = false;
                        } else {
                            domain_invalid = true;
                        }
                    } else if cookie_domain_matches(dom, true, req_host) {
                        domain = dom.to_vec();
                        tailmatch = true;
                    } else {
                        domain_invalid = true;
                    }
                }
                b"path" if has_eq => {
                    path = sanitize_cookie_path(av);
                }
                b"max-age" if has_eq => {
                    if !av.is_empty() {
                        let ma_s = av.strip_prefix(b"\"").unwrap_or(av);
                        let ma_s = ma_s.strip_suffix(b"\"").unwrap_or(ma_s);
                        if let Some(ma) = parse_i64_ascii(ma_s) {
                            if ma <= 0 {
                                expires = 1;
                            } else if now_sec > 0 {
                                expires = cap_cookie_expires(now_sec.saturating_add(ma), now_sec);
                            }
                        } else {
                            expires = 1;
                        }
                    }
                }
                b"expires" if has_eq => {
                    if expires == 0 && !av.is_empty() && av.len() < 80 {
                        if let Some(exp) = parse_http_date_secs(av) {
                            if exp <= 1 {
                                expires = 1;
                            } else {
                                expires = if live {
                                    cap_cookie_expires(exp, now_sec)
                                } else {
                                    exp
                                };
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if domain_invalid {
            return;
        }
        if name.starts_with(b"__Host-") && (!secure || tailmatch || path != b"/") {
            return;
        }
        let entry = CookieEntry {
            domain,
            tailmatch,
            path,
            secure,
            httponly,
            expires,
            name: name.to_vec(),
            value: value.to_vec(),
            live,
            creation_time: 0,
        };
        self.insert_or_replace(entry, now_sec);
    }

    fn insert_or_replace(&mut self, mut entry: CookieEntry, now_sec: i64) {
        let is_expired = entry.expires > 0 && now_sec > 0 && entry.expires <= now_sec;
        if let Some(pos) = self.entries.iter().position(|e| {
            e.name == entry.name
                && e.domain.eq_ignore_ascii_case(&entry.domain)
                && e.tailmatch == entry.tailmatch
                && e.path == entry.path
        }) {
            if !entry.live && self.entries[pos].live {
                return;
            }
            let kept_ct = self.entries[pos].creation_time;
            self.entries.remove(pos);
            if !is_expired && entry.expires != 1 {
                entry.creation_time = kept_ct;
                self.entries.push(entry);
            }
        } else if !is_expired && entry.expires != 1 {
            self.next_ct += 1;
            entry.creation_time = self.next_ct;
            self.entries.push(entry);
        }
    }

    pub fn build_cookie_header(
        &self,
        req_host: &[u8],
        req_path: &[u8],
        is_https: bool,
        now_sec: i64,
    ) -> Option<Vec<u8>> {
        let sec_ctx = is_secure_context(is_https, req_host);
        const MAX_COOKIE_HEADER_LEN: usize = 8190;
        const MAX_COOKIE_SEND_AMOUNT: usize = 150;
        let mut matched: Vec<&CookieEntry> = Vec::new();
        for e in &self.entries {
            if e.secure && !sec_ctx {
                continue;
            }
            if e.expires > 0 && now_sec > 0 && e.expires <= now_sec {
                continue;
            }
            if !cookie_domain_matches(&e.domain, e.tailmatch, req_host) {
                continue;
            }
            if !cookie_path_matches(&e.path, req_path) {
                continue;
            }
            matched.push(e);
            if matched.len() >= MAX_COOKIE_SEND_AMOUNT {
                break;
            }
        }
        matched.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| b.domain.len().cmp(&a.domain.len()))
                .then_with(|| b.name.len().cmp(&a.name.len()))
                .then_with(|| b.creation_time.cmp(&a.creation_time))
        });

        let mut out = Vec::new();
        let mut count = 0usize;
        for e in matched {
            if count >= MAX_COOKIE_SEND_AMOUNT {
                break;
            }
            let sep_len = if out.is_empty() { 0 } else { 2 };
            let add_len = sep_len + e.name.len() + 1 + e.value.len();
            if b"Cookie: ".len() + out.len() + add_len > MAX_COOKIE_HEADER_LEN {
                if out.is_empty() {
                    // Single cookie > header budget still omitted or capped per curl
                    break;
                }
                break;
            }
            if !out.is_empty() {
                out.extend_from_slice(b"; ");
            }
            out.extend_from_slice(&e.name);
            out.push(b'=');
            out.extend_from_slice(&e.value);
            count += 1;
        }

        for chunk in &self.inline_chunks {
            if count >= MAX_COOKIE_SEND_AMOUNT {
                break;
            }
            let sep_len = if out.is_empty() { 0 } else { 2 };
            if b"Cookie: ".len() + out.len() + sep_len + chunk.len() > MAX_COOKIE_HEADER_LEN {
                break;
            }
            if !out.is_empty() {
                out.extend_from_slice(b"; ");
            }
            out.extend_from_slice(chunk);
            count += 1;
        }

        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    pub fn serialize_netscape(&self) -> Vec<u8> {
        let mut out = b"# Netscape HTTP Cookie File\n# https://curl.se/docs/http-cookies.html\n# This file was generated by libcurl! Edit at your own risk.\n\n".to_vec();
        let mut sorted: Vec<&CookieEntry> = self.entries.iter().collect();
        sorted.sort_by(|a, b| b.creation_time.cmp(&a.creation_time));
        for e in sorted {
            if e.httponly {
                out.extend_from_slice(b"#HttpOnly_");
            }
            if e.tailmatch && !e.domain.starts_with(b".") {
                out.push(b'.');
            }
            out.extend_from_slice(&e.domain);
            out.push(b'\t');
            out.extend_from_slice(if e.tailmatch { b"TRUE" } else { b"FALSE" });
            out.push(b'\t');
            out.extend_from_slice(&e.path);
            out.push(b'\t');
            out.extend_from_slice(if e.secure { b"TRUE" } else { b"FALSE" });
            out.push(b'\t');
            out.extend_from_slice(format!("{}", e.expires).as_bytes());
            out.push(b'\t');
            out.extend_from_slice(&e.name);
            out.push(b'\t');
            out.extend_from_slice(&e.value);
            out.push(b'\n');
        }
        out
    }
}

fn find_set_cookie_prefix(line: &[u8]) -> Option<usize> {
    let trimmed = line;
    let colon = trimmed.iter().position(|&b| b == b':')?;
    if trim_ascii(&trimmed[..colon]).eq_ignore_ascii_case(b"set-cookie") {
        Some(colon + 1)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// .netrc Parser
// ---------------------------------------------------------------------------

fn lex_netrc_tokens(data: &[u8]) -> Result<Vec<(Vec<u8>, bool)>, i32> {
    // Emulate C fgets/filebuf string termination at first embedded NUL byte (curl lib/netrc.c)
    let clean_buf = match data.iter().position(|&b| b == 0) {
        Some(pos) => &data[..pos],
        None => data,
    };
    let mut toks = Vec::new();
    let mut i = 0usize;
    let mut in_macdef = false;
    let mut at_line_start = true;
    while i < clean_buf.len() {
        let b = clean_buf[i];
        if in_macdef {
            if b == b'\n' {
                i += 1;
                if i < clean_buf.len() && clean_buf[i] == b'\r' {
                    i += 1;
                }
                if i < clean_buf.len() && clean_buf[i] == b'\n' {
                    in_macdef = false;
                    at_line_start = true;
                    i += 1;
                }
            } else {
                i += 1;
            }
            continue;
        }
        if matches!(b, b' ' | b'\t') {
            i += 1;
            continue;
        }
        if matches!(b, b'\r' | b'\n') {
            at_line_start = true;
            i += 1;
            continue;
        }
        if b == b'#' && at_line_start {
            while i < clean_buf.len() && clean_buf[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let is_line_start = at_line_start;
        at_line_start = false;
        let val = if b == b'"' {
            i += 1;
            let mut v = Vec::new();
            while i < clean_buf.len() && clean_buf[i] != b'"' {
                if clean_buf[i] == b'\\' && i + 1 < clean_buf.len() {
                    let ch = match clean_buf[i + 1] {
                        b'r' => b'\r',
                        b'n' => b'\n',
                        b't' => b'\t',
                        other => other,
                    };
                    v.push(ch);
                    i += 2;
                } else {
                    v.push(clean_buf[i]);
                    i += 1;
                }
            }
            if i >= clean_buf.len() {
                return Err(CURLE_READ_ERROR);
            }
            i += 1;
            v
        } else {
            let mut v = Vec::new();
            while i < clean_buf.len() && !matches!(clean_buf[i], b' ' | b'\t' | b'\r' | b'\n') {
                v.push(clean_buf[i]);
                i += 1;
            }
            v
        };
        if val == b"macdef" {
            in_macdef = true;
        }
        toks.push((val, is_line_start));
    }
    Ok(toks)
}

pub fn load_netrc_credentials(
    sys: &dyn Sys,
    netrc_file: Option<&[u8]>,
    host: &[u8],
    requested_user: Option<&[u8]>,
    require_netrc: bool,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, i32> {
    let data = if let Some(path) = netrc_file {
        match sys.read_file(path) {
            Ok(d) => d,
            Err(_) => {
                return Err(if require_netrc {
                    CURLE_FAILED_INIT
                } else {
                    CURLE_READ_ERROR
                });
            }
        }
    } else if let Some(env_p) = sys.env_var(b"NETRC").filter(|v| !v.is_empty()) {
        match sys.read_file(&env_p) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        }
    } else if let Some(ch) = sys.env_var(b"CURL_HOME").filter(|v| !v.is_empty()) {
        let mut p = ch;
        p.extend_from_slice(b"/.netrc");
        match sys.read_file(&p) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        }
    } else if let Some(h) = sys.env_var(b"HOME").filter(|v| !v.is_empty()) {
        let mut p = h;
        p.extend_from_slice(b"/.netrc");
        match sys.read_file(&p) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        }
    } else {
        return Ok(None);
    };

    let toks = lex_netrc_tokens(&data)?;
    let mut idx = 0usize;
    let req_u = requested_user.filter(|u| !u.is_empty());
    let match_creds = |u: Option<Vec<u8>>, p: Option<Vec<u8>>| -> Option<(Vec<u8>, Vec<u8>)> {
        if let Some(user) = u {
            if req_u.map(|ru| ru == user.as_slice()).unwrap_or(true) {
                if let Some(pass) = p {
                    return Some((user, pass));
                } else if req_u.is_none() {
                    return Some((user, Vec::new()));
                }
            }
        } else if let Some(pass) = p {
            return Some((req_u.unwrap_or(b"").to_vec(), pass));
        }
        None
    };
    while idx < toks.len() {
        let kw = &toks[idx].0;
        if kw.eq_ignore_ascii_case(b"machine") && idx + 1 < toks.len() {
            let mhost = &toks[idx + 1].0;
            idx += 2;
            let (u, p, next) = parse_netrc_record(&toks, idx);
            idx = next;
            if mhost.eq_ignore_ascii_case(host) {
                if let Some(pair) = match_creds(u, p) {
                    return Ok(Some(pair));
                }
            }
        } else if kw.eq_ignore_ascii_case(b"default") {
            idx += 1;
            let (u, p, next) = parse_netrc_record(&toks, idx);
            idx = next;
            if let Some(pair) = match_creds(u, p) {
                return Ok(Some(pair));
            }
        } else {
            idx += 1;
        }
    }
    Ok(None)
}

fn parse_netrc_record(toks: &[(Vec<u8>, bool)], mut idx: usize) -> (Option<Vec<u8>>, Option<Vec<u8>>, usize) {
    let mut login = None;
    let mut password = None;
    while idx < toks.len() {
        let kw = toks[idx].0.as_slice();
        if kw == b"machine" || kw == b"default" {
            break;
        }
        if kw == b"login" && idx + 1 < toks.len() {
            login = Some(toks[idx + 1].0.clone());
            idx += 2;
        } else if kw == b"password" && idx + 1 < toks.len() {
            password = Some(toks[idx + 1].0.clone());
            idx += 2;
        } else if kw == b"account" && idx + 1 < toks.len() {
            idx += 2;
        } else if kw == b"macdef" {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    (login, password, idx)
}

// ---------------------------------------------------------------------------
// HTTP Digest Authentication (RFC 2617 / RFC 7616)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct DigestChallenge {
    pub realm: Vec<u8>,
    pub nonce: Vec<u8>,
    pub qop: Option<Vec<u8>>,
    pub opaque: Option<Vec<u8>>,
    pub algorithm: Vec<u8>,
    pub userhash: bool,
}

pub fn parse_digest_challenge(hdr_val: &[u8]) -> Option<DigestChallenge> {
    let s = trim_ascii(hdr_val);
    let mut pos = 0usize;
    // Find "Digest " prefix or attribute start
    let rest = if s.len() >= 7 && s[..6].eq_ignore_ascii_case(b"digest") && s[6].is_ascii_whitespace() {
        trim_ascii(&s[7..])
    } else {
        return None;
    };
    let mut ch = DigestChallenge {
        algorithm: b"MD5".to_vec(),
        ..Default::default()
    };
    while pos < rest.len() {
        while pos < rest.len() && matches!(rest[pos], b' ' | b'\t' | b',') {
            pos += 1;
        }
        if pos >= rest.len() {
            break;
        }
        let Some(eq_rel) = rest[pos..].iter().position(|&b| b == b'=') else {
            break;
        };
        let key = ascii_lower(trim_ascii(&rest[pos..pos + eq_rel]));
        pos += eq_rel + 1;
        while pos < rest.len() && matches!(rest[pos], b' ' | b'\t') {
            pos += 1;
        }
        let val = if pos < rest.len() && rest[pos] == b'"' {
            pos += 1;
            let mut v = Vec::new();
            while pos < rest.len() && rest[pos] != b'"' {
                if rest[pos] == b'\\' && pos + 1 < rest.len() {
                    v.push(rest[pos + 1]);
                    pos += 2;
                } else {
                    v.push(rest[pos]);
                    pos += 1;
                }
            }
            if pos < rest.len() {
                pos += 1;
            }
            v
        } else {
            let start = pos;
            while pos < rest.len() && rest[pos] != b',' {
                pos += 1;
            }
            trim_ascii(&rest[start..pos]).to_vec()
        };
        match key.as_slice() {
            b"realm" => ch.realm = val,
            b"nonce" => ch.nonce = val,
            b"qop" => ch.qop = Some(val),
            b"opaque" => ch.opaque = Some(val),
            b"algorithm" => ch.algorithm = val,
            b"userhash" => ch.userhash = val.eq_ignore_ascii_case(b"true"),
            _ => {}
        }
    }
    if ch.nonce.is_empty() {
        None
    } else {
        Some(ch)
    }
}

fn digest_hash_hex(alg: &[u8], data: &[u8]) -> Vec<u8> {
    if alg.eq_ignore_ascii_case(b"SHA-256") || alg.eq_ignore_ascii_case(b"SHA-256-sess") {
        hex_digits_lower(&sha256(data))
    } else {
        hex_digits_lower(&md5(data))
    }
}

pub fn build_digest_header(
    ch: &DigestChallenge,
    method: &[u8],
    uri: &[u8],
    user: &[u8],
    pass: &[u8],
    nc: u32,
    cnonce: &[u8],
) -> Vec<u8> {
    let mut a1 = Vec::new();
    a1.extend_from_slice(user);
    a1.push(b':');
    a1.extend_from_slice(&ch.realm);
    a1.push(b':');
    a1.extend_from_slice(pass);
    let mut ha1 = digest_hash_hex(&ch.algorithm, &a1);
    if ch.algorithm.eq_ignore_ascii_case(b"MD5-sess") || ch.algorithm.eq_ignore_ascii_case(b"SHA-256-sess") {
        let mut s = ha1;
        s.push(b':');
        s.extend_from_slice(&ch.nonce);
        s.push(b':');
        s.extend_from_slice(cnonce);
        ha1 = digest_hash_hex(&ch.algorithm, &s);
    }

    let mut a2 = Vec::new();
    a2.extend_from_slice(method);
    a2.push(b':');
    a2.extend_from_slice(uri);
    let ha2 = digest_hash_hex(&ch.algorithm, &a2);

    let use_qop_auth = ch
        .qop
        .as_ref()
        .map(|q| {
            q.split(|&b| b == b',').any(|p| trim_ascii(p).eq_ignore_ascii_case(b"auth"))
        })
        .unwrap_or(false);

    let nc_str = format!("{nc:08x}").into_bytes();
    let mut kd = Vec::new();
    kd.extend_from_slice(&ha1);
    kd.push(b':');
    kd.extend_from_slice(&ch.nonce);
    if use_qop_auth {
        kd.push(b':');
        kd.extend_from_slice(&nc_str);
        kd.push(b':');
        kd.extend_from_slice(cnonce);
        kd.extend_from_slice(b":auth");
    }
    kd.push(b':');
    kd.extend_from_slice(&ha2);
    let resp = digest_hash_hex(&ch.algorithm, &kd);

    let out_user = if ch.userhash {
        let mut uh = Vec::new();
        uh.extend_from_slice(user);
        uh.push(b':');
        uh.extend_from_slice(&ch.realm);
        digest_hash_hex(&ch.algorithm, &uh)
    } else {
        user.to_vec()
    };

    let mut out = b"Digest username=\"".to_vec();
    out.extend_from_slice(&out_user);
    out.extend_from_slice(b"\", realm=\"");
    out.extend_from_slice(&ch.realm);
    out.extend_from_slice(b"\", nonce=\"");
    out.extend_from_slice(&ch.nonce);
    out.extend_from_slice(b"\", uri=\"");
    out.extend_from_slice(uri);
    out.extend_from_slice(b"\", response=\"");
    out.extend_from_slice(&resp);
    out.push(b'"');
    if !ch.algorithm.eq_ignore_ascii_case(b"MD5") {
        out.extend_from_slice(b", algorithm=");
        out.extend_from_slice(&ch.algorithm);
    }
    if let Some(op) = &ch.opaque {
        out.extend_from_slice(b", opaque=\"");
        out.extend_from_slice(op);
        out.push(b'"');
    }
    if use_qop_auth {
        out.extend_from_slice(b", qop=auth, nc=");
        out.extend_from_slice(&nc_str);
        out.extend_from_slice(b", cnonce=\"");
        out.extend_from_slice(cnonce);
        out.push(b'"');
    }
    out
}

// ---------------------------------------------------------------------------
// SOCKS4 / SOCKS4a / SOCKS5 Client Tunnel Handshake
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocksKind {
    Socks4,
    Socks4a,
    Socks5,
    Socks5Hostname,
}

fn read_exact_sock(io: &mut dyn ProtoIo, buf: &mut [u8]) -> Result<(), i32> {
    let mut got = 0usize;
    while got < buf.len() {
        match io.read(&mut buf[got..]) {
            Ok(0) => return Err(CURLE_RECV_ERROR),
            Ok(n) => got += n,
            Err(11) | Err(110) => return Err(CURLE_OPERATION_TIMEDOUT),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    }
    Ok(())
}

pub fn socks_handshake(
    io: &mut dyn ProtoIo,
    kind: SocksKind,
    target_host: &[u8],
    target_port: u16,
    target_ip: Option<IpAddr>,
    user: Option<&[u8]>,
    pass: Option<&[u8]>,
) -> Result<(), i32> {
    match kind {
        SocksKind::Socks4 | SocksKind::Socks4a => {
            let mut pkt = Vec::with_capacity(64);
            pkt.push(4);
            pkt.push(1); // CONNECT
            pkt.extend_from_slice(&target_port.to_be_bytes());
            let use_remote_dns = match (kind, target_ip) {
                (SocksKind::Socks4, Some(IpAddr::V4(ip))) => {
                    pkt.extend_from_slice(&ip);
                    false
                }
                (SocksKind::Socks4a, _) => {
                    if let Some(v4) = parse_ipv4(target_host) {
                        pkt.extend_from_slice(&v4);
                        false
                    } else {
                        pkt.extend_from_slice(&[0, 0, 0, 1]);
                        true
                    }
                }
                (SocksKind::Socks4, _) => return Err(CURLE_PROXY),
                _ => unreachable!(),
            };
            if let Some(u) = user {
                pkt.extend_from_slice(u);
            }
            pkt.push(0);
            if use_remote_dns {
                pkt.extend_from_slice(target_host);
                pkt.push(0);
            }
            io.write_all(&pkt).map_err(|_| CURLE_SEND_ERROR)?;
            let mut rep = [0u8; 8];
            read_exact_sock(io, &mut rep).map_err(|_| CURLE_PROXY)?;
            if rep[1] != 90 {
                return Err(CURLE_PROXY);
            }
            Ok(())
        }
        SocksKind::Socks5 | SocksKind::Socks5Hostname => {
            if let Some(u) = user {
                if u.len() > 255 {
                    return Err(CURLE_PROXY);
                }
            }
            if let Some(p) = pass {
                if p.len() > 255 {
                    return Err(CURLE_PROXY);
                }
            }
            if matches!(kind, SocksKind::Socks5Hostname) && target_host.len() > 255 {
                return Err(CURLE_PROXY);
            }
            let mut greet = Vec::with_capacity(4);
            greet.push(5);
            if user.is_some() {
                greet.push(2);
                greet.push(0); // NO AUTH
                greet.push(2); // USER/PASS
            } else {
                greet.push(1);
                greet.push(0);
            }
            io.write_all(&greet).map_err(|_| CURLE_SEND_ERROR)?;
            let mut mrep = [0u8; 2];
            read_exact_sock(io, &mut mrep).map_err(|_| CURLE_PROXY)?;
            if mrep[0] != 5 || mrep[1] == 0xff {
                return Err(CURLE_PROXY);
            }
            if mrep[1] == 2 {
                let u = user.unwrap_or(b"");
                let p = pass.unwrap_or(b"");
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(1);
                auth.push(u.len().min(255) as u8);
                auth.extend_from_slice(&u[..u.len().min(255)]);
                auth.push(p.len().min(255) as u8);
                auth.extend_from_slice(&p[..p.len().min(255)]);
                io.write_all(&auth).map_err(|_| CURLE_SEND_ERROR)?;
                let mut arep = [0u8; 2];
                read_exact_sock(io, &mut arep).map_err(|_| CURLE_PROXY)?;
                if arep[1] != 0 {
                    return Err(CURLE_LOGIN_DENIED);
                }
            } else if mrep[1] != 0 {
                return Err(CURLE_PROXY);
            }

            let mut creq = Vec::with_capacity(16 + target_host.len());
            creq.push(5);
            creq.push(1); // CONNECT
            creq.push(0);
            if matches!(kind, SocksKind::Socks5Hostname) {
                if let Some(v4) = parse_ipv4(target_host) {
                    creq.push(1);
                    creq.extend_from_slice(&v4);
                } else if let Some(v6) = parse_ipv6(target_host) {
                    creq.push(4);
                    creq.extend_from_slice(&v6);
                } else {
                    creq.push(3); // DOMAINNAME
                    let hl = target_host.len().min(255);
                    creq.push(hl as u8);
                    creq.extend_from_slice(&target_host[..hl]);
                }
            } else {
                match target_ip {
                    Some(IpAddr::V4(v4)) => {
                        creq.push(1);
                        creq.extend_from_slice(&v4);
                    }
                    Some(IpAddr::V6(v6)) => {
                        creq.push(4);
                        creq.extend_from_slice(&v6);
                    }
                    None => {
                        creq.push(3);
                        let hl = target_host.len().min(255);
                        creq.push(hl as u8);
                        creq.extend_from_slice(&target_host[..hl]);
                    }
                }
            }
            creq.extend_from_slice(&target_port.to_be_bytes());
            io.write_all(&creq).map_err(|_| CURLE_SEND_ERROR)?;

            let mut hdr = [0u8; 4];
            read_exact_sock(io, &mut hdr).map_err(|_| CURLE_PROXY)?;
            if hdr[0] != 5 || hdr[1] != 0 {
                return Err(CURLE_PROXY);
            }
            let addr_len = match hdr[3] {
                1 => 4,
                4 => 16,
                3 => {
                    let mut lb = [0u8; 1];
                    read_exact_sock(io, &mut lb).map_err(|_| CURLE_PROXY)?;
                    lb[0] as usize
                }
                _ => return Err(CURLE_PROXY),
            };
            let mut drain = vec![0u8; addr_len + 2];
            read_exact_sock(io, &mut drain)?;
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// IPFS / IPNS Gateway Rewrite
// ---------------------------------------------------------------------------

pub fn rewrite_ipfs_url(
    sys: &dyn Sys,
    scheme: &[u8],
    rest: &[u8],
    explicit_gw: Option<&[u8]>,
) -> Result<Vec<u8>, i32> {
    let gw_raw = explicit_gw
        .map(|s| s.to_vec())
        .or_else(|| sys.env_var(b"IPFS_GATEWAY").filter(|v| !v.is_empty()))
        .or_else(|| {
            let dir = sys
                .env_var(b"IPFS_PATH")
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    let mut h = sys.env_var(b"HOME")?;
                    h.extend_from_slice(b"/.ipfs");
                    Some(h)
                })?;
            let mut p = dir;
            if !p.ends_with(b"/") {
                p.push(b'/');
            }
            p.extend_from_slice(b"gateway");
            let data = sys.read_file(&p).ok()?;
            let first = data.split(|&b| b == b'\n').next().unwrap_or(b"");
            let t = trim_ascii(first);
            if t.is_empty() { None } else { Some(t.to_vec()) }
        })
        .ok_or(CURLE_FILE_COULDNT_READ_FILE)?;

    let bad_gw_err = if explicit_gw.is_some() {
        CURLE_BAD_FUNCTION_ARGUMENT
    } else {
        CURLE_URL_MALFORMAT
    };
    let gw = trim_ascii(&gw_raw);
    let gw = gw.strip_suffix(b"/").unwrap_or(gw);
    let Some(spos) = gw.windows(3).position(|w| w == b"://") else {
        return Err(bad_gw_err);
    };
    let gw_scheme = &gw[..spos];
    if !gw_scheme.eq_ignore_ascii_case(b"http") && !gw_scheme.eq_ignore_ascii_case(b"https") {
        return Err(bad_gw_err);
    }
    let after = &gw[spos + 3..];
    let auth_end = after.iter().position(|&b| b == b'/').unwrap_or(after.len());
    let auth = &after[..auth_end];
    if auth.is_empty()
        || auth
            .iter()
            .any(|&b| b <= 0x20 || b == b',' || b == b'?' || b == b'#')
    {
        return Err(bad_gw_err);
    }
    if gw.iter().any(|&b| b == b'?' || b == b'#') {
        return Err(CURLE_URL_MALFORMAT);
    }
    let clean_rest = rest.strip_prefix(b"/").unwrap_or(rest);
    let mut norm_rest = Vec::with_capacity(clean_rest.len());
    let mut ri = 0usize;
    while ri < clean_rest.len() {
        if clean_rest[ri] == b'%'
            && ri + 2 < clean_rest.len()
            && clean_rest[ri + 1].is_ascii_hexdigit()
            && clean_rest[ri + 2].is_ascii_hexdigit()
        {
            norm_rest.push(b'%');
            norm_rest.push(clean_rest[ri + 1].to_ascii_uppercase());
            norm_rest.push(clean_rest[ri + 2].to_ascii_uppercase());
            ri += 3;
        } else {
            norm_rest.push(clean_rest[ri]);
            ri += 1;
        }
    }
    let mut out = gw.to_vec();
    out.push(b'/');
    out.extend_from_slice(scheme);
    out.push(b'/');
    out.extend_from_slice(&norm_rest);
    Ok(out)
}

// ---------------------------------------------------------------------------
// DICT / GOPHER / TELNET / MQTT / POP3 / SMTP / IMAP / RTSP / WS Clients
// ---------------------------------------------------------------------------

fn read_line_crlf(io: &mut dyn ProtoIo, buf: &mut Vec<u8>) -> Result<Vec<u8>, i32> {
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let line = buf[..nl].strip_suffix(b"\r").unwrap_or(&buf[..nl]).to_vec();
            buf.drain(..=nl);
            io.log_verbose(&[b"< ".as_slice(), &line, b"\n"].concat());
            return Ok(line);
        }
        match io.read(&mut tmp) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(CURLE_RECV_ERROR);
                }
                let line = core::mem::take(buf);
                return Ok(line);
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(11) | Err(110) => return Err(CURLE_OPERATION_TIMEDOUT),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    }
}

fn send_line_crlf(io: &mut dyn ProtoIo, cmd: &[u8]) -> Result<(), i32> {
    io.log_verbose(&[b"> ".as_slice(), cmd, b"\n"].concat());
    let mut line = Vec::with_capacity(cmd.len() + 2);
    line.extend_from_slice(cmd);
    line.extend_from_slice(b"\r\n");
    io.write_all(&line).map_err(|_| CURLE_SEND_ERROR)
}

fn read_dot_stuffed_body(io: &mut dyn ProtoIo, buf: &mut Vec<u8>) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let line_full = buf[..=nl].to_vec();
            let line_no_nl = buf[..nl].strip_suffix(b"\r").unwrap_or(&buf[..nl]);
            if line_no_nl == b"." {
                buf.drain(..=nl);
                return Ok(out);
            }
            let emitted = line_full.strip_prefix(b".").unwrap_or(&line_full);
            out.extend_from_slice(emitted);
            buf.drain(..=nl);
        }
        match io.read(&mut tmp) {
            Ok(0) => return Err(CURLE_PARTIAL_FILE),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(11) | Err(110) => return Err(CURLE_OPERATION_TIMEDOUT),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    }
}

fn quote_imap_arg(arg: &[u8]) -> Vec<u8> {
    if !arg.is_empty()
        && !arg
            .iter()
            .any(|&b| matches!(b, b' ' | b'"' | b'\\' | b'(' | b')' | b'{' | b'%' | b'*') || b < 0x20)
    {
        return arg.to_vec();
    }
    let mut out = vec![b'"'];
    for &b in arg {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
    out
}

fn replace_byte_to_space(bytes: &[u8], target: u8) -> Vec<u8> {
    bytes
        .iter()
        .map(|&b| if b == target { b' ' } else { b })
        .collect()
}

pub fn run_dict(io: &mut dyn ProtoIo, raw_path: &[u8]) -> Result<Vec<u8>, i32> {
    let mut buf = Vec::new();
    let greet = read_line_crlf(io, &mut buf)?;
    if !greet.starts_with(b"220") {
        return Err(CURLE_WEIRD_SERVER_REPLY);
    }
    let path = percent_decode_raw(raw_path.strip_prefix(b"/").unwrap_or(raw_path));
    let cmd = if let Some(word) = path.strip_prefix(b"d:") {
        let mut c = b"DEFINE * ".to_vec();
        c.extend_from_slice(&replace_byte_to_space(word, b':'));
        c
    } else if let Some(word) = path.strip_prefix(b"m:") {
        let mut c = b"MATCH * . ".to_vec();
        c.extend_from_slice(&replace_byte_to_space(word, b':'));
        c
    } else if path.is_empty() {
        b"SHOW DB".to_vec()
    } else {
        replace_byte_to_space(&path, b':')
    };

    let mut pkt = b"CLIENT curl/8.23.0\r\n".to_vec();
    pkt.extend_from_slice(&cmd);
    pkt.extend_from_slice(b"\r\nQUIT\r\n");
    io.write_all(&pkt).map_err(|_| CURLE_SEND_ERROR)?;

    let mut out = Vec::new();
    let mut saw_status = false;
    loop {
        let l = match read_line_crlf(io, &mut buf) {
            Ok(l) => l,
            Err(CURLE_RECV_ERROR) if saw_status => break,
            Err(e) => return Err(e),
        };
        saw_status = true;
        out.extend_from_slice(&l);
        out.extend_from_slice(b"\r\n");
        if l.starts_with(b"250") || l.starts_with(b"5") || l.starts_with(b"4") {
            if !l.starts_with(b"250 ok") {
                break;
            }
        }
        if l.starts_with(b"151") || l.starts_with(b"110") || l.starts_with(b"111") || l.starts_with(b"152") {
            let body = read_dot_stuffed_body(io, &mut buf)?;
            out.extend_from_slice(&body);
        }
    }
    Ok(out)
}

pub fn run_gopher(io: &mut dyn ProtoIo, raw_path: &[u8], query: Option<&[u8]>) -> Result<Vec<u8>, i32> {
    let mut sel = if raw_path.is_empty() || raw_path == b"/" {
        Vec::new()
    } else {
        let stripped = raw_path.strip_prefix(b"/").unwrap_or(raw_path);
        if stripped.len() >= 2 && stripped[1] == b'/' {
            percent_decode_raw(&stripped[1..])
        } else if stripped.len() == 1 && stripped[0].is_ascii_alphanumeric() {
            Vec::new()
        } else {
            percent_decode_raw(stripped)
        }
    };
    if let Some(q) = query {
        sel.push(b'\t');
        sel.extend_from_slice(&percent_decode_raw(q));
    }
    if sel.iter().any(|&b| b == b'\r' || b == b'\n') {
        return Err(CURLE_URL_MALFORMAT);
    }
    sel.extend_from_slice(b"\r\n");
    io.write_all(&sel).map_err(|_| CURLE_SEND_ERROR)?;

    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match io.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(11) | Err(110) => return Err(CURLE_OPERATION_TIMEDOUT),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    }
    Ok(out)
}

pub fn run_telnet(
    io: &mut dyn ProtoIo,
    stdin_data: Option<&[u8]>,
    _telnet_options: &[Vec<u8>],
    max_filesize: Option<u64>,
) -> Result<(Vec<u8>, Option<i32>), i32> {
    const IAC: u8 = 255;
    const DONT: u8 = 254;
    const DO: u8 = 253;
    const WONT: u8 = 252;
    const WILL: u8 = 251;
    const SB: u8 = 250;
    const SE: u8 = 240;

    if let Some(data) = stdin_data {
        io.write_all(data).map_err(|_| CURLE_SEND_ERROR)?;
    }

    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut out = Vec::new();
    let mut reply_buf = Vec::new();

    loop {
        match io.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                let mut i = 0usize;
                reply_buf.clear();
                while i < raw.len() {
                    if raw[i] != IAC {
                        if let Some(limit) = max_filesize {
                            if (out.len() as u64) >= limit {
                                return Ok((out, Some(63)));
                            }
                        }
                        out.push(raw[i]);
                        i += 1;
                        continue;
                    }
                    if i + 1 >= raw.len() {
                        break;
                    }
                    let cmd = raw[i + 1];
                    match cmd {
                        IAC => {
                            if let Some(limit) = max_filesize {
                                if (out.len() as u64) >= limit {
                                    return Ok((out, Some(63)));
                                }
                            }
                            out.push(IAC);
                            i += 2;
                        }
                        DO | DONT | WILL | WONT => {
                            if i + 2 >= raw.len() {
                                break;
                            }
                            let opt = raw[i + 2];
                            match cmd {
                                DO => reply_buf.extend_from_slice(&[IAC, WONT, opt]),
                                WILL => reply_buf.extend_from_slice(&[IAC, DONT, opt]),
                                _ => {}
                            }
                            i += 3;
                        }
                        SB => {
                            let Some(rel_se) = raw[i + 2..].windows(2).position(|w| w == [IAC, SE]) else {
                                break;
                            };
                            i += 2 + rel_se + 2;
                        }
                        _ => i += 2,
                    }
                }
                raw.drain(..i);
                if !reply_buf.is_empty() {
                    let _ = io.write_all(&reply_buf);
                }
            }
            Err(11) | Err(110) => return Err(CURLE_OPERATION_TIMEDOUT),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    }
    Ok((out, None))
}

fn mqtt_encode_rem_len(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut digit = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            digit |= 0x80;
        }
        out.push(digit);
        if len == 0 {
            break;
        }
    }
}

pub fn run_mqtt(
    io: &mut dyn ProtoIo,
    raw_path: &[u8],
    user_pass: Option<(&[u8], &[u8])>,
    pub_payload: Option<&[u8]>,
    max_filesize: Option<u64>,
) -> Result<Vec<u8>, i32> {
    if let Some((u, p)) = user_pass {
        if u.len() > 65535 || p.len() > 65535 {
            return Err(CURLE_WEIRD_SERVER_REPLY);
        }
    }
    let topic = percent_decode_raw(raw_path.strip_prefix(b"/").unwrap_or(raw_path));
    // MQTT 3.1.1 CONNECT with 12-byte curl* client id
    let client_id = b"curl00000001";
    let mut vh_pl = Vec::new();
    vh_pl.extend_from_slice(&4u16.to_be_bytes());
    vh_pl.extend_from_slice(b"MQTT");
    vh_pl.push(4); // level 4 = 3.1.1
    let mut flags = 0x02u8; // clean session
    if user_pass.is_some() {
        flags |= 0xc0;
    }
    vh_pl.push(flags);
    vh_pl.extend_from_slice(&60u16.to_be_bytes()); // keepalive
    vh_pl.extend_from_slice(&(client_id.len() as u16).to_be_bytes());
    vh_pl.extend_from_slice(client_id);
    if let Some((u, p)) = user_pass {
        vh_pl.extend_from_slice(&(u.len() as u16).to_be_bytes());
        vh_pl.extend_from_slice(u);
        vh_pl.extend_from_slice(&(p.len() as u16).to_be_bytes());
        vh_pl.extend_from_slice(p);
    }
    let mut conn = vec![0x10];
    mqtt_encode_rem_len(vh_pl.len(), &mut conn);
    conn.extend_from_slice(&vh_pl);
    io.write_all(&conn).map_err(|_| CURLE_SEND_ERROR)?;

    let mut connack = [0u8; 4];
    read_exact_sock(io, &mut connack)?;
    if connack[0] != 0x20 || connack[1] != 2 || connack[3] != 0 {
        return Err(CURLE_WEIRD_SERVER_REPLY);
    }

    if topic.is_empty() || topic.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(CURLE_URL_MALFORMAT);
    }

    if let Some(msg) = pub_payload {
        if topic.len() > 65535 {
            return Err(CURLE_URL_MALFORMAT);
        }
        let mut pbody = Vec::new();
        pbody.extend_from_slice(&(topic.len() as u16).to_be_bytes());
        pbody.extend_from_slice(&topic);
        pbody.extend_from_slice(msg);
        let mut pkt = vec![0x30];
        mqtt_encode_rem_len(pbody.len(), &mut pkt);
        pkt.extend_from_slice(&pbody);
        io.write_all(&pkt).map_err(|_| CURLE_SEND_ERROR)?;
        let _ = io.write_all(&[0xe0, 0x00]); // DISCONNECT
        return Ok(Vec::new());
    }

    let mut sub_body = Vec::new();
    sub_body.extend_from_slice(&1u16.to_be_bytes());
    sub_body.extend_from_slice(&(topic.len() as u16).to_be_bytes());
    sub_body.extend_from_slice(&topic);
    sub_body.push(0); // QoS 0
    let mut pkt = vec![0x82];
    mqtt_encode_rem_len(sub_body.len(), &mut pkt);
    pkt.extend_from_slice(&sub_body);
    io.write_all(&pkt).map_err(|_| CURLE_SEND_ERROR)?;

    let mut collected = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut rx = Vec::new();
    let mut got_publish = false;
    loop {
        while rx.len() >= 2 {
            let ptype = rx[0] >> 4;
            let mut mult = 1usize;
            let mut rem_len = 0usize;
            let mut idx = 1usize;
            let mut done_len = false;
            while idx < rx.len() && idx <= 4 {
                let b = rx[idx];
                rem_len = rem_len.saturating_add(((b & 0x7f) as usize).saturating_mul(mult));
                idx += 1;
                if (b & 0x80) == 0 {
                    done_len = true;
                    break;
                }
                if idx > 4 {
                    return Err(CURLE_WEIRD_SERVER_REPLY);
                }
                mult *= 128;
            }
            if !done_len || rx.len() < idx + rem_len {
                break;
            }
            if ptype == 3u8 {
                if let Some(lim) = max_filesize {
                    if rem_len as u64 > lim {
                        return Err(CURLE_FILESIZE_EXCEEDED);
                    }
                }
                let pkt_body = &rx[idx..idx + rem_len];
                if pkt_body.len() >= 2 {
                    let tlen = u16::from_be_bytes([pkt_body[0], pkt_body[1]]) as usize;
                    if 2 + tlen <= pkt_body.len() {
                        let off = 2 + tlen + if (rx[0] & 0x06) != 0 { 2 } else { 0 };
                        let add_len = (2 + tlen) + pkt_body.len().saturating_sub(off);
                        if let Some(lim) = max_filesize {
                            if (collected.len() + add_len) as u64 > lim {
                                return Err(CURLE_FILESIZE_EXCEEDED);
                            }
                        }
                        collected.extend_from_slice(&pkt_body[..2 + tlen]);
                        if off <= pkt_body.len() {
                            collected.extend_from_slice(&pkt_body[off..]);
                        }
                        got_publish = true;
                    }
                }
            } else if ptype == 14u8 {
                if rem_len != 0 {
                    return Err(CURLE_WEIRD_SERVER_REPLY);
                }
                rx.drain(..idx + rem_len);
                return Ok(collected);
            }
            rx.drain(..idx + rem_len);
        }
        match io.read(&mut tmp) {
            Ok(0) => {
                if !rx.is_empty() {
                    return Err(CURLE_PARTIAL_FILE);
                }
                break;
            }
            Ok(n) => rx.extend_from_slice(&tmp[..n]),
            Err(_) => {
                if got_publish {
                    break;
                }
                return Err(CURLE_RECV_ERROR);
            }
        }
    }
    if !got_publish {
        let _ = io.write_all(&[0xe0, 0x00]);
    }
    Ok(collected)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SaslMech {
    Plain,
    Login,
    CramMd5,
    Xoauth2,
    OauthBearer,
    External,
}

fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = md5(key);
        k_block[..16].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let ihash = md5(&inner);
    let mut outer = Vec::with_capacity(64 + 16);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ihash);
    md5(&outer)
}

fn decode_base64_raw(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut val = 0u32;
    let mut bits = -8i32;
    for &b in trim_ascii(input) {
        if b == b'=' {
            break;
        }
        let d = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        val = (val << 6) | (d as u32);
        bits += 6;
        if bits >= 0 {
            out.push(((val >> bits) & 0xff) as u8);
            bits -= 8;
        }
    }
    out
}

pub fn validate_sasl_login_options(login_options: Option<&[u8]>) -> Result<(), i32> {
    let Some(opts) = login_options else {
        return Ok(());
    };
    if opts.is_empty() {
        return Err(CURLE_URL_MALFORMAT);
    }
    for part in opts.split(|&b| b == b';') {
        if part.is_empty() {
            continue;
        }
        if let Some(val) = part.strip_prefix(b"AUTH=").or_else(|| {
            if part.len() >= 5 && part[..5].eq_ignore_ascii_case(b"auth=") {
                Some(&part[5..])
            } else {
                None
            }
        }) {
            let trimmed = trim_ascii(val);
            let clean = trimmed.strip_prefix(b"+").unwrap_or(trimmed);
            let low = ascii_lower(clean);
            let ok = matches!(
                low.as_slice(),
                b"*" | b"plain" | b"login" | b"cram-md5" | b"xoauth2" | b"oauthbearer" | b"external"
            );
            if !ok {
                return Err(CURLE_URL_MALFORMAT);
            }
        }
    }
    Ok(())
}

fn select_sasl_mech(
    caps: &[Vec<u8>],
    login_options: Option<&[u8]>,
    has_oauth2: bool,
) -> Option<SaslMech> {
    let has = |m: &[u8]| caps.iter().any(|c| c.eq_ignore_ascii_case(m));
    if let Some(opts) = login_options {
        for part in opts.split(|&b| b == b';') {
            if let Some(val) = part.strip_prefix(b"AUTH=").or_else(|| {
                if part.len() >= 5 && part[..5].eq_ignore_ascii_case(b"auth=") {
                    Some(&part[5..])
                } else {
                    None
                }
            }) {
                let trimmed = trim_ascii(val);
                let force_plus = trimmed.starts_with(b"+");
                let clean = trimmed.strip_prefix(b"+").unwrap_or(trimmed);
                let low = ascii_lower(clean);
                if low == b"*" {
                    break;
                }
                if force_plus && low == b"login" {
                    // AUTH=+LOGIN: use cleartext LOGIN command when SASL AUTH=LOGIN is absent
                    if has(b"LOGIN") {
                        return Some(SaslMech::Login);
                    }
                    return None;
                }
                let matched = match low.as_slice() {
                    b"plain" => Some(SaslMech::Plain),
                    b"login" => Some(SaslMech::Login),
                    b"cram-md5" => Some(SaslMech::CramMd5),
                    b"xoauth2" => Some(SaslMech::Xoauth2),
                    b"oauthbearer" => Some(SaslMech::OauthBearer),
                    b"external" => Some(SaslMech::External),
                    _ => return None,
                };
                if let Some(m) = matched {
                    if caps.is_empty() || force_plus || has(sasl_mech_name(m)) {
                        return Some(m);
                    }
                    return None;
                }
            }
        }
    }
    if has_oauth2 {
        if has(b"OAUTHBEARER") {
            return Some(SaslMech::OauthBearer);
        }
        if has(b"XOAUTH2") {
            return Some(SaslMech::Xoauth2);
        }
        return Some(SaslMech::OauthBearer);
    }
    if has(b"CRAM-MD5") {
        Some(SaslMech::CramMd5)
    } else if has(b"EXTERNAL") {
        Some(SaslMech::External)
    } else if has(b"PLAIN") {
        Some(SaslMech::Plain)
    } else if has(b"LOGIN") {
        Some(SaslMech::Login)
    } else if has(b"OAUTHBEARER") {
        Some(SaslMech::OauthBearer)
    } else if has(b"XOAUTH2") {
        Some(SaslMech::Xoauth2)
    } else {
        None
    }
}

fn login_options_permits_cleartext_login(login_options: Option<&[u8]>) -> bool {
    let Some(opts) = login_options else {
        return true;
    };
    for part in opts.split(|&b| b == b';') {
        if let Some(val) = part.strip_prefix(b"AUTH=").or_else(|| {
            if part.len() >= 5 && part[..5].eq_ignore_ascii_case(b"auth=") {
                Some(&part[5..])
            } else {
                None
            }
        }) {
            let trimmed = trim_ascii(val);
            let low = ascii_lower(trimmed);
            if low == b"*" || low == b"+login" || low == b"login" {
                return true;
            }
            return false;
        }
    }
    true
}

fn sasl_mech_name(m: SaslMech) -> &'static [u8] {
    match m {
        SaslMech::Plain => b"PLAIN",
        SaslMech::Login => b"LOGIN",
        SaslMech::CramMd5 => b"CRAM-MD5",
        SaslMech::Xoauth2 => b"XOAUTH2",
        SaslMech::OauthBearer => b"OAUTHBEARER",
        SaslMech::External => b"EXTERNAL",
    }
}

fn sasl_initial_payload(
    mech: SaslMech,
    user: &[u8],
    pass: &[u8],
    authzid: Option<&[u8]>,
    host: &[u8],
    port: u16,
    oauth_tok: Option<&[u8]>,
    initial_resp: bool,
) -> Option<Vec<u8>> {
    match mech {
        SaslMech::Plain => {
            let zid = authzid.unwrap_or(b"");
            let mut plain = Vec::with_capacity(zid.len() + user.len() + pass.len() + 2);
            plain.extend_from_slice(zid);
            plain.push(0);
            plain.extend_from_slice(user);
            plain.push(0);
            plain.extend_from_slice(pass);
            Some(base64_encode(&plain))
        }
        SaslMech::External => {
            let id = authzid.filter(|a| !a.is_empty()).unwrap_or(user);
            if id.is_empty() {
                Some(if initial_resp { b"=".to_vec() } else { Vec::new() })
            } else {
                Some(base64_encode(id))
            }
        }
        SaslMech::Xoauth2 => {
            let tok = oauth_tok.unwrap_or(pass);
            let mut x = Vec::new();
            x.extend_from_slice(b"user=");
            x.extend_from_slice(user);
            x.extend_from_slice(b"\x01auth=Bearer ");
            x.extend_from_slice(tok);
            x.extend_from_slice(b"\x01\x01");
            Some(base64_encode(&x))
        }
        SaslMech::OauthBearer => {
            let tok = oauth_tok.unwrap_or(pass);
            let mut x = Vec::new();
            x.extend_from_slice(b"n,a=");
            x.extend_from_slice(user);
            x.extend_from_slice(b",\x01host=");
            x.extend_from_slice(host);
            x.extend_from_slice(b"\x01port=");
            x.extend_from_slice(format!("{port}").as_bytes());
            x.extend_from_slice(b"\x01auth=Bearer ");
            x.extend_from_slice(tok);
            x.extend_from_slice(b"\x01\x01");
            Some(base64_encode(&x))
        }
        SaslMech::Login | SaslMech::CramMd5 => None,
    }
}

pub fn run_pop3(
    io: &mut dyn ProtoIo,
    raw_path: &[u8],
    host: &[u8],
    port: u16,
    is_tls: bool,
    ssl_try: bool,
    ssl_reqd: bool,
    user_pass: Option<(&[u8], &[u8])>,
    custom_req: Option<&[u8]>,
    list_only: bool,
    login_options: Option<&[u8]>,
    authzid: Option<&[u8]>,
    oauth2_bearer: Option<&[u8]>,
    sasl_ir: bool,
) -> Result<Vec<u8>, i32> {
    let mut buf = Vec::new();
    let greet = loop {
        let line = read_line_crlf(io, &mut buf)?;
        if line.starts_with(b"+OK") || line.starts_with(b"-ERR") {
            break line;
        }
    };
    if !greet.starts_with(b"+OK") {
        return Err(CURLE_WEIRD_SERVER_REPLY);
    }
    send_line_crlf(io, b"CAPA")?;
    let capa_resp = read_line_crlf(io, &mut buf)?;
    let mut sasl_caps: Vec<Vec<u8>> = Vec::new();
    let mut has_stls = false;
    if capa_resp.starts_with(b"+OK") {
        let capa_body = read_dot_stuffed_body(io, &mut buf)?;
        for line in capa_body.split(|&b| b == b'\n') {
            let l = trim_ascii(line.strip_suffix(b"\r").unwrap_or(line));
            let mut toks = l.split(|&b| b == b' ' || b == b'\t').filter(|t| !t.is_empty());
            if let Some(first) = toks.next() {
                if first.eq_ignore_ascii_case(b"SASL") {
                    for t in toks {
                        sasl_caps.push(t.to_vec());
                    }
                } else if first.eq_ignore_ascii_case(b"STLS") {
                    has_stls = true;
                }
            }
        }
    }
    if !is_tls && (ssl_try || ssl_reqd) {
        if has_stls {
            send_line_crlf(io, b"STLS")?;
            let stls_resp = read_line_crlf(io, &mut buf)?;
            if !buf.is_empty() {
                return Err(CURLE_WEIRD_SERVER_REPLY);
            }
            if stls_resp.starts_with(b"+OK") {
                io.upgrade_tls(host)?;
                // RFC 2595 §4: discard pre-STLS capabilities and re-query CAPA over TLS.
                sasl_caps.clear();
                send_line_crlf(io, b"CAPA")?;
                let capa_resp2 = read_line_crlf(io, &mut buf)?;
                if capa_resp2.starts_with(b"+OK") {
                    let capa_body2 = read_dot_stuffed_body(io, &mut buf)?;
                    for line in capa_body2.split(|&b| b == b'\n') {
                        let l = trim_ascii(line.strip_suffix(b"\r").unwrap_or(line));
                        let mut toks = l.split(|&b| b == b' ' || b == b'\t').filter(|t| !t.is_empty());
                        if let Some(first) = toks.next() {
                            if first.eq_ignore_ascii_case(b"SASL") {
                                for t in toks {
                                    sasl_caps.push(t.to_vec());
                                }
                            }
                        }
                    }
                }
            } else if ssl_reqd {
                return Err(CURLE_USE_SSL_FAILED);
            }
        } else if ssl_reqd {
            return Err(CURLE_USE_SSL_FAILED);
        }
    }

    if let Some((user, pass)) = user_pass {
        if let Some(mech) = select_sasl_mech(&sasl_caps, login_options, oauth2_bearer.is_some()) {
            let ir = if sasl_ir {
                if mech == SaslMech::Login {
                    Some(base64_encode(user))
                } else {
                    sasl_initial_payload(mech, user, pass, authzid, host, port, oauth2_bearer, true)
                }
            } else {
                None
            };
            let mut acmd = b"AUTH ".to_vec();
            acmd.extend_from_slice(sasl_mech_name(mech));
            if let Some(ref p) = ir {
                acmd.push(b' ');
                acmd.extend_from_slice(p);
            }
            send_line_crlf(io, &acmd)?;
            let mut step = if ir.is_some() && mech == SaslMech::Login { 1usize } else { 0usize };
            let mut sent_oauth = ir.is_some()
                && matches!(mech, SaslMech::OauthBearer | SaslMech::Xoauth2);
            loop {
                let r = read_line_crlf(io, &mut buf)?;
                if r.starts_with(b"+OK") {
                    break;
                }
                if r.starts_with(b"-ERR") {
                    return Err(CURLE_LOGIN_DENIED);
                }
                if r.starts_with(b"+ ") || r == b"+" {
                    let ch = if r.len() > 2 { &r[2..] } else { b"" };
                    let reply = match mech {
                        SaslMech::Login => {
                            let s = if step == 0 { user } else { pass };
                            step += 1;
                            base64_encode(s)
                        }
                        SaslMech::CramMd5 => {
                            let raw_chal = decode_base64_raw(ch);
                            let digest = hmac_md5(pass, &raw_chal);
                            let mut combined = user.to_vec();
                            combined.push(b' ');
                            combined.extend_from_slice(&hex_digits_lower(&digest));
                            base64_encode(&combined)
                        }
                        SaslMech::OauthBearer | SaslMech::Xoauth2 => {
                            if sent_oauth {
                                b"AQ==".to_vec()
                            } else {
                                sent_oauth = true;
                                sasl_initial_payload(
                                    mech,
                                    user,
                                    pass,
                                    authzid,
                                    host,
                                    port,
                                    oauth2_bearer,
                                    false,
                                )
                                .unwrap_or_default()
                            }
                        }
                        _ => sasl_initial_payload(
                            mech,
                            user,
                            pass,
                            authzid,
                            host,
                            port,
                            oauth2_bearer,
                            false,
                        )
                        .unwrap_or_default(),
                    };
                    send_line_crlf(io, &reply)?;
                } else {
                    return Err(CURLE_LOGIN_DENIED);
                }
            }
        } else {
            send_line_crlf(io, &[b"USER ", user].concat())?;
            let ur = read_line_crlf(io, &mut buf)?;
            if !ur.starts_with(b"+OK") {
                return Err(CURLE_LOGIN_DENIED);
            }
            send_line_crlf(io, &[b"PASS ", pass].concat())?;
            let pr = read_line_crlf(io, &mut buf)?;
            if !pr.starts_with(b"+OK") {
                return Err(CURLE_LOGIN_DENIED);
            }
        }
    }

    let dec_path = percent_decode_raw(raw_path.strip_prefix(b"/").unwrap_or(raw_path));
    if dec_path.iter().any(|&b| b == b'\r' || b == b'\n') {
        return Err(CURLE_URL_MALFORMAT);
    }
    if let Some(req) = custom_req {
        if req.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(CURLE_URL_MALFORMAT);
        }
    }
    let id = trim_ascii(&dec_path);
    let cmd = if let Some(req) = custom_req {
        if id.is_empty() || req.contains(&b' ') {
            req.to_vec()
        } else {
            [req, b" ", id].concat()
        }
    } else if id.is_empty() {
        b"LIST".to_vec()
    } else if list_only {
        [b"LIST ", id].concat()
    } else {
        [b"RETR ", id].concat()
    };

    send_line_crlf(io, &cmd)?;
    let resp = read_line_crlf(io, &mut buf)?;
    if !resp.starts_with(b"+OK") {
        let _ = send_line_crlf(io, b"QUIT");
        return Err(CURLE_WEIRD_SERVER_REPLY);
    }
    let single_line = cmd.len() >= 4
        && (cmd[..4].eq_ignore_ascii_case(b"DELE")
            || cmd[..4].eq_ignore_ascii_case(b"NOOP")
            || cmd[..4].eq_ignore_ascii_case(b"RSET")
            || cmd[..4].eq_ignore_ascii_case(b"STAT"));
    let body = if single_line {
        Vec::new()
    } else {
        read_dot_stuffed_body(io, &mut buf)?
    };
    let _ = send_line_crlf(io, b"QUIT");
    let _ = read_line_crlf(io, &mut buf);
    Ok(body)
}

fn smtp_read_reply(io: &mut dyn ProtoIo, buf: &mut Vec<u8>) -> Result<(u16, Vec<u8>), i32> {
    let mut full = Vec::new();
    loop {
        let line = read_line_crlf(io, buf)?;
        if !full.is_empty() {
            full.extend_from_slice(b"\r\n");
        }
        full.extend_from_slice(&line);
        if line.len() >= 4 && line[..3].iter().all(|b| b.is_ascii_digit()) {
            if line[3] == b' ' {
                let code = parse_u64_ascii(&line[..3]).unwrap_or(0) as u16;
                return Ok((code, full));
            }
        } else if line.len() == 3 && line.iter().all(|b| b.is_ascii_digit()) {
            let code = parse_u64_ascii(&line).unwrap_or(0) as u16;
            return Ok((code, full));
        }
    }
}

pub fn run_smtp(
    io: &mut dyn ProtoIo,
    raw_path: &[u8],
    client_host: &[u8],
    port: u16,
    is_tls: bool,
    ssl_try: bool,
    ssl_reqd: bool,
    user_pass: Option<(&[u8], &[u8])>,
    mail_from: Option<&[u8]>,
    mail_rcpt: &[Vec<u8>],
    allow_fails: bool,
    upload: Option<&[u8]>,
    post_data_err: Option<i32>,
    custom_req: Option<&[u8]>,
    login_options: Option<&[u8]>,
    authzid: Option<&[u8]>,
    oauth2_bearer: Option<&[u8]>,
    sasl_ir: bool,
) -> Result<Vec<u8>, i32> {
    let mut buf = Vec::new();
    let (code, _) = smtp_read_reply(io, &mut buf)?;
    if code != 220 {
        return Err(CURLE_WEIRD_SERVER_REPLY);
    }
    let path_domain = percent_decode_raw(raw_path.strip_prefix(b"/").unwrap_or(raw_path));
    if path_domain.iter().any(|&b| b == b'\r' || b == b'\n') {
        return Err(CURLE_URL_MALFORMAT);
    }
    let ehlo_host = if !path_domain.is_empty() {
        path_domain.as_slice()
    } else if !client_host.is_empty() {
        client_host
    } else {
        b"localhost"
    };
    send_line_crlf(io, &[b"EHLO ", ehlo_host].concat())?;
    let (ecode, ereply) = smtp_read_reply(io, &mut buf)?;
    if ecode >= 500 {
        send_line_crlf(io, &[b"HELO ", ehlo_host].concat())?;
        let (hcode, _) = smtp_read_reply(io, &mut buf)?;
        if hcode >= 400 {
            return Err(CURLE_WEIRD_SERVER_REPLY);
        }
    }
    let mut auth_mechs: Vec<Vec<u8>> = Vec::new();
    let mut server_supports_size = false;
    let mut server_supports_smtputf8 = false;
    let mut server_supports_starttls = false;
    for line in ereply.split(|&b| b == b'\n') {
        let rest = line.get(4..).unwrap_or(b"");
        let t = trim_ascii(rest);
        if t.len() >= 4 && t[..4].eq_ignore_ascii_case(b"AUTH") {
            let after = &t[4..];
            if after.is_empty() || after[0].is_ascii_whitespace() || after[0] == b'=' {
                for tok in after.split(|&b| b == b' ' || b == b'\t' || b == b'=').filter(|x| !x.is_empty()) {
                    auth_mechs.push(tok.to_vec());
                }
            }
        } else if t.len() >= 4 && t[..4].eq_ignore_ascii_case(b"SIZE") {
            server_supports_size = true;
        } else if t.eq_ignore_ascii_case(b"SMTPUTF8") {
            server_supports_smtputf8 = true;
        } else if t.eq_ignore_ascii_case(b"STARTTLS") {
            server_supports_starttls = true;
        }
    }
    if !is_tls && (ssl_try || ssl_reqd) {
        if server_supports_starttls {
            send_line_crlf(io, b"STARTTLS")?;
            let (stcode, _) = smtp_read_reply(io, &mut buf)?;
            if !buf.is_empty() {
                return Err(CURLE_WEIRD_SERVER_REPLY);
            }
            if stcode == 220 {
                io.upgrade_tls(client_host)?;
                // RFC 3207 §4.2: discard pre-STARTTLS extensions and re-issue EHLO over TLS.
                auth_mechs.clear();
                server_supports_size = false;
                server_supports_smtputf8 = false;
                send_line_crlf(io, &[b"EHLO ", ehlo_host].concat())?;
                let (ecode2, ereply2) = smtp_read_reply(io, &mut buf)?;
                if ecode2 >= 500 {
                    send_line_crlf(io, &[b"HELO ", ehlo_host].concat())?;
                    let (hcode2, _) = smtp_read_reply(io, &mut buf)?;
                    if hcode2 >= 400 {
                        return Err(CURLE_WEIRD_SERVER_REPLY);
                    }
                } else {
                    for line in ereply2.split(|&b| b == b'\n') {
                        let rest = line.get(4..).unwrap_or(b"");
                        let t = trim_ascii(rest);
                        if t.len() >= 4 && t[..4].eq_ignore_ascii_case(b"AUTH") {
                            let after = &t[4..];
                            if after.is_empty() || after[0].is_ascii_whitespace() || after[0] == b'=' {
                                for tok in after
                                    .split(|&b| b == b' ' || b == b'\t' || b == b'=')
                                    .filter(|x| !x.is_empty())
                                {
                                    auth_mechs.push(tok.to_vec());
                                }
                            }
                        } else if t.len() >= 4 && t[..4].eq_ignore_ascii_case(b"SIZE") {
                            server_supports_size = true;
                        } else if t.eq_ignore_ascii_case(b"SMTPUTF8") {
                            server_supports_smtputf8 = true;
                        }
                    }
                }
            } else if ssl_reqd {
                return Err(CURLE_USE_SSL_FAILED);
            }
        } else if ssl_reqd {
            return Err(CURLE_USE_SSL_FAILED);
        }
    }

    if let Some((u, p)) = user_pass {
        if !auth_mechs.is_empty() {
            let mech = select_sasl_mech(&auth_mechs, login_options, oauth2_bearer.is_some())
                .ok_or(CURLE_LOGIN_DENIED)?;
            let ir = if sasl_ir {
                if mech == SaslMech::Login {
                    Some(base64_encode(u))
                } else {
                    sasl_initial_payload(mech, u, p, authzid, client_host, port, oauth2_bearer, true)
                }
            } else {
                None
            };
            let mut acmd = b"AUTH ".to_vec();
            acmd.extend_from_slice(sasl_mech_name(mech));
            if let Some(ref ip) = ir {
                acmd.push(b' ');
                acmd.extend_from_slice(ip);
            }
            send_line_crlf(io, &acmd)?;
            let mut step = if ir.is_some() && mech == SaslMech::Login { 1usize } else { 0usize };
            let mut sent_oauth = ir.is_some()
                && matches!(mech, SaslMech::OauthBearer | SaslMech::Xoauth2);
            loop {
                let (acode, arep) = smtp_read_reply(io, &mut buf)?;
                if acode == 235 {
                    break;
                }
                if acode == 334 {
                    let chal = trim_ascii(arep.get(4..).unwrap_or(b""));
                    let msg = match mech {
                        SaslMech::Login => {
                            let s = if step == 0 { u } else { p };
                            step += 1;
                            base64_encode(s)
                        }
                        SaslMech::CramMd5 => {
                            let raw_chal = decode_base64_raw(chal);
                            let digest = hmac_md5(p, &raw_chal);
                            let mut combined = u.to_vec();
                            combined.push(b' ');
                            combined.extend_from_slice(&hex_digits_lower(&digest));
                            base64_encode(&combined)
                        }
                        SaslMech::OauthBearer | SaslMech::Xoauth2 => {
                            if sent_oauth {
                                b"AQ==".to_vec()
                            } else {
                                sent_oauth = true;
                                sasl_initial_payload(
                                    mech,
                                    u,
                                    p,
                                    authzid,
                                    client_host,
                                    port,
                                    oauth2_bearer,
                                    false,
                                )
                                .unwrap_or_default()
                            }
                        }
                        _ => sasl_initial_payload(
                            mech,
                            u,
                            p,
                            authzid,
                            client_host,
                            port,
                            oauth2_bearer,
                            false,
                        )
                        .unwrap_or_default(),
                    };
                    send_line_crlf(io, &msg)?;
                } else {
                    return Err(CURLE_LOGIN_DENIED);
                }
            }
        } else if login_options.is_some() || oauth2_bearer.is_some() {
            return Err(CURLE_LOGIN_DENIED);
        }
    }

    if upload.is_none() {
        let has_rcpt = !mail_rcpt.is_empty();
        let mut cmd = if let Some(req) = custom_req {
            let mut c = req.to_vec();
            if !c.contains(&b' ') && has_rcpt {
                c.push(b' ');
                c.extend_from_slice(&mail_rcpt[0]);
            }
            c
        } else if has_rcpt {
            let mut c = b"VRFY ".to_vec();
            c.extend_from_slice(&mail_rcpt[0]);
            c
        } else {
            b"HELP".to_vec()
        };
        if cmd.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(CURLE_URL_MALFORMAT);
        }
        send_line_crlf(io, &cmd)?;
        let (rcode, reply) = smtp_read_reply(io, &mut buf)?;
        let _ = send_line_crlf(io, b"QUIT");
        let _ = smtp_read_reply(io, &mut buf);
        let ok_553 = has_rcpt && rcode == 553;
        if !(200..300).contains(&rcode) && !ok_553 {
            return Err(CURLE_WEIRD_SERVER_REPLY);
        }
        let _ = &mut cmd;
        let _ = server_supports_smtputf8;
        return Ok([reply, b"\r\n".to_vec()].concat());
    }

    if let Some(payload) = upload {
        let from = mail_from.unwrap_or(b"");
        if from.iter().any(|&b| b == b'\r' || b == b'\n') {
            let _ = send_line_crlf(io, b"QUIT");
            let _ = smtp_read_reply(io, &mut buf);
            return Err(CURLE_BAD_FUNCTION_ARGUMENT);
        }
        for r in mail_rcpt {
            if r.iter().any(|&b| b == b'\r' || b == b'\n') {
                let _ = send_line_crlf(io, b"QUIT");
                let _ = smtp_read_reply(io, &mut buf);
                return Err(CURLE_BAD_FUNCTION_ARGUMENT);
            }
        }
        let from_hdr = if from.starts_with(b"<") {
            from.to_vec()
        } else {
            [b"<", from, b">"].concat()
        };
        let mut mf_cmd = b"MAIL FROM:".to_vec();
        mf_cmd.extend_from_slice(&from_hdr);
        if server_supports_size && !payload.is_empty() {
            mf_cmd.extend_from_slice(format!(" SIZE={}", payload.len()).as_bytes());
        }
        send_line_crlf(io, &mf_cmd)?;
        let (fcode, _) = smtp_read_reply(io, &mut buf)?;
        if fcode >= 400 {
            let _ = send_line_crlf(io, b"QUIT");
            let _ = smtp_read_reply(io, &mut buf);
            return Err(CURLE_SEND_ERROR);
        }
        let mut ok_rcpts = 0usize;
        for r in mail_rcpt {
            let rfmt = if r.starts_with(b"<") {
                r.clone()
            } else {
                [b"<", r.as_slice(), b">"].concat()
            };
            send_line_crlf(io, &[b"RCPT TO:", rfmt.as_slice()].concat())?;
            let (rcode, _) = smtp_read_reply(io, &mut buf)?;
            if rcode < 400 {
                ok_rcpts += 1;
            } else if !allow_fails {
                let _ = send_line_crlf(io, b"QUIT");
                let _ = smtp_read_reply(io, &mut buf);
                return Err(CURLE_SEND_ERROR);
            }
        }
        if !mail_rcpt.is_empty() && ok_rcpts == 0 {
            let _ = send_line_crlf(io, b"QUIT");
            let _ = smtp_read_reply(io, &mut buf);
            return Err(CURLE_SEND_ERROR);
        }
        send_line_crlf(io, b"DATA")?;
        let (dcode, _) = smtp_read_reply(io, &mut buf)?;
        if dcode != 354 {
            let _ = send_line_crlf(io, b"QUIT");
            let _ = smtp_read_reply(io, &mut buf);
            return Err(CURLE_UPLOAD_FAILED);
        }
        if let Some(err_code) = post_data_err {
            return Err(err_code);
        }
        let mut wire = Vec::with_capacity(payload.len() + 16);
        let mut line_start = true;
        for &b in payload {
            if line_start && b == b'.' {
                wire.push(b'.');
            }
            wire.push(b);
            line_start = b == b'\n';
        }
        if !wire.is_empty() && !wire.ends_with(b"\r\n") {
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b".\r\n");
        io.write_all(&wire).map_err(|_| CURLE_SEND_ERROR)?;
        let (end_code, _) = smtp_read_reply(io, &mut buf)?;
        let _ = send_line_crlf(io, b"QUIT");
        let _ = smtp_read_reply(io, &mut buf);
        if end_code >= 400 {
            return Err(CURLE_UPLOAD_FAILED);
        }
    } else {
        let _ = send_line_crlf(io, b"QUIT");
        let _ = smtp_read_reply(io, &mut buf);
    }
    Ok(Vec::new())
}

fn format_imap_tag(prefix: u8, num: u32) -> Vec<u8> {
    let ch = if prefix == 0 { b'A' } else { prefix } as char;
    format!("{ch}{num:03}").into_bytes()
}

fn imap_match_untagged(line: &[u8], cmd: &[u8]) -> bool {
    let Some(mut rest) = line.strip_prefix(b"* ") else {
        return false;
    };
    if rest.first().is_some_and(|b| b.is_ascii_digit()) {
        while rest.first().is_some_and(|b| b.is_ascii_digit()) {
            rest = &rest[1..];
        }
        let Some(after_sp) = rest.strip_prefix(b" ") else {
            return false;
        };
        rest = after_sp;
    }
    rest.len() >= cmd.len()
        && rest[..cmd.len()].eq_ignore_ascii_case(cmd)
        && (rest.len() == cmd.len() || rest[cmd.len()] == b' ')
}

fn imap_send_tagged_ex(
    io: &mut dyn ProtoIo,
    buf: &mut Vec<u8>,
    tag_prefix: u8,
    tag_num: &mut u32,
    cmd: &[u8],
    include_literal_header: bool,
    untagged_filter: Option<&[u8]>,
    hdr_log: Option<&mut Vec<u8>>,
) -> Result<(bool, Vec<u8>), i32> {
    let mut hdr_log = hdr_log;
    let tag = format_imap_tag(tag_prefix, *tag_num);
    *tag_num += 1;
    let mut full = tag.clone();
    full.push(b' ');
    full.extend_from_slice(cmd);
    send_line_crlf(io, &full)?;

    let mut payload = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let line = read_line_crlf(io, buf)?;
        if let Some(hl) = hdr_log.as_deref_mut() {
            hl.extend_from_slice(&line);
            hl.extend_from_slice(b"\r\n");
        }
        if let Some(after_tag) = line.strip_prefix(tag.as_slice()) {
            let status = trim_ascii(after_tag);
            let ok = status.len() >= 2 && status[..2].eq_ignore_ascii_case(b"OK");
            return Ok((ok, payload));
        }
        if let Some(want_cmd) = untagged_filter {
            if !imap_match_untagged(&line, want_cmd) {
                continue;
            }
        }
        if line.starts_with(b"* ") && line.ends_with(b"}") {
            if let Some(open) = line.iter().rposition(|&b| b == b'{') {
                if let Some(lit_len) = parse_u64_ascii(&line[open + 1..line.len() - 1]) {
                    let need = lit_len as usize;
                    if include_literal_header {
                        payload.extend_from_slice(&line);
                        payload.extend_from_slice(b"\r\n");
                    }
                    while buf.len() < need {
                        match io.read(&mut tmp) {
                            Ok(0) => return Err(CURLE_PARTIAL_FILE),
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            Err(11) | Err(110) => return Err(CURLE_OPERATION_TIMEDOUT),
                            Err(_) => return Err(CURLE_RECV_ERROR),
                        }
                    }
                    payload.extend_from_slice(&buf[..need]);
                    buf.drain(..need);
                    let post_line = read_line_crlf(io, buf)?;
                    if !post_line.is_empty() {
                        if let Some(hl) = hdr_log.as_deref_mut() {
                            hl.extend_from_slice(&post_line);
                            hl.extend_from_slice(b"\r\n");
                        }
                    }
                    continue;
                }
            }
        }
        payload.extend_from_slice(&line);
        payload.extend_from_slice(b"\r\n");
    }
}

fn imap_send_tagged(
    io: &mut dyn ProtoIo,
    buf: &mut Vec<u8>,
    tag_prefix: u8,
    tag_num: &mut u32,
    cmd: &[u8],
    include_literal_header: bool,
    hdr_log: Option<&mut Vec<u8>>,
) -> Result<(bool, Vec<u8>), i32> {
    imap_send_tagged_ex(
        io,
        buf,
        tag_prefix,
        tag_num,
        cmd,
        include_literal_header,
        None,
        hdr_log,
    )
}

#[derive(Clone, Debug, Default)]
pub struct ImapSession {
    pub tag_prefix: u8,
    pub tag: u32,
    pub selected: Option<Vec<u8>>,
    pub selected_uidvalidity: Option<Vec<u8>>,
    pub buf: Vec<u8>,
    pub hdr_log: Vec<u8>,
}

pub fn imap_logout(io: &mut dyn ProtoIo, sess: &mut ImapSession) {
    if sess.tag > 0 {
        let _ = imap_send_tagged(
            io,
            &mut sess.buf,
            sess.tag_prefix,
            &mut sess.tag,
            b"LOGOUT",
            false,
            None,
        );
    }
}

fn extract_imap_uidvalidity(select_payload: &[u8]) -> Option<Vec<u8>> {
    for raw_line in select_payload.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let low = ascii_lower(line);
        if let Some(pos) = low.windows(12).position(|w| w == b"[uidvalidity") {
            let after = trim_ascii(&line[pos + 12..]);
            let end = after
                .iter()
                .position(|&b| !b.is_ascii_digit())
                .unwrap_or(after.len());
            if end > 0 {
                return Some(after[..end].to_vec());
            }
        }
    }
    None
}

fn format_imap_upload_flags(spec: Option<&[u8]>) -> Option<Vec<u8>> {
    let Some(raw) = spec else {
        return Some(b"\\Seen".to_vec());
    };
    let mut answered = false;
    let mut deleted = false;
    let mut draft = false;
    let mut flagged = false;
    let mut seen = true;
    for part in raw.split(|&b| b == b',' || b == b' ') {
        let p = trim_ascii(part);
        if p.is_empty() {
            continue;
        }
        let (enable, name) = if let Some(rest) = p.strip_prefix(b"-") {
            (false, ascii_lower(rest))
        } else if let Some(rest) = p.strip_prefix(b"+") {
            (true, ascii_lower(rest))
        } else {
            (true, ascii_lower(p))
        };
        match name.as_slice() {
            b"answered" => answered = enable,
            b"deleted" => deleted = enable,
            b"draft" => draft = enable,
            b"flagged" => flagged = enable,
            b"seen" => seen = enable,
            _ => {}
        }
    }
    let mut flags: Vec<&[u8]> = Vec::new();
    if answered {
        flags.push(b"\\Answered");
    }
    if deleted {
        flags.push(b"\\Deleted");
    }
    if draft {
        flags.push(b"\\Draft");
    }
    if flagged {
        flags.push(b"\\Flagged");
    }
    if seen {
        flags.push(b"\\Seen");
    }
    if flags.is_empty() {
        None
    } else {
        let mut out = Vec::new();
        for (i, f) in flags.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            out.extend_from_slice(f);
        }
        Some(out)
    }
}

pub fn run_imap_session(
    io: &mut dyn ProtoIo,
    raw_path: &[u8],
    query: Option<&[u8]>,
    host: &[u8],
    port: u16,
    is_tls: bool,
    ssl_try: bool,
    ssl_reqd: bool,
    user_pass: Option<(&[u8], &[u8])>,
    custom_req: Option<&[u8]>,
    upload: Option<&[u8]>,
    upload_flags: Option<&[u8]>,
    login_options: Option<&[u8]>,
    authzid: Option<&[u8]>,
    oauth2_bearer: Option<&[u8]>,
    sasl_ir_flag: bool,
    sess: &mut ImapSession,
    keep_open: bool,
) -> Result<Vec<u8>, i32> {
    validate_sasl_login_options(login_options)?;
    let dec_query = query.and_then(|q| {
        if q.is_empty() {
            None
        } else {
            let d = percent_decode_raw(q);
            if d.is_empty() { None } else { Some(d) }
        }
    });
    if let Some(ref q) = dec_query {
        if q.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(CURLE_URL_MALFORMAT);
        }
    }
    let clean = raw_path.strip_prefix(b"/").unwrap_or(raw_path);
    let mut mailbox = Vec::new();
    let mut uid: Option<Vec<u8>> = None;
    let mut mailindex: Option<Vec<u8>> = None;
    let mut section: Option<Vec<u8>> = None;
    let mut uidvalidity: Option<Vec<u8>> = None;
    for seg in clean.split(|&b| b == b'/') {
        if seg.is_empty() {
            continue;
        }
        let mut sub_parts = seg.split(|&b| b == b';');
        if let Some(first_part) = sub_parts.next() {
            if !first_part.is_empty() {
                let dec = percent_decode_raw(first_part);
                if dec.iter().any(|&b| b == b'\r' || b == b'\n') {
                    return Err(CURLE_URL_MALFORMAT);
                }
                if !mailbox.is_empty() {
                    mailbox.push(b'/');
                }
                mailbox.extend_from_slice(&dec);
            }
        }
        for param in sub_parts {
            if let Some(eq) = param.iter().position(|&b| b == b'=') {
                let k = ascii_lower(&param[..eq]);
                let v = percent_decode_raw(&param[eq + 1..]);
                if v.iter().any(|&b| b == b'\r' || b == b'\n') {
                    return Err(CURLE_URL_MALFORMAT);
                }
                match k.as_slice() {
                    b"uid" => uid = Some(v),
                    b"mailindex" => mailindex = Some(v),
                    b"section" => section = Some(v),
                    b"uidvalidity" => uidvalidity = Some(v),
                    _ => {}
                }
            }
        }
    }
    if let Some(req) = custom_req {
        if req.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(CURLE_URL_MALFORMAT);
        }
    }

    sess.hdr_log.clear();
    if sess.tag == 0 {
        let greet = loop {
            let line = read_line_crlf(io, &mut sess.buf)?;
            sess.hdr_log.extend_from_slice(&line);
            sess.hdr_log.extend_from_slice(b"\r\n");
            if line.starts_with(b"* OK")
                || line.starts_with(b"* PREAUTH")
                || line.starts_with(b"* NO")
                || line.starts_with(b"* BAD")
                || line.starts_with(b"* BYE")
            {
                break line;
            }
        };
        let preauth = greet.starts_with(b"* PREAUTH");
        if !greet.starts_with(b"* OK") && !preauth {
            return Err(CURLE_WEIRD_SERVER_REPLY);
        }
        sess.tag = 1;
        let (cap_ok, cap_payload) = imap_send_tagged(
            io,
            &mut sess.buf,
            sess.tag_prefix,
            &mut sess.tag,
            b"CAPABILITY",
            false,
            Some(&mut sess.hdr_log),
        )?;
        let mut auth_mechs: Vec<Vec<u8>> = Vec::new();
        let mut server_sasl_ir = false;
        let mut cap_starttls = false;
        let mut login_disabled = false;
        if cap_ok {
            for tok in cap_payload.split(|&b| b.is_ascii_whitespace()).filter(|t| !t.is_empty()) {
                if tok.eq_ignore_ascii_case(b"SASL-IR") {
                    server_sasl_ir = true;
                } else if tok.eq_ignore_ascii_case(b"STARTTLS") {
                    cap_starttls = true;
                } else if tok.eq_ignore_ascii_case(b"LOGINDISABLED") {
                    login_disabled = true;
                } else if tok.len() > 5 && tok[..5].eq_ignore_ascii_case(b"AUTH=") {
                    auth_mechs.push(tok[5..].to_vec());
                }
            }
        }
        if !is_tls && !preauth && (ssl_try || ssl_reqd) {
            if cap_starttls {
                let (st_ok, _) = imap_send_tagged(
                    io,
                    &mut sess.buf,
                    sess.tag_prefix,
                    &mut sess.tag,
                    b"STARTTLS",
                    false,
                    Some(&mut sess.hdr_log),
                )?;
                if !sess.buf.is_empty() {
                    return Err(CURLE_WEIRD_SERVER_REPLY);
                }
                if st_ok {
                    io.upgrade_tls(host)?;
                    // RFC 3501 §6.2.1: discard pre-STARTTLS capabilities and re-query CAPABILITY over TLS.
                    auth_mechs.clear();
                    server_sasl_ir = false;
                    login_disabled = false;
                    let (cap2_ok, cap2_payload) = imap_send_tagged(
                        io,
                        &mut sess.buf,
                        sess.tag_prefix,
                        &mut sess.tag,
                        b"CAPABILITY",
                        false,
                        Some(&mut sess.hdr_log),
                    )?;
                    if cap2_ok {
                        for tok in cap2_payload
                            .split(|&b| b.is_ascii_whitespace())
                            .filter(|t| !t.is_empty())
                        {
                            if tok.eq_ignore_ascii_case(b"SASL-IR") {
                                server_sasl_ir = true;
                            } else if tok.eq_ignore_ascii_case(b"LOGINDISABLED") {
                                login_disabled = true;
                            } else if tok.len() > 5 && tok[..5].eq_ignore_ascii_case(b"AUTH=") {
                                auth_mechs.push(tok[5..].to_vec());
                            }
                        }
                    }
                } else if ssl_reqd {
                    return Err(CURLE_USE_SSL_FAILED);
                }
            } else if ssl_reqd {
                return Err(CURLE_USE_SSL_FAILED);
            }
        }

        if !preauth {
            if let Some((u, p)) = user_pass {
                if let Some(mech) = select_sasl_mech(&auth_mechs, login_options, oauth2_bearer.is_some()) {
                    if matches!(mech, SaslMech::Xoauth2 | SaslMech::OauthBearer)
                        && p.is_empty()
                        && oauth2_bearer.is_none()
                    {
                        return Err(CURLE_LOGIN_DENIED);
                    }
                    let tag_s = format_imap_tag(sess.tag_prefix, sess.tag);
                    sess.tag += 1;
                    let use_ir = sasl_ir_flag || server_sasl_ir;
                    let ir = if use_ir {
                        if mech == SaslMech::Login {
                            Some(base64_encode(u))
                        } else {
                            sasl_initial_payload(mech, u, p, authzid, host, port, oauth2_bearer, true)
                        }
                    } else {
                        None
                    };
                    let mut acmd = tag_s.clone();
                    acmd.extend_from_slice(b" AUTHENTICATE ");
                    acmd.extend_from_slice(sasl_mech_name(mech));
                    if let Some(ref ip) = ir {
                        acmd.push(b' ');
                        acmd.extend_from_slice(ip);
                    }
                    send_line_crlf(io, &acmd)?;
                    let mut step = if ir.is_some() && mech == SaslMech::Login { 1usize } else { 0usize };
                    let mut sent_oauth = ir.is_some()
                        && matches!(mech, SaslMech::OauthBearer | SaslMech::Xoauth2);
                    loop {
                        let line = read_line_crlf(io, &mut sess.buf)?;
                        sess.hdr_log.extend_from_slice(&line);
                        sess.hdr_log.extend_from_slice(b"\r\n");
                        if let Some(after_tag) = line.strip_prefix(tag_s.as_slice()) {
                            let st = trim_ascii(after_tag);
                            if st.len() >= 2 && st[..2].eq_ignore_ascii_case(b"OK") {
                                break;
                            }
                            return Err(CURLE_LOGIN_DENIED);
                        }
                        if line.starts_with(b"+") {
                            let ch = trim_ascii(line.get(1..).unwrap_or(b""));
                            let resp = match mech {
                                SaslMech::Login => {
                                    let s = if step == 0 { u } else { p };
                                    step += 1;
                                    base64_encode(s)
                                }
                                SaslMech::CramMd5 => {
                                    let raw_chal = decode_base64_raw(ch);
                                    let digest = hmac_md5(p, &raw_chal);
                                    let mut combined = u.to_vec();
                                    combined.push(b' ');
                                    combined.extend_from_slice(&hex_digits_lower(&digest));
                                    base64_encode(&combined)
                                }
                                SaslMech::OauthBearer | SaslMech::Xoauth2 => {
                                    if sent_oauth {
                                        b"AQ==".to_vec()
                                    } else {
                                        sent_oauth = true;
                                        sasl_initial_payload(
                                            mech,
                                            u,
                                            p,
                                            authzid,
                                            host,
                                            port,
                                            oauth2_bearer,
                                            false,
                                        )
                                        .unwrap_or_default()
                                    }
                                }
                                _ => sasl_initial_payload(
                                    mech,
                                    u,
                                    p,
                                    authzid,
                                    host,
                                    port,
                                    oauth2_bearer,
                                    false,
                                )
                                .unwrap_or_default(),
                            };
                            send_line_crlf(io, &resp)?;
                        }
                    }
                } else if !login_disabled && login_options_permits_cleartext_login(login_options) {
                    let mut lcmd = b"LOGIN ".to_vec();
                    lcmd.extend_from_slice(&quote_imap_arg(u));
                    lcmd.push(b' ');
                    lcmd.extend_from_slice(&quote_imap_arg(p));
                    let (lok, _) = imap_send_tagged(
                        io,
                        &mut sess.buf,
                        sess.tag_prefix,
                        &mut sess.tag,
                        &lcmd,
                        false,
                        Some(&mut sess.hdr_log),
                    )?;
                    if !lok {
                        return Err(CURLE_LOGIN_DENIED);
                    }
                } else {
                    return Err(CURLE_LOGIN_DENIED);
                }
            }
        }
    }

    if let Some(payload) = upload {
        let mb = if mailbox.is_empty() { b"INBOX".as_slice() } else { mailbox.as_slice() };
        let tag_s = format_imap_tag(sess.tag_prefix, sess.tag);
        sess.tag += 1;
        let mut cmd = tag_s.clone();
        cmd.extend_from_slice(b" APPEND ");
        cmd.extend_from_slice(&quote_imap_arg(mb));
        if let Some(flags_bytes) = format_imap_upload_flags(upload_flags) {
            cmd.extend_from_slice(b" (");
            cmd.extend_from_slice(&flags_bytes);
            cmd.push(b')');
        }
        cmd.extend_from_slice(format!(" {{{}}}", payload.len()).as_bytes());
        send_line_crlf(io, &cmd)?;
        loop {
            let line = read_line_crlf(io, &mut sess.buf)?;
            sess.hdr_log.extend_from_slice(&line);
            sess.hdr_log.extend_from_slice(b"\r\n");
            if line.starts_with(b"+") {
                break;
            }
            if let Some(after_tag) = line.strip_prefix(tag_s.as_slice()) {
                let st = trim_ascii(after_tag);
                if !(st.len() >= 2 && st[..2].eq_ignore_ascii_case(b"OK")) {
                    if !keep_open {
                        imap_logout(io, sess);
                    }
                    return Err(CURLE_UPLOAD_FAILED);
                }
                if !keep_open {
                    imap_logout(io, sess);
                }
                return Ok(Vec::new());
            }
        }
        io.write_all(payload).map_err(|_| CURLE_SEND_ERROR)?;
        io.write_all(b"\r\n").map_err(|_| CURLE_SEND_ERROR)?;
        loop {
            let line = read_line_crlf(io, &mut sess.buf)?;
            sess.hdr_log.extend_from_slice(&line);
            sess.hdr_log.extend_from_slice(b"\r\n");
            if let Some(after_tag) = line.strip_prefix(tag_s.as_slice()) {
                let st = trim_ascii(after_tag);
                let ok = st.len() >= 2 && st[..2].eq_ignore_ascii_case(b"OK");
                if !keep_open {
                    imap_logout(io, sess);
                }
                return if ok { Ok(Vec::new()) } else { Err(CURLE_UPLOAD_FAILED) };
            }
        }
    }

    let is_list_only = uid.is_none() && mailindex.is_none() && custom_req.is_none() && dec_query.is_none();
    if !is_list_only && !mailbox.is_empty() && sess.selected.as_deref() != Some(mailbox.as_slice()) {
        let sel = [b"SELECT ", quote_imap_arg(&mailbox).as_slice()].concat();
        let (sok, spayload) = imap_send_tagged(
            io,
            &mut sess.buf,
            sess.tag_prefix,
            &mut sess.tag,
            &sel,
            false,
            Some(&mut sess.hdr_log),
        )?;
        if !sok {
            if !keep_open {
                imap_logout(io, sess);
            }
            return Err(CURLE_REMOTE_ACCESS_DENIED);
        }
        let srv_uv = extract_imap_uidvalidity(&spayload);
        sess.selected_uidvalidity = srv_uv.clone();
        sess.selected = Some(mailbox.clone());
        if let Some(want_uv) = &uidvalidity {
            if srv_uv.as_deref() != Some(want_uv.as_slice()) {
                imap_logout(io, sess);
                return Err(CURLE_REMOTE_FILE_NOT_FOUND);
            }
        }
    } else if !is_list_only {
        if let Some(want_uv) = &uidvalidity {
            if sess.selected_uidvalidity.as_deref() != Some(want_uv.as_slice()) {
                imap_logout(io, sess);
                return Err(CURLE_REMOTE_FILE_NOT_FOUND);
            }
        }
    }

    let out = if let Some(req) = custom_req {
        let (rok, data) = imap_send_tagged(
            io,
            &mut sess.buf,
            sess.tag_prefix,
            &mut sess.tag,
            req,
            true,
            Some(&mut sess.hdr_log),
        )?;
        if !rok {
            if !keep_open {
                imap_logout(io, sess);
            }
            return Err(CURLE_QUOT_ERROR);
        }
        let low = ascii_lower(trim_ascii(req));
        if low == b"close" || low == b"unselect" {
            sess.selected = None;
            sess.selected_uidvalidity = None;
        }
        data
    } else if let Some(u) = uid {
        let sec = section.unwrap_or_default();
        let mut fcmd = b"UID FETCH ".to_vec();
        fcmd.extend_from_slice(&u);
        fcmd.extend_from_slice(b" BODY[");
        fcmd.extend_from_slice(&sec);
        fcmd.push(b']');
        let (fok, data) = imap_send_tagged(
            io,
            &mut sess.buf,
            sess.tag_prefix,
            &mut sess.tag,
            &fcmd,
            false,
            Some(&mut sess.hdr_log),
        )?;
        if !fok {
            if !keep_open {
                imap_logout(io, sess);
            }
            return Err(CURLE_REMOTE_FILE_NOT_FOUND);
        }
        data
    } else if let Some(m) = mailindex {
        let sec = section.unwrap_or_default();
        let mut fcmd = b"FETCH ".to_vec();
        fcmd.extend_from_slice(&m);
        fcmd.extend_from_slice(b" BODY[");
        fcmd.extend_from_slice(&sec);
        fcmd.push(b']');
        let (fok, data) = imap_send_tagged(
            io,
            &mut sess.buf,
            sess.tag_prefix,
            &mut sess.tag,
            &fcmd,
            false,
            Some(&mut sess.hdr_log),
        )?;
        if !fok {
            if !keep_open {
                imap_logout(io, sess);
            }
            return Err(CURLE_REMOTE_FILE_NOT_FOUND);
        }
        data
    } else if let Some(q) = dec_query {
        let mut scmd = b"SEARCH ".to_vec();
        scmd.extend_from_slice(&q);
        let (sok, data) = imap_send_tagged(
            io,
            &mut sess.buf,
            sess.tag_prefix,
            &mut sess.tag,
            &scmd,
            false,
            Some(&mut sess.hdr_log),
        )?;
        if !sok {
            if !keep_open {
                imap_logout(io, sess);
            }
            return Err(CURLE_REMOTE_FILE_NOT_FOUND);
        }
        data
    } else {
        let lcmd = if mailbox.is_empty() {
            b"LIST \"\" *".to_vec()
        } else {
            let mut v = b"LIST \"".to_vec();
            v.extend_from_slice(&mailbox);
            v.extend_from_slice(b"\" *");
            v
        };
        let (_, data) = imap_send_tagged_ex(
            io,
            &mut sess.buf,
            sess.tag_prefix,
            &mut sess.tag,
            &lcmd,
            false,
            Some(b"LIST"),
            Some(&mut sess.hdr_log),
        )?;
        data
    };

    if !keep_open {
        imap_logout(io, sess);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// --libcurl C Source Generator (curl tool_easysrc parity)
// ---------------------------------------------------------------------------

pub struct LibcurlMimeSubPart {
    pub data_or_file: Vec<u8>,
    pub is_file: bool,
    pub filename: Option<Vec<u8>>,
    pub mime_type: Option<Vec<u8>>,
    pub encoder: Option<Vec<u8>>,
    pub headers: Vec<Vec<u8>>,
}

pub enum LibcurlMimeField {
    Single {
        name: Vec<u8>,
        part: LibcurlMimeSubPart,
    },
    Multi {
        name: Vec<u8>,
        subparts: Vec<LibcurlMimeSubPart>,
    },
}

pub struct LibcurlDumpOpts<'a> {
    pub url: &'a [u8],
    pub proxy: Option<&'a [u8]>,
    pub proxy_service_name: Option<&'a [u8]>,
    pub user_agent: Option<&'a [u8]>,
    pub userpwd: Option<&'a [u8]>,
    pub httpauth_basic: bool,
    pub cookies: &'a [Vec<u8>],
    pub proto_spec: Option<&'a [u8]>,
    pub custom_request: Option<&'a [u8]>,
    pub headers: &'a [Vec<u8>],
    pub verbose: bool,
    pub insecure: bool,
    pub ssl_version_expr: Option<&'a [u8]>,
    pub proxy_ssl_version_expr: Option<&'a [u8]>,
    pub max_redirs: i32,
    pub postfields: Option<&'a [u8]>,
    pub mime_fields: &'a [LibcurlMimeField],
    pub upload: bool,
    pub upload_size: Option<u64>,
    pub dirlistonly: bool,
    pub ftp_skip_pasv_ip: bool,
    pub mail_from: Option<&'a [u8]>,
    pub mail_rcpt: &'a [Vec<u8>],
    pub quote_cmds: &'a [Vec<u8>],
}

fn format_protocols_str(spec: &[u8]) -> Option<Vec<u8>> {
    let raw = spec.strip_prefix(b"=").unwrap_or(spec);
    let mut items: Vec<Vec<u8>> = raw
        .split(|&b| b == b',')
        .map(|s| ascii_lower(trim_ascii(s)))
        .filter(|s| !s.is_empty() && !s.starts_with(b"-") && !s.starts_with(b"+"))
        .collect();
    if items.is_empty() {
        return None;
    }
    items.sort();
    items.dedup();
    Some(items.join(&b','))
}

fn c_escape(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 8);
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'"' => out.extend_from_slice(b"\\\""),
            b'?' => out.extend_from_slice(b"\\?"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 || c >= 0x7f => {
                let next_hex = bytes.get(idx + 1).is_some_and(|n| n.is_ascii_hexdigit());
                if next_hex {
                    out.extend_from_slice(format!("\\{c:03o}").as_bytes());
                } else {
                    out.extend_from_slice(format!("\\x{c:02x}").as_bytes());
                }
            }
            c => out.push(c),
        }
    }
    out
}

pub fn build_libcurl_c(ops: &[LibcurlDumpOpts<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        b"/********* Sample code generated by the curl command line tool **********\n",
    );
    out.extend_from_slice(
        b" * All curl_easy_setopt() options are documented at:\n",
    );
    out.extend_from_slice(
        b" * https://curl.se/libcurl/c/curl_easy_setopt.html\n",
    );
    out.extend_from_slice(
        b" ************************************************************************/\n",
    );
    out.extend_from_slice(b"#include <curl/curl.h>\n\n");
    out.extend_from_slice(b"int main(int argc, char *argv[])\n{\n");
    out.extend_from_slice(b"  CURLcode result;\n  CURL *curl;\n");

    struct OpSlists<'a> {
        hdr: Option<(usize, &'a [Vec<u8>])>,
        rcpt: Option<(usize, &'a [Vec<u8>])>,
        quote: Option<(usize, Vec<&'a [u8]>)>,
        postquote: Option<(usize, Vec<&'a [u8]>)>,
        prequote: Option<(usize, Vec<&'a [u8]>)>,
        mime_part_hdrs: Vec<usize>,
    }

    let any_mime = ops.iter().any(|o| !o.mime_fields.is_empty());
    let any_multi_mime = ops.iter().any(|o| {
        o.mime_fields
            .iter()
            .any(|f| matches!(f, LibcurlMimeField::Multi { .. }))
    });
    if any_mime {
        out.extend_from_slice(b"  curl_mime *mime1;\n  curl_mimepart *part1;\n");
        if any_multi_mime {
            out.extend_from_slice(b"  curl_mime *mime2;\n  curl_mimepart *part2;\n");
        }
    }

    let mut slist_idx = 0usize;
    let mut op_slists = Vec::with_capacity(ops.len());
    let mut all_inits: Vec<(usize, &[u8])> = Vec::new();
    for opts in ops {
        let mut mime_part_hdrs = Vec::new();
        for f in opts.mime_fields {
            match f {
                LibcurlMimeField::Single { part, .. } => {
                    if !part.headers.is_empty() {
                        slist_idx += 1;
                        let idx = slist_idx;
                        out.extend_from_slice(format!("  struct curl_slist *slist{idx};\n").as_bytes());
                        for h in &part.headers {
                            all_inits.push((idx, h.as_slice()));
                        }
                        mime_part_hdrs.push(idx);
                    }
                }
                LibcurlMimeField::Multi { subparts, .. } => {
                    for sp in subparts {
                        if !sp.headers.is_empty() {
                            slist_idx += 1;
                            let idx = slist_idx;
                            out.extend_from_slice(format!("  struct curl_slist *slist{idx};\n").as_bytes());
                            for h in &sp.headers {
                                all_inits.push((idx, h.as_slice()));
                            }
                            mime_part_hdrs.push(idx);
                        }
                    }
                }
            }
        }
        let mut plain_quotes: Vec<&[u8]> = Vec::new();
        let mut post_quotes: Vec<&[u8]> = Vec::new();
        let mut pre_quotes: Vec<&[u8]> = Vec::new();
        for q in opts.quote_cmds {
            if let Some(rest) = q.strip_prefix(b"-") {
                post_quotes.push(rest);
            } else if let Some(rest) = q.strip_prefix(b"+") {
                pre_quotes.push(rest);
            } else {
                plain_quotes.push(q.as_slice());
            }
        }
        let hdr = if !opts.headers.is_empty() {
            slist_idx += 1;
            let idx = slist_idx;
            out.extend_from_slice(format!("  struct curl_slist *slist{idx};\n").as_bytes());
            for h in opts.headers {
                all_inits.push((idx, h.as_slice()));
            }
            Some((idx, opts.headers))
        } else {
            None
        };
        let rcpt = if !opts.mail_rcpt.is_empty() {
            slist_idx += 1;
            let idx = slist_idx;
            out.extend_from_slice(format!("  struct curl_slist *slist{idx};\n").as_bytes());
            for r in opts.mail_rcpt {
                all_inits.push((idx, r.as_slice()));
            }
            Some((idx, opts.mail_rcpt))
        } else {
            None
        };
        let quote = if !plain_quotes.is_empty() {
            slist_idx += 1;
            let idx = slist_idx;
            out.extend_from_slice(format!("  struct curl_slist *slist{idx};\n").as_bytes());
            for q in &plain_quotes {
                all_inits.push((idx, *q));
            }
            Some((idx, plain_quotes))
        } else {
            None
        };
        let postquote = if !post_quotes.is_empty() {
            slist_idx += 1;
            let idx = slist_idx;
            out.extend_from_slice(format!("  struct curl_slist *slist{idx};\n").as_bytes());
            for q in &post_quotes {
                all_inits.push((idx, *q));
            }
            Some((idx, post_quotes))
        } else {
            None
        };
        let prequote = if !pre_quotes.is_empty() {
            slist_idx += 1;
            let idx = slist_idx;
            out.extend_from_slice(format!("  struct curl_slist *slist{idx};\n").as_bytes());
            for q in &pre_quotes {
                all_inits.push((idx, *q));
            }
            Some((idx, pre_quotes))
        } else {
            None
        };
        op_slists.push(OpSlists {
            hdr,
            rcpt,
            quote,
            postquote,
            prequote,
            mime_part_hdrs,
        });
    }
    if any_mime || slist_idx > 0 {
        out.push(b'\n');
        if any_mime {
            out.extend_from_slice(b"  mime1 = NULL;\n");
            if any_multi_mime {
                out.extend_from_slice(b"  mime2 = NULL;\n");
            }
        }
        for idx in 1..=slist_idx {
            out.extend_from_slice(format!("  slist{idx} = NULL;\n").as_bytes());
            for &(sidx, val) in &all_inits {
                if sidx == idx {
                    out.extend_from_slice(format!("  slist{idx} = curl_slist_append(slist{idx}, \"").as_bytes());
                    out.extend_from_slice(&c_escape(val));
                    out.extend_from_slice(b"\");\n");
                }
            }
        }
    }

    out.extend_from_slice(b"\n  curl = curl_easy_init();\n");
    let any_insecure = ops.iter().any(|o| o.insecure);
    for (op_i, (opts, sl)) in ops.iter().zip(op_slists.iter()).enumerate() {
        if op_i > 0 {
            out.extend_from_slice(b"  curl_easy_reset(curl);\n");
        }
        if opts.verbose {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);\n");
        }
        out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_BUFFERSIZE, 102400L);\n");
        out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_URL, \"");
        out.extend_from_slice(&c_escape(opts.url));
        out.extend_from_slice(b"\");\n");
        if let Some(prx) = opts.proxy {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_PROXY, \"");
            out.extend_from_slice(&c_escape(prx));
            out.extend_from_slice(b"\");\n");
        }
        if let Some(psn) = opts.proxy_service_name {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_PROXY_SERVICE_NAME, \"");
            out.extend_from_slice(&c_escape(psn));
            out.extend_from_slice(b"\");\n");
        }
        if let Some(up) = opts.userpwd {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_USERPWD, \"");
            out.extend_from_slice(&c_escape(up));
            out.extend_from_slice(b"\");\n");
            if opts.httpauth_basic {
                out.extend_from_slice(
                    b"  curl_easy_setopt(curl, CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);\n",
                );
            }
        }
        if opts.dirlistonly {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_DIRLISTONLY, 1L);\n");
        }
        if let Some((idx, _)) = sl.quote {
            out.extend_from_slice(
                format!("  curl_easy_setopt(curl, CURLOPT_QUOTE, slist{idx});\n").as_bytes(),
            );
        }
        if let Some((idx, _)) = sl.postquote {
            out.extend_from_slice(
                format!("  curl_easy_setopt(curl, CURLOPT_POSTQUOTE, slist{idx});\n").as_bytes(),
            );
        }
        if let Some((idx, _)) = sl.prequote {
            out.extend_from_slice(
                format!("  curl_easy_setopt(curl, CURLOPT_PREQUOTE, slist{idx});\n").as_bytes(),
            );
        }
        if let Some((idx, _)) = sl.hdr {
            out.extend_from_slice(
                format!("  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, slist{idx});\n").as_bytes(),
            );
        }
        let ua = opts.user_agent.unwrap_or(b"curl/8.23.0");
        out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_USERAGENT, \"");
        out.extend_from_slice(&c_escape(ua));
        out.extend_from_slice(b"\");\n");
        if !opts.mime_fields.is_empty() {
            let mut hdr_iter = sl.mime_part_hdrs.iter().copied();
            let emit_part_props = |out: &mut Vec<u8>, pvar: &str, sp: &LibcurlMimeSubPart, hdr_slist: Option<usize>| {
                if sp.is_file {
                    out.extend_from_slice(format!("  curl_mime_filedata({pvar}, \"").as_bytes());
                    out.extend_from_slice(&c_escape(&sp.data_or_file));
                    out.extend_from_slice(b"\");\n");
                } else {
                    out.extend_from_slice(format!("  curl_mime_data({pvar}, \"").as_bytes());
                    out.extend_from_slice(&c_escape(&sp.data_or_file));
                    out.extend_from_slice(b"\", CURL_ZERO_TERMINATED);\n");
                }
                if let Some(fnm) = &sp.filename {
                    out.extend_from_slice(format!("  curl_mime_filename({pvar}, \"").as_bytes());
                    out.extend_from_slice(&c_escape(fnm));
                    out.extend_from_slice(b"\");\n");
                }
                if let Some(enc) = &sp.encoder {
                    out.extend_from_slice(format!("  curl_mime_encoder({pvar}, \"").as_bytes());
                    out.extend_from_slice(&c_escape(enc));
                    out.extend_from_slice(b"\");\n");
                }
                if let Some(mt) = &sp.mime_type {
                    out.extend_from_slice(format!("  curl_mime_type({pvar}, \"").as_bytes());
                    out.extend_from_slice(&c_escape(mt));
                    out.extend_from_slice(b"\");\n");
                }
                if let Some(hidx) = hdr_slist {
                    out.extend_from_slice(
                        format!("  curl_mime_headers({pvar}, slist{hidx}, 1);\n  slist{hidx} = NULL;\n")
                            .as_bytes(),
                    );
                }
            };
            out.extend_from_slice(b"  mime1 = curl_mime_init(curl);\n");
            for field in opts.mime_fields {
                match field {
                    LibcurlMimeField::Single { name, part } => {
                        out.extend_from_slice(b"  part1 = curl_mime_addpart(mime1);\n");
                        let hs = if part.headers.is_empty() { None } else { hdr_iter.next() };
                        emit_part_props(&mut out, "part1", part, hs);
                        if !name.is_empty() {
                            out.extend_from_slice(b"  curl_mime_name(part1, \"");
                            out.extend_from_slice(&c_escape(name));
                            out.extend_from_slice(b"\");\n");
                        }
                    }
                    LibcurlMimeField::Multi { name, subparts } => {
                        out.extend_from_slice(b"  part1 = curl_mime_addpart(mime1);\n");
                        out.extend_from_slice(b"  mime2 = curl_mime_init(curl);\n");
                        for sp in subparts {
                            out.extend_from_slice(b"  part2 = curl_mime_addpart(mime2);\n");
                            let hs = if sp.headers.is_empty() { None } else { hdr_iter.next() };
                            emit_part_props(&mut out, "part2", sp, hs);
                        }
                        out.extend_from_slice(b"  curl_mime_subparts(part1, mime2);\n  mime2 = NULL;\n");
                        if !name.is_empty() {
                            out.extend_from_slice(b"  curl_mime_name(part1, \"");
                            out.extend_from_slice(&c_escape(name));
                            out.extend_from_slice(b"\");\n");
                        }
                    }
                }
            }
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime1);\n");
        }
        if let Some(pf) = opts.postfields {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, \"");
            out.extend_from_slice(&c_escape(pf));
            out.extend_from_slice(b"\");\n");
            out.extend_from_slice(
                format!(
                    "  curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t){});\n",
                    pf.len()
                )
                .as_bytes(),
            );
        }
        if opts.upload {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);\n");
        }
        if let Some(m) = opts.custom_request {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, \"");
            out.extend_from_slice(&c_escape(m));
            out.extend_from_slice(b"\");\n");
        }
        out.extend_from_slice(
            format!("  curl_easy_setopt(curl, CURLOPT_MAXREDIRS, {}L);\n", opts.max_redirs).as_bytes(),
        );
        if opts.insecure {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);\n");
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);\n");
        } else if any_insecure {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);\n");
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 1L);\n");
        }
        if let Some(sv) = opts.ssl_version_expr {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_SSLVERSION, (long)");
            out.extend_from_slice(sv);
            out.extend_from_slice(b");\n");
        } else if any_insecure {
            out.extend_from_slice(
                b"  curl_easy_setopt(curl, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);\n",
            );
        }
        if let Some(psv) = opts.proxy_ssl_version_expr {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_PROXY_SSLVERSION, (long)");
            out.extend_from_slice(psv);
            out.extend_from_slice(b");\n");
        }
        if opts.ftp_skip_pasv_ip {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_FTP_SKIP_PASV_IP, 1L);\n");
        }
        let inline_cookies: Vec<&[u8]> = opts
            .cookies
            .iter()
            .filter(|c| c.contains(&b'='))
            .map(|c| c.as_slice())
            .collect();
        if !inline_cookies.is_empty() {
            let joined = inline_cookies.join(&b';');
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_COOKIE, \"");
            out.extend_from_slice(&c_escape(&joined));
            out.extend_from_slice(b"\");\n");
        }
        out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);\n");
        if let Some(mf) = opts.mail_from {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_MAIL_FROM, \"");
            out.extend_from_slice(&c_escape(mf));
            out.extend_from_slice(b"\");\n");
        }
        if let Some((idx, _)) = sl.rcpt {
            out.extend_from_slice(
                format!("  curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, slist{idx});\n").as_bytes(),
            );
        }
        if let Some(sz) = opts.upload_size {
            out.extend_from_slice(
                format!("  curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t){sz});\n")
                    .as_bytes(),
            );
        }
        if let Some(ps) = opts.proto_spec.and_then(format_protocols_str) {
            out.extend_from_slice(b"  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, \"");
            out.extend_from_slice(&c_escape(&ps));
            out.extend_from_slice(b"\");\n");
        }
        out.push(b'\n');
        out.extend_from_slice(
            b"  /* Here is a list of options the curl code used that cannot get generated\n     as source easily. You may choose to either not use them or implement\n     them yourself.\n\n",
        );
        if opts.verbose {
            out.extend_from_slice(
                b"  CURLOPT_DEBUGFUNCTION was set to a function pointer\n  CURLOPT_DEBUGDATA was set to an object pointer\n",
            );
        }
        out.extend_from_slice(
            b"  CURLOPT_WRITEDATA was set to an object pointer\n  CURLOPT_WRITEFUNCTION was set to a function pointer\n  CURLOPT_READDATA was set to an object pointer\n  CURLOPT_READFUNCTION was set to a function pointer\n  CURLOPT_SEEKDATA was set to an object pointer\n  CURLOPT_SEEKFUNCTION was set to a function pointer\n  CURLOPT_HEADERFUNCTION was set to a function pointer\n  CURLOPT_HEADERDATA was set to an object pointer\n  CURLOPT_ERRORBUFFER was set to an object pointer\n  CURLOPT_STDERR was set to an object pointer\n\n  */\n\n",
        );
        out.extend_from_slice(b"  result = curl_easy_perform(curl);\n\n");
    }

    out.extend_from_slice(b"  curl_easy_cleanup(curl);\n  curl = NULL;\n");
    if any_mime {
        out.extend_from_slice(b"  curl_mime_free(mime1);\n  mime1 = NULL;\n");
        if any_multi_mime {
            out.extend_from_slice(b"  curl_mime_free(mime2);\n  mime2 = NULL;\n");
        }
    }
    for idx in 1..=slist_idx {
        out.extend_from_slice(
            format!("  curl_slist_free_all(slist{idx});\n  slist{idx} = NULL;\n").as_bytes(),
        );
    }
    out.extend_from_slice(b"\n  return (int)result;\n}\n/**** End of sample code ****/\n");
    out
}

pub fn run_rtsp(
    io: &mut dyn ProtoIo,
    uri: &[u8],
    method: &[u8],
    user_headers: &[(Vec<u8>, Option<Vec<u8>>)],
    body: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let mut req = Vec::new();
    req.extend_from_slice(method);
    req.push(b' ');
    req.extend_from_slice(uri);
    req.extend_from_slice(b" RTSP/1.0\r\nCSeq: 1\r\n");
    if !body.is_empty() {
        req.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    for (k, vopt) in user_headers {
        if let Some(v) = vopt {
            req.extend_from_slice(k);
            req.extend_from_slice(b": ");
            req.extend_from_slice(v);
            req.extend_from_slice(b"\r\n");
        }
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body);
    io.write_all(&req).map_err(|_| CURLE_SEND_ERROR)?;

    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match io.read(&mut tmp) {
            Ok(0) => return Err(CURLE_RECV_ERROR),
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(11) | Err(110) => return Err(CURLE_OPERATION_TIMEDOUT),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    };
    let hdrs = raw[..hdr_end].to_vec();
    let mut resp_body = raw[hdr_end..].to_vec();
    let mut cl = 0usize;
    for line in hdrs.split(|&b| b == b'\n') {
        let l = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(c) = l.iter().position(|&b| b == b':') {
            if trim_ascii(&l[..c]).eq_ignore_ascii_case(b"content-length") {
                cl = parse_u64_ascii(&l[c + 1..]).unwrap_or(0) as usize;
            }
        }
    }
    while resp_body.len() < cl {
        match io.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => resp_body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    resp_body.truncate(cl);
    Ok((hdrs, resp_body))
}

pub fn run_ws(
    io: &mut dyn ProtoIo,
    host_hdr: &[u8],
    uri: &[u8],
    send_msg: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let key_b64 = base64_encode(b"rustboxwskey1234");
    let mut req = Vec::new();
    req.extend_from_slice(b"GET ");
    req.extend_from_slice(uri);
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(host_hdr);
    req.extend_from_slice(b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ");
    req.extend_from_slice(&key_b64);
    req.extend_from_slice(b"\r\n\r\n");
    io.write_all(&req).map_err(|_| CURLE_SEND_ERROR)?;

    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match io.read(&mut tmp) {
            Ok(0) => return Err(CURLE_RECV_ERROR),
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(CURLE_RECV_ERROR),
        }
    };
    let hdrs = raw[..hdr_end].to_vec();
    let mut rx = raw[hdr_end..].to_vec();
    if let Some(msg) = send_msg {
        let mut frame = vec![0x81u8];
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        if msg.len() < 126 {
            frame.push(0x80 | (msg.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (idx, &b) in msg.iter().enumerate() {
            frame.push(b ^ mask[idx & 3]);
        }
        io.write_all(&frame).map_err(|_| CURLE_SEND_ERROR)?;
    }
    let mut out = Vec::new();
    loop {
        if rx.len() >= 2 {
            let fin = (rx[0] & 0x80) != 0;
            let op = rx[0] & 0x0f;
            let mut idx = 2usize;
            let mut plen = (rx[1] & 0x7f) as usize;
            if plen == 126 && rx.len() >= 4 {
                plen = u16::from_be_bytes([rx[2], rx[3]]) as usize;
                idx = 4;
            }
            if rx.len() >= idx + plen {
                if op == 8 {
                    break;
                }
                out.extend_from_slice(&rx[idx..idx + plen]);
                rx.drain(..idx + plen);
                if fin {
                    break;
                }
                continue;
            }
        }
        match io.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => rx.extend_from_slice(&tmp[..n]),
        }
    }
    Ok((hdrs, out))
}

