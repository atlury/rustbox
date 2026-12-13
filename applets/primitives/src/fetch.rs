// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-source GETs. Publish named files only after the complete exchange.
use super::{options, stream, write_fd};
use alloc::{format, string::String, vec, vec::Vec};
use core::net::IpAddr;
use rustbox_core::{
    digest::{self, Sha256},
    dns,
    limits::ResourceBudget,
};
use rustbox_fetch::{
    http_client::{
        BodyDisposition, HttpError, HttpTransport, ParsedUrl, RedirectRelation, RequestSpec,
        Scheme, build_http11_request, execute_http11_exchange, resolve_redirect_url,
    },
    tls13::{Tls13ClientStream, TlsConfig, TlsIo, TlsTrustStore},
};
use rustbox_sys::primitives::{Access, Sys, WebStream, read_limited};

struct Socket(WebStream);
impl TlsIo for Socket {
    fn read(&mut self, b: &mut [u8]) -> Result<usize, i32> {
        self.0.read(b)
    }
    fn write_all(&mut self, b: &[u8]) -> Result<(), i32> {
        self.0.write_all(b)
    }
}
enum Client {
    Plain(WebStream),
    Tls(Tls13ClientStream<Socket>),
}
impl HttpTransport for Client {
    fn read(&mut self, b: &mut [u8]) -> Result<usize, HttpError> {
        match self {
            Self::Plain(s) => s.read(b).map_err(HttpError::Io),
            Self::Tls(s) => s.read(b).map_err(HttpError::Tls),
        }
    }
    fn write_all(&mut self, b: &[u8]) -> Result<(), HttpError> {
        match self {
            Self::Plain(s) => s.write_all(b).map_err(HttpError::Io),
            Self::Tls(s) => s.write_all(b).map_err(HttpError::Tls),
        }
    }
}
fn addresses(sys: &Sys, host: &[u8]) -> Result<Vec<IpAddr>, String> {
    let parse = |s: &[u8]| core::str::from_utf8(s).ok()?.parse::<IpAddr>().ok();
    if let Some(ip) = parse(host) {
        return Ok(vec![ip]);
    }
    if host.is_empty()
        || host.starts_with(b"-")
        || host
            .iter()
            .any(|b| !b.is_ascii_alphanumeric() && !b".-".contains(b))
    {
        return Err("invalid hostname".into());
    }
    let hosts = Sys::named_read(b"/etc/hosts").unwrap_or_default();
    let mut addrs: Vec<_> = dns::lookup_etc_hosts(&hosts, host)
        .into_iter()
        .map(|ip| match ip {
            dns::IpAddr::V4(a) => IpAddr::from(a),
            dns::IpAddr::V6(a) => IpAddr::from(a),
        })
        .collect();
    if addrs.is_empty() {
        for v6 in [false, true] {
            if let Ok((0, text)) = sys.lookup_addresses(host, v6) {
                addrs.extend(text.split(|&b| b == b'\n').filter_map(parse).take(4));
            }
        }
    }
    if addrs.is_empty() {
        return Err("host lookup failed".into());
    }
    Ok(addrs)
}

pub fn run(cmd: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let wget = cmd == b"wget";
    let p = options(
        args,
        if wget {
            &[
                (b'O', b"output-document"),
                (b'q', b"quiet"),
                (250, b"ca-certificate"),
                (251, b"sha256"),
            ]
        } else {
            &[
                (b'o', b"output"),
                (b'f', b"fail"),
                (b'L', b"location"),
                (b's', b"silent"),
                (b'S', b"show-error"),
                (250, b"cacert"),
                (251, b"sha256"),
            ]
        },
        false,
        b"oO\xfa\xfb",
    )?;
    const HELP:&[u8]=b"curl [-fsSL] [-o FILE] [--cacert FILE] [--sha256 HEX] URL\nwget [-q] -O FILE [--ca-certificate FILE] [--sha256 HEX] URL\nUse - for stdout. Digest checks require a named output.\n";
    if p.info(HELP)? {
        return Ok(());
    }
    let [raw] = p.operands.as_slice() else {
        return Err("expected one source URL".into());
    };
    let mut out = None;
    let mut ca = None;
    let mut digest = None;
    for (k, v) in p.values {
        let dest = match k {
            250 => &mut ca,
            251 => &mut digest,
            _ => &mut out,
        };
        if dest.replace(v).is_some() {
            return Err("repeated download option".into());
        }
    }
    if wget && out.is_none() {
        return Err("wget requires -O FILE".into());
    }
    let out = out.filter(|s| *s != b"-");
    let expected = if let Some(hex) = digest {
        if out.is_none() {
            return Err("digest checks require a named output".into());
        }
        Some(
            digest::decode_hex(hex)
                .filter(|d| d.len() == 32)
                .ok_or("expected SHA-256 hex")?,
        )
    } else {
        None
    };
    let sys = Sys::confine(Access::NamedInputs)?;
    let mut url = ParsedUrl::parse(raw).map_err(|_| "invalid URL")?;
    if url.userinfo.is_some() {
        return Err("URL credentials unsupported".into());
    }
    let follow = wget || p.flags.contains(&b'L');
    if ca.is_some() && !follow && url.scheme != Scheme::Https {
        return Err("CA certificates require HTTPS".into());
    }
    let result = WebStream::publish(out, |fd| {
        let mut cached_store: Option<TlsTrustStore> = None;
        for hop in 0..=10 {
            let mut random = [0; 64];
            let tls = if url.scheme == Scheme::Https {
                sys.random_bytes(&mut random)
                    .map_err(|_| "cannot read randomness")?;
                if cached_store.is_none() {
                    let roots = stream::Operand::explicit(
                        ca.unwrap_or(b"/etc/ssl/certs/ca-certificates.crt"),
                    );
                    let ca_pem = read_limited(roots.open()?, 4 << 20)
                        .map_err(|_| "cannot read CA certificates")?;
                    cached_store = Some(TlsTrustStore::from_pem(&ca_pem));
                }
                let now = Sys::wall_time().map_err(|_| "cannot read clock")?.0;
                Some(TlsConfig {
                    server_name: url.host.clone(),
                    ca_pem: Vec::new(),
                    now_unix_sec: now,
                    alpn: vec![b"http/1.1".to_vec()],
                })
            } else {
                None
            };
            let request = build_http11_request(&RequestSpec {
                method: b"GET",
                url: &url,
                user_agent: b"Rustbox/1",
                referer: None,
                basic_auth: None,
                range_from: None,
                extra_headers: &[],
                body: None,
                default_content_type: None,
            })
            .map_err(|_| "invalid request")?;
            let ips = addresses(&sys, &url.host)?;
            let next = WebStream::download(&ips, url.port, fd, |socket| {
                let mut client = if let Some(tls) = tls {
                    Client::Tls(
                        Tls13ClientStream::connect_with_store(Socket(socket), &tls, cached_store.as_ref(), &random)
                            .map_err(|e| format!("TLS: {e:?}"))?,
                    )
                } else {
                    Client::Plain(socket)
                };
                let mut hash = expected.as_ref().map(|_| Sha256::new());
                let mut budget = ResourceBudget::new(1u64 << 32, 1, 256, 1);
                let mut redirect = None;
                let response = execute_http11_exchange(
                    &mut client,
                    &request,
                    false,
                    &mut budget,
                    |head| {
                        if follow && matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                            let mut values = head
                                .headers
                                .iter()
                                .filter(|(k, _)| k.eq_ignore_ascii_case(b"location"));
                            if let Some((_, loc)) = values.next()
                                && values.next().is_none()
                            {
                                redirect = Some(loc.clone());
                            }
                            // End this connection at the headers. No intermediate body is delivered.
                            return Err(HttpError::HttpStatus(head.status));
                        }
                        if !(200..300).contains(&head.status)
                            && (wget || p.flags.contains(&b'f') || out.is_some())
                        {
                            Err(HttpError::HttpStatus(head.status))
                        } else {
                            Ok(BodyDisposition::Deliver)
                        }
                    },
                    |chunk| {
                        if let Some(hash) = &mut hash {
                            hash.update_mut(chunk)
                        }
                        write_fd(1, chunk).map_err(|_| HttpError::Io(5))
                    },
                );
                if redirect.is_some() {
                    return Ok(redirect);
                }
                response.map_err(|e| format!("HTTP: {e:?}"))?;
                if let (Some(h), Some(expected)) = (hash, &expected)
                    && h.finalize().as_slice() != expected
                {
                    return Err("SHA-256 mismatch".into());
                }
                Ok(None)
            })?;
            let Some(loc) = next else {
                return Ok(());
            };
            if hop == 10 {
                break;
            }
            let (dest, relation) =
                resolve_redirect_url(&url, &loc).map_err(|_| "invalid redirect")?;
            if relation == RedirectRelation::SchemeDowngrade {
                return Err("refusing redirect".into());
            }
            url = dest;
        }
        Err("too many redirects".into())
    });
    if result.is_err()
        && (p.flags.contains(&b'q') || p.flags.contains(&b's') && !p.flags.contains(&b'S'))
    {
        stream::exit(1)
    }
    result
}
