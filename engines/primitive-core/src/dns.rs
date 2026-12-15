// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_AAAA: u16 = 28;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvConf {
    pub nameservers: Vec<IpAddr>,
    pub search: Vec<Vec<u8>>,
    pub ndots: u8,
}

impl Default for ResolvConf {
    fn default() -> Self {
        Self {
            nameservers: Vec::new(),
            search: Vec::new(),
            ndots: 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsAnswer {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Cname(Vec<u8>),
    Ptr(Vec<u8>),
}

/// Parse a strict dotted-quad IPv4 literal (`a.b.c.d`).
pub fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    if s.is_empty() {
        return None;
    }
    let mut out = [0u8; 4];
    let mut octet_idx = 0usize;
    let mut start = 0usize;
    for i in 0..=s.len() {
        if i == s.len() || s[i] == b'.' {
            if octet_idx >= 4 {
                return None;
            }
            let part = &s[start..i];
            if part.is_empty() || part.len() > 3 {
                return None;
            }
            if part.len() > 1 && part[0] == b'0' {
                return None;
            }
            let mut val = 0u16;
            for &b in part {
                if !b.is_ascii_digit() {
                    return None;
                }
                val = val * 10 + (b - b'0') as u16;
            }
            if val > 255 {
                return None;
            }
            out[octet_idx] = val as u8;
            octet_idx += 1;
            start = i + 1;
        }
    }
    if octet_idx == 4 { Some(out) } else { None }
}

fn parse_hex_u16(s: &[u8]) -> Option<u16> {
    if s.is_empty() || s.len() > 4 {
        return None;
    }
    let mut val = 0u16;
    for &b in s {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        val = (val << 4) | (digit as u16);
    }
    Some(val)
}

fn parse_v6_groups(s: &[u8], allow_ipv4_tail: bool) -> Option<Vec<u16>> {
    if s.is_empty() {
        return Some(Vec::new());
    }
    if s.starts_with(b":") || s.ends_with(b":") {
        return None;
    }
    let parts: Vec<&[u8]> = s.split(|&b| b == b':').collect();
    let mut groups = Vec::with_capacity(parts.len() + 1);
    for (idx, &part) in parts.iter().enumerate() {
        if allow_ipv4_tail && idx + 1 == parts.len() && part.contains(&b'.') {
            let v4 = parse_ipv4(part)?;
            groups.push(u16::from_be_bytes([v4[0], v4[1]]));
            groups.push(u16::from_be_bytes([v4[2], v4[3]]));
        } else {
            groups.push(parse_hex_u16(part)?);
        }
    }
    Some(groups)
}

/// Strip an optional `%zone` suffix from an IPv6 literal, returning `(addr, zone)`.
pub fn split_ipv6_zone(s: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if let Some(pos) = s.iter().position(|&b| b == b'%') {
        if pos == 0 || pos + 1 >= s.len() {
            return None;
        }
        Some((&s[..pos], Some(&s[pos + 1..])))
    } else {
        Some((s, None))
    }
}

/// Parse an IPv6 literal (supporting `::` zero compression, optional `%zone`, and IPv4-mapped tails).
pub fn parse_ipv6(s: &[u8]) -> Option<[u8; 16]> {
    let (addr, _) = split_ipv6_zone(s)?;
    if addr.is_empty() {
        return None;
    }

    let mut words = [0u16; 8];
    if let Some(dcol) = addr.windows(2).position(|w| w == b"::") {
        let left = &addr[..dcol];
        let right = &addr[dcol + 2..];
        if left.ends_with(b":") || right.starts_with(b":") {
            return None;
        }
        if right.windows(2).any(|w| w == b"::") {
            return None;
        }
        let left_groups = parse_v6_groups(left, false)?;
        let right_groups = parse_v6_groups(right, true)?;
        if left_groups.len() + right_groups.len() >= 8 {
            return None;
        }
        for (i, &g) in left_groups.iter().enumerate() {
            words[i] = g;
        }
        let right_start = 8 - right_groups.len();
        for (i, &g) in right_groups.iter().enumerate() {
            words[right_start + i] = g;
        }
    } else {
        let groups = parse_v6_groups(addr, true)?;
        if groups.len() != 8 {
            return None;
        }
        words.copy_from_slice(&groups);
    }

    let mut out = [0u8; 16];
    for (i, &w) in words.iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&w.to_be_bytes());
    }
    Some(out)
}

pub fn parse_ip_literal(s: &[u8]) -> Option<IpAddr> {
    if let Some(v4) = parse_ipv4(s) {
        Some(IpAddr::V4(v4))
    } else {
        parse_ipv6(s).map(IpAddr::V6)
    }
}

fn split_ascii_ws(line: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < line.len() {
        while i < line.len() && line[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < line.len() && !line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i > start {
            out.push(&line[start..i]);
        }
    }
    out
}

/// Look up hostnames in `/etc/hosts`-formatted data (ASCII case-insensitive).
pub fn lookup_etc_hosts(hosts_bytes: &[u8], name: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if name.is_empty() {
        return out;
    }
    for raw_line in hosts_bytes.split(|&b| b == b'\n') {
        let line = match raw_line.iter().position(|&b| b == b'#') {
            Some(pos) => &raw_line[..pos],
            None => raw_line,
        };
        let tokens = split_ascii_ws(line);
        if tokens.len() < 2 {
            continue;
        }
        let Some(ip) = parse_ip_literal(tokens[0]) else {
            continue;
        };
        if tokens[1..].iter().any(|tok| tok.eq_ignore_ascii_case(name)) {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Parse `/etc/resolv.conf` (`nameserver`, `search`, `domain`, `options ndots:N`).
pub fn parse_resolv_conf(bytes: &[u8]) -> ResolvConf {
    let mut conf = ResolvConf::default();
    for raw_line in bytes.split(|&b| b == b'\n') {
        let comment_pos = raw_line.iter().position(|&b| b == b'#' || b == b';');
        let line = match comment_pos {
            Some(pos) => &raw_line[..pos],
            None => raw_line,
        };
        let tokens = split_ascii_ws(line);
        if tokens.is_empty() {
            continue;
        }
        match tokens[0] {
            b"nameserver" => {
                if tokens.len() >= 2 {
                    if let Some(ip) = parse_ip_literal(tokens[1]) {
                        conf.nameservers.push(ip);
                    }
                }
            }
            b"search" => {
                conf.search.clear();
                for &dom in &tokens[1..] {
                    conf.search.push(dom.to_vec());
                }
            }
            b"domain" => {
                if tokens.len() >= 2 {
                    conf.search.clear();
                    conf.search.push(tokens[1].to_vec());
                }
            }
            b"options" => {
                for &opt in &tokens[1..] {
                    if let Some(val_bytes) = opt.strip_prefix(b"ndots:") {
                        if !val_bytes.is_empty() && val_bytes.iter().all(|b| b.is_ascii_digit()) {
                            let mut v = 0u32;
                            for &b in val_bytes {
                                v = v.saturating_mul(10).saturating_add((b - b'0') as u32);
                                if v > 255 {
                                    v = 255;
                                }
                            }
                            conf.ndots = v as u8;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    conf
}

fn encode_dns_name(name: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
    if name == b"." || name.is_empty() {
        out.push(0);
        return Ok(());
    }
    let trimmed = name.strip_suffix(b".").unwrap_or(name);
    let mut total_wire_len = 1usize; // trailing 0 byte
    for label in trimmed.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return Err(());
        }
        total_wire_len += 1 + label.len();
        if total_wire_len > 255 {
            return Err(());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    Ok(())
}

/// Encode an RFC 1035 standard DNS query packet (`RD=1`, `QCLASS=IN`).
pub fn encode_dns_query(id: u16, name: &[u8], qtype: u16) -> Result<Vec<u8>, ()> {
    let mut pkt = Vec::with_capacity(12 + name.len() + 6);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    encode_dns_name(name, &mut pkt)?;
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

fn read_u16_be(pkt: &[u8], off: usize) -> Result<u16, ()> {
    if off + 2 > pkt.len() {
        return Err(());
    }
    Ok(u16::from_be_bytes([pkt[off], pkt[off + 1]]))
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Result<(Vec<u8>, usize), ()> {
    const MAX_PTR_HOPS: usize = 64;
    let mut cur = start;
    let mut next_after_name: Option<usize> = None;
    let mut hops = 0usize;
    let mut out = Vec::new();
    let mut wire_len = 0usize;

    loop {
        if cur >= pkt.len() {
            return Err(());
        }
        let len = pkt[cur];
        if len == 0 {
            wire_len += 1;
            if wire_len > 255 {
                return Err(());
            }
            if next_after_name.is_none() {
                next_after_name = Some(cur + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if cur + 1 >= pkt.len() {
                return Err(());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[cur + 1] as usize);
            if ptr >= pkt.len() {
                return Err(());
            }
            if next_after_name.is_none() {
                next_after_name = Some(cur + 2);
            }
            hops += 1;
            if hops > MAX_PTR_HOPS {
                return Err(());
            }
            cur = ptr;
        } else if (len & 0xC0) != 0 {
            return Err(());
        } else {
            let llen = len as usize;
            if cur + 1 + llen > pkt.len() {
                return Err(());
            }
            wire_len += 1 + llen;
            if wire_len > 255 {
                return Err(());
            }
            if !out.is_empty() {
                out.push(b'.');
            }
            let label = &pkt[cur + 1..cur + 1 + llen];
            // A dotted name would conflate an embedded dot with a label boundary.
            if label.contains(&b'.') {
                return Err(());
            }
            out.extend_from_slice(label);
            cur += 1 + llen;
        }
    }

    Ok((out, next_after_name.unwrap_or(cur)))
}

/// Decode an RFC 1035 DNS response packet with bounded compression pointer traversal.
pub fn decode_dns_response(pkt: &[u8], expected_id: u16) -> Result<Vec<DnsAnswer>, ()> {
    Ok(decode_dns_response_inner(pkt, expected_id, None)?
        .into_iter()
        .map(|r| r.answer)
        .collect())
}

/// Decode a DNS response strictly bound to the expected TXID, question name/type, and answer owner chain.
pub fn decode_dns_response_checked(
    pkt: &[u8],
    expected_id: u16,
    expected_qname: &[u8],
    expected_qtype: u16,
) -> Result<Vec<DnsAnswer>, ()> {
    Ok(
        decode_records(pkt, expected_id, expected_qname, expected_qtype)?
            .into_iter()
            .map(|r| r.answer)
            .collect(),
    )
}

pub struct Record {
    pub owner: Vec<u8>,
    pub ttl: u32,
    pub answer: DnsAnswer,
}

pub fn decode_records(pkt: &[u8], id: u16, name: &[u8], kind: u16) -> Result<Vec<Record>, ()> {
    decode_dns_response_inner(pkt, id, Some((name, kind)))
}

fn trim_dns_dots(name: &[u8]) -> &[u8] {
    name.strip_suffix(b".").unwrap_or(name)
}

fn dns_names_eq(a: &[u8], b: &[u8]) -> bool {
    trim_dns_dots(a).eq_ignore_ascii_case(trim_dns_dots(b))
}

fn decode_dns_response_inner(
    pkt: &[u8],
    expected_id: u16,
    expected_q: Option<(&[u8], u16)>,
) -> Result<Vec<Record>, ()> {
    if pkt.len() < 12 {
        return Err(());
    }
    let id = read_u16_be(pkt, 0)?;
    if id != expected_id {
        return Err(());
    }
    let flags = read_u16_be(pkt, 2)?;
    if (flags & 0x8000) == 0 {
        return Err(());
    }
    let rcode = flags & 0x000F;
    if rcode != 0 && rcode != 3 {
        return Err(());
    }

    let qdcount = read_u16_be(pkt, 4)? as usize;
    let ancount = read_u16_be(pkt, 6)? as usize;
    if expected_q.is_some() && qdcount != 1 {
        return Err(());
    }
    let mut off = 12usize;

    let mut valid_owners: Vec<Vec<u8>> = Vec::new();
    for qi in 0..qdcount {
        let (qname, next_off) = decode_dns_name(pkt, off)?;
        if next_off + 4 > pkt.len() {
            return Err(());
        }
        let qtype = read_u16_be(pkt, next_off)?;
        let qclass = read_u16_be(pkt, next_off + 2)?;
        if let Some((exp_name, exp_qtype)) = expected_q {
            if qi != 0 || qclass != 1 || qtype != exp_qtype || !dns_names_eq(&qname, exp_name) {
                return Err(());
            }
            valid_owners.push(trim_dns_dots(exp_name).to_vec());
        }
        off = next_off + 4;
    }

    if ancount > (pkt.len() - off) / 11 {
        return Err(());
    }
    let mut answers = Vec::with_capacity(ancount);
    for _ in 0..ancount {
        let (owner, next_off) = decode_dns_name(pkt, off)?;
        if next_off + 10 > pkt.len() {
            return Err(());
        }
        let rtype = read_u16_be(pkt, next_off)?;
        let rclass = read_u16_be(pkt, next_off + 2)?;
        let rdlength = read_u16_be(pkt, next_off + 8)? as usize;
        let rdata_off = next_off + 10;
        if rdata_off + rdlength > pkt.len() {
            return Err(());
        }
        let rdata = &pkt[rdata_off..rdata_off + rdlength];
        let owner_allowed = expected_q.is_none()
            || valid_owners
                .iter()
                .any(|allowed| dns_names_eq(&owner, allowed));
        if rclass == 1 && owner_allowed {
            let ttl = crate::byte_io::read_u32_be(pkt, next_off + 4);
            let push = |answer| answers.push(Record { owner, ttl, answer });
            match rtype {
                QTYPE_A => {
                    if rdlength != 4 {
                        return Err(());
                    }
                    if expected_q.is_none_or(|(_, qt)| qt == QTYPE_A) {
                        push(DnsAnswer::A([rdata[0], rdata[1], rdata[2], rdata[3]]));
                    }
                }
                QTYPE_AAAA => {
                    if rdlength != 16 {
                        return Err(());
                    }
                    if expected_q.is_none_or(|(_, qt)| qt == QTYPE_AAAA) {
                        let mut ip = [0u8; 16];
                        ip.copy_from_slice(rdata);
                        push(DnsAnswer::Aaaa(ip));
                    }
                }
                QTYPE_CNAME => {
                    let (name, end_off) = decode_dns_name(pkt, rdata_off)?;
                    if end_off != rdata_off + rdlength {
                        return Err(());
                    }
                    if valid_owners.len() < 8 {
                        valid_owners.push(trim_dns_dots(&name).to_vec());
                    }
                    push(DnsAnswer::Cname(name));
                }
                QTYPE_PTR => {
                    let (name, end_off) = decode_dns_name(pkt, rdata_off)?;
                    if end_off != rdata_off + rdlength {
                        return Err(());
                    }
                    if expected_q.is_none_or(|(_, qt)| qt == QTYPE_PTR) {
                        push(DnsAnswer::Ptr(name));
                    }
                }
                _ => {}
            }
        }
        off = rdata_off + rdlength;
    }

    Ok(answers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn parses_ipv4_and_ipv6_literals() {
        assert_eq!(parse_ipv4(b"127.0.0.1"), Some([127, 0, 0, 1]));
        assert_eq!(parse_ipv4(b"0.0.0.0"), Some([0, 0, 0, 0]));
        assert_eq!(parse_ipv4(b"255.255.255.255"), Some([255, 255, 255, 255]));
        assert_eq!(parse_ipv4(b"01.2.3.4"), None);
        assert_eq!(parse_ipv4(b"256.0.0.1"), None);
        assert_eq!(parse_ipv4(b"1.2.3"), None);

        assert_eq!(parse_ipv6(b"::"), Some([0u8; 16]));
        assert_eq!(
            parse_ipv6(b"::1"),
            Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(
            parse_ipv6(b"2001:db8::1"),
            Some([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(
            parse_ipv6(b"fe80::1%eth0"),
            Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(
            parse_ipv6(b"::ffff:192.0.2.128"),
            Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 128])
        );
        assert_eq!(parse_ipv6(b"1::2::3"), None);
        assert_eq!(parse_ipv6(b":::"), None);
        assert_eq!(parse_ipv6(b"fe80::1%"), None);
    }

    #[test]
    fn parses_etc_hosts_and_resolv_conf() {
        let hosts = b"# comment\n\
            127.0.0.1 localhost localhost.localdomain\n\
            ::1 localhost ip6-localhost\n\
            10.0.0.5 api.internal # inline comment\n";
        assert_eq!(
            lookup_etc_hosts(hosts, b"LOCALHOST"),
            vec![
                IpAddr::V4([127, 0, 0, 1]),
                IpAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            ]
        );
        assert_eq!(
            lookup_etc_hosts(hosts, b"api.internal"),
            vec![IpAddr::V4([10, 0, 0, 5])]
        );

        let resolv = b"; generated\n\
            domain legacy.lan\n\
            search corp.local svc.local\n\
            nameserver 1.1.1.1\n\
            nameserver 2606:4700:4700::1111\n\
            options timeout:2 ndots:5\n";
        let parsed = parse_resolv_conf(resolv);
        assert_eq!(
            parsed.nameservers,
            vec![
                IpAddr::V4([1, 1, 1, 1]),
                IpAddr::V6([
                    0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11
                ]),
            ]
        );
        assert_eq!(
            parsed.search,
            vec![b"corp.local".to_vec(), b"svc.local".to_vec()]
        );
        assert_eq!(parsed.ndots, 5);
    }

    #[test]
    fn wire_dns_query_and_response_roundtrip() {
        let query = encode_dns_query(0x1234, b"www.example.com", QTYPE_A).unwrap();
        assert_eq!(query[0..2], [0x12, 0x34]);
        assert_eq!(query[2..4], [0x01, 0x00]); // RD=1
        assert_eq!(query[4..6], [0x00, 0x01]); // QDCOUNT=1

        // Build response echoing question + CNAME (compressed pointer to example.com) + A record
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x02; // ANCOUNT=2

        // Answer 1: pointer to QNAME at offset 12 (0xC00C), CNAME -> alias.example.com (using pointer 0xC010 to example.com)
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_CNAME.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes()); // rdlength: 5 + "alias" + 2 ptr bytes = 8
        resp.push(5);
        resp.extend_from_slice(b"alias");
        resp.extend_from_slice(&[0xC0, 0x10]); // offset 16 = "example.com"

        // Answer 2: A record 93.184.216.34
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&300u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[93, 184, 216, 34]);

        let answers = decode_dns_response(&resp, 0x1234).unwrap();
        assert_eq!(
            answers,
            vec![
                DnsAnswer::Cname(b"alias.example.com".to_vec()),
                DnsAnswer::A([93, 184, 216, 34]),
            ]
        );

        // Checked decoder accepts matching QNAME + CNAME chain, rejects spoofed question or foreign owner
        let checked =
            decode_dns_response_checked(&resp, 0x1234, b"www.example.com", QTYPE_A).unwrap();
        assert_eq!(checked.len(), 2);
        assert!(decode_dns_response_checked(&resp, 0x1234, b"evil.com", QTYPE_A).is_err());

        // Inject an unrelated A record owned by attacker.invalid into an empty response
        let mut spoof = query.clone();
        spoof[2] = 0x81;
        spoof[3] = 0x80;
        spoof[7] = 0x01;
        spoof.extend_from_slice(&[8]);
        spoof.extend_from_slice(b"attacker");
        spoof.extend_from_slice(&[0]);
        spoof.extend_from_slice(&QTYPE_A.to_be_bytes());
        spoof.extend_from_slice(&1u16.to_be_bytes());
        spoof.extend_from_slice(&60u32.to_be_bytes());
        spoof.extend_from_slice(&4u16.to_be_bytes());
        spoof.extend_from_slice(&[1, 2, 3, 4]);
        let filtered =
            decode_dns_response_checked(&spoof, 0x1234, b"www.example.com", QTYPE_A).unwrap();
        assert!(filtered.is_empty());

        // Self-referential pointer loop must fail safely
        let mut loop_pkt = query;
        loop_pkt[2] = 0x81;
        loop_pkt[7] = 0x01;
        loop_pkt.extend_from_slice(&[0xC0, loop_pkt.len() as u8]);
        assert!(decode_dns_response(&loop_pkt, 0x1234).is_err());
    }
}
