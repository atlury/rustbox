// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{string::String, vec::Vec};
use rustbox_core::{
    dns,
    hostid::{format_hostid, hostid_from_file},
};
use rustbox_sys::primitives::{Access, DnsPeer, Sys};

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let opts = options(args, &[], false, &[])?;
    if opts.info(b"hostid\nPrint the machine's numeric identifier in hexadecimal.\n")? {
        return Ok(());
    }
    if !opts.operands.is_empty() {
        return Err("hostid: extra operand".into());
    }
    let sys = Sys::confine(Access::NamedInputs)?;
    let id = if let Some(id) = read_id()? {
        stream::confine(&[])?;
        id
    } else {
        let name = sys
            .uname()
            .map_err(|e| alloc::format!("hostid: uname: Linux errno {e}"))?
            .nodename;
        let literal = dns::parse_ipv4(&name);
        let hosts = if literal.is_none() {
            optional_regular("/etc/hosts")?
        } else {
            Vec::new()
        };
        let v4 = literal.or_else(|| {
            dns::lookup_etc_hosts(&hosts, &name)
                .into_iter()
                .find_map(|addr| match addr {
                    dns::IpAddr::V4(a) => Some(a),
                    _ => None,
                })
        });
        let addr = if let Some(a) = v4 {
            stream::confine(&[])?;
            Some(a)
        } else {
            lookup(&name, &sys)?
        };
        addr.map_or(0, |a| u32::from_ne_bytes(a).rotate_left(16))
    };
    write_fd(1, &format_hostid(id))
}

fn read_id() -> Result<Option<u32>, String> {
    let Some(file) = stream::database_input(b"/etc/hostid", true, "/etc/hostid")? else {
        return Ok(None);
    };
    if file.regular_size()?.unwrap_or(0) < 4 {
        return Ok(None);
    }
    let reader = file.open()?;
    let mut bytes = [0; 4];
    let mut at = 0;
    while at < bytes.len() {
        let n = reader.read(&mut bytes[at..])?;
        if n == 0 {
            return Err("hostid: truncated /etc/hostid".into());
        }
        at += n;
    }
    Ok(hostid_from_file(&bytes))
}

fn lookup(name: &[u8], sys: &Sys) -> Result<Option<[u8; 4]>, String> {
    let conf = configuration()?;
    let ids = query_ids(sys)?;
    let mut peers = peers(&conf)?;
    Ok(
        resolve(name, &conf, &ids, &mut peers, dns::QTYPE_A).and_then(|(_, answers)| {
            answers.into_iter().find_map(|a| match a {
                dns::DnsAnswer::A(b) => Some(b),
                _ => None,
            })
        }),
    )
}

pub(super) fn optional_regular(path: &str) -> Result<Vec<u8>, String> {
    let Some(file) = stream::database_input(path.as_bytes(), true, path)? else {
        return Ok(Vec::new());
    };
    // Check the pin before reopening. A FIFO could wait forever for a writer.
    if file.regular_size()?.is_none() {
        return Err(alloc::format!("expected regular file: {path}"));
    }
    rustbox_sys::primitives::read_contents(file.open()?)
        .map_err(|e| alloc::format!("read {path}: Linux errno {e}"))
}

pub(super) fn configuration() -> Result<dns::ResolvConf, String> {
    Ok(dns::parse_resolv_conf(&optional_regular("/etc/resolv.conf")?))
}

pub(super) fn query_ids(sys: &Sys) -> Result<[u8; 14], String> {
    let mut ids = [0; 14];
    sys.random_bytes(&mut ids)
        .map_err(|e| alloc::format!("DNS query ID: Linux errno {e}"))?;
    Ok(ids)
}
pub(super) fn peers(conf: &dns::ResolvConf) -> Result<Vec<DnsPeer>, String> {
    let mut servers: Vec<core::net::IpAddr> = conf
        .nameservers
        .iter()
        .take(3)
        .map(|a| match a {
            dns::IpAddr::V4(b) => (*b).into(),
            dns::IpAddr::V6(b) => (*b).into(),
        })
        .collect();
    if servers.is_empty() {
        servers.push([127, 0, 0, 1].into());
    }
    DnsPeer::prepare(&servers)
}
pub(super) fn resolve(
    name: &[u8],
    conf: &dns::ResolvConf,
    ids: &[u8; 14],
    peers: &mut [DnsPeer],
    qtype: u16,
) -> Option<(Vec<u8>, Vec<dns::DnsAnswer>)> {
    let mut names = Vec::new();
    let absolute = name.ends_with(b".");
    let bare_first =
        absolute || name.iter().filter(|&&b| b == b'.').count() >= usize::from(conf.ndots);
    if bare_first {
        names.push(name.to_vec());
    }
    if !absolute {
        for suffix in conf.search.iter().filter(|s| s.as_slice() != b".").take(6) {
            let mut full = name.to_vec();
            full.push(b'.');
            full.extend(suffix);
            names.push(full);
        }
    }
    if !bare_first {
        names.push(name.to_vec());
    }
    for (name, wire_id) in names.iter().zip(ids.chunks_exact(2)) {
        let id = u16::from_ne_bytes([wire_id[0], wire_id[1]]);
        for peer in peers.iter_mut() {
            if let Some((0, records)) =
                question(name, id, qtype, core::slice::from_mut(peer), false)
                && records
                    .iter()
                    .any(|r| matches!(r.answer, dns::DnsAnswer::A(_) | dns::DnsAnswer::Aaaa(_)))
            {
                return Some((
                    name.clone(),
                    records.into_iter().map(|r| r.answer).collect(),
                ));
            }
        }
    }
    None
}

pub(super) fn question(
    name: &[u8],
    id: u16,
    kind: u16,
    peers: &mut [DnsPeer],
    tcp: bool,
) -> Option<(u8, Vec<dns::Record>)> {
    let packet = dns::encode_dns_query(id, name, kind).ok()?;
    for peer in peers {
        let Some(reply) = (if tcp {
            peer.query_tcp(&packet)
        } else {
            peer.query(&packet)
        }) else {
            continue;
        };
        if reply.len() >= 12
            && reply[2] & 0x7a == 0
            && let Ok(records) = dns::decode_records(&reply, id, name, kind)
        {
            return Some((reply[3] & 15, records));
        }
    }
    None
}
