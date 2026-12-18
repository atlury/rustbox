// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit DNS questions over the connected resolver shared with hostid.
use super::{hostid, stream, write_fd};
use alloc::{
    format,
    string::{String, ToString},
};
use core::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use rustbox_core::dns::{self, DnsAnswer, QTYPE_A, QTYPE_AAAA, QTYPE_CNAME, QTYPE_PTR};
use rustbox_sys::primitives::{Access, Sys};

fn kind(s: &[u8]) -> Option<u16> {
    [
        (b"A".as_slice(), QTYPE_A),
        (b"AAAA", QTYPE_AAAA),
        (b"CNAME", QTYPE_CNAME),
        (b"PTR", QTYPE_PTR),
    ]
    .into_iter()
    .find(|(k, _)| s.eq_ignore_ascii_case(k))
    .map(|(_, v)| v)
}
fn reverse(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(a) => {
            let mut name = String::new();
            for b in a.octets().iter().rev() {
                let _ = write!(name, "{:x}.{:x}.", b & 15, b >> 4);
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}
fn domain(name: &[u8]) -> Result<&str, String> {
    if name
        .iter()
        .any(|c| !c.is_ascii_alphanumeric() && !b"._-*".contains(c))
    {
        return Err("unsupported name".into());
    }
    core::str::from_utf8(name).map_err(|_| "invalid domain".into())
}

pub fn run(cmd: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let dig = cmd == b"dig";
    let host = cmd == b"host";
    let (mut server, mut name, mut q) = (None, None, None);
    let (mut short, mut tcp, mut ptr) = (false, false, false);
    let mut args = args.iter().copied();
    const HELP: &[u8] = b"dig [@SERVER] [+short] [+tcp] [-x] NAME [TYPE]\nhost [-T] [-t TYPE] NAME [SERVER]\nnslookup [-type=TYPE] NAME [SERVER]\nTYPE is A, AAAA, CNAME or PTR. Use numeric servers.\n";
    while let Some(a) = args.next() {
        match a {
            b"--help" => return write_fd(1, HELP),
            b"+short" if dig => short = true,
            b"+tcp" if dig => tcp = true,
            b"-T" if host => tcp = true,
            b"-x" if dig => ptr = true,
            b"-t" if (dig || host) && q.is_none() => {
                q = Some(args.next().and_then(kind).ok_or("expected query type")?)
            }
            _ if dig && a.starts_with(b"@") && server.is_none() => server = Some(&a[1..]),
            _ if cmd == b"nslookup" && a.starts_with(b"-type=") && q.is_none() => {
                q = Some(kind(&a[6..]).ok_or("unsupported query type")?)
            }
            _ if a.starts_with(b"-") || a.starts_with(b"+") => {
                return Err("unsupported lookup option".into());
            }
            _ if name.is_none() => name = Some(a),
            _ if dig && q.is_none() => q = Some(kind(a).ok_or("unsupported query type")?),
            _ if !dig && server.is_none() => server = Some(a),
            _ => return Err("unexpected argument".into()),
        }
    }
    let literal = |b: &[u8]| {
        core::str::from_utf8(b)
            .ok()
            .and_then(|s| s.parse::<IpAddr>().ok())
    };
    let raw = name.filter(|s| !s.is_empty()).ok_or("missing name")?;
    let reversed;
    let name = if ptr || (!dig && q.is_none() && literal(raw).is_some()) {
        if q.is_some() {
            return Err("conflicting reverse query type".into());
        }
        reversed = reverse(literal(raw).ok_or("invalid address")?);
        q = Some(QTYPE_PTR);
        reversed.as_bytes()
    } else {
        domain(raw)?;
        raw
    };
    let kinds = if let Some(v) = &q {
        core::slice::from_ref(v)
    } else if dig {
        &[QTYPE_A][..]
    } else {
        &[QTYPE_A, QTYPE_AAAA][..]
    };
    let sys = Sys::confine(Access::NamedInputs)?;
    let ids = hostid::query_ids(&sys)?;
    let conf = if let Some(server) = server {
        dns::ResolvConf {
            nameservers: alloc::vec![
                dns::parse_ip_literal(server).ok_or("expected numeric DNS server")?
            ],
            ..Default::default()
        }
    } else {
        hostid::configuration()?
    };
    let mut peers = hostid::peers(&conf)?;
    let mut output = String::new();
    let mut found = false;
    for (&ty, id) in kinds.iter().zip(ids.chunks_exact(2)) {
        let (status, records) = hostid::question(
            name,
            u16::from_ne_bytes([id[0], id[1]]),
            ty,
            &mut peers,
            tcp,
        )
        .ok_or("no valid DNS response")?;
        if dig && !short {
            let _ = writeln!(
                output,
                ";; status: {}",
                if status == 3 { "NXDOMAIN" } else { "NOERROR" }
            );
        }
        if status == 3 {
            break;
        }
        for r in records {
            let owner = domain(&r.owner)?;
            let (label, value, phrase) = match r.answer {
                DnsAnswer::A(a) => ("A", Ipv4Addr::from(a).to_string(), "has address"),
                DnsAnswer::Aaaa(a) => ("AAAA", Ipv6Addr::from(a).to_string(), "has IPv6 address"),
                DnsAnswer::Cname(a) => ("CNAME", format!("{}.", domain(&a)?), "is an alias for"),
                DnsAnswer::Ptr(a) => ("PTR", format!("{}.", domain(&a)?), "domain name pointer"),
            };
            found = true;
            let _ = if short {
                writeln!(output, "{value}")
            } else if dig {
                writeln!(output, "{owner}.\t{}\tIN\t{label}\t{value}", r.ttl)
            } else if host {
                writeln!(output, "{owner} {phrase} {value}")
            } else if matches!(label, "A" | "AAAA") {
                writeln!(output, "Name:\t{owner}\nAddress: {value}")
            } else {
                writeln!(output, "{owner}\t{label} = {value}")
            };
        }
    }
    write_fd(1, output.as_bytes())?;
    if !found && !dig {
        write_fd(2, b"no DNS answer\n")?;
        stream::exit(1)
    }
    Ok(())
}
