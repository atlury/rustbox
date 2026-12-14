// SPDX-License-Identifier: GPL-3.0-or-later
//! nf_tables input hook and terminal verdicts (linux/netfilter/nf_tables.h).
use super::{ACK, Bus, CREATE_EXCLUSIVE, DUMP, attr, field, text, u16le, write_fd};
use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;

fn nested(key: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    attr(&mut out, key | 0x8000, data);
    out
}

fn number(buf: &mut Vec<u8>, key: u16, n: u32) {
    attr(buf, key, &n.to_be_bytes());
}

// The kernel may emit nested attributes without NLA_F_NESTED.
fn get(data: &[u8], key: u16) -> Result<&[u8], String> {
    field(data, key)?
        .or(field(data, key | 0x8000)?)
        .ok_or("missing nft attribute".into())
}
fn integer(data: &[u8], key: u16) -> Result<u32, String> {
    Ok(u32::from_be_bytes(
        get(data, key)?
            .try_into()
            .map_err(|_| "invalid nft number")?,
    ))
}

fn verdict(code: u32) -> Result<&'static str, String> {
    match code {
        0 => Ok("drop"),
        1 => Ok("accept"),
        _ => Err("unsupported nft verdict".into()),
    }
}

fn hook(data: &mut Vec<u8>, spec: &[&[u8]]) -> Result<(), String> {
    if spec.is_empty() {
        return Ok(()); // ordinary chain
    }
    if spec.len() > 32 || spec.iter().any(|s| s.len() > 128) {
        return Err("invalid input chain".into());
    }
    let raw = spec.join(&b' ');
    let body = text(&raw)?
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or("expected braced chain declaration")?;
    let mut clauses = body.split(';');
    let words: Vec<_> = clauses
        .next()
        .unwrap_or_default()
        .split_ascii_whitespace()
        .collect();
    if !matches!(
        words.as_slice(),
        [
            "type",
            "filter",
            "hook",
            "input",
            "priority",
            "0" | "filter"
        ]
    ) {
        return Err("expected filter input hook at priority 0".into());
    }
    let policy = match clauses.next().map(str::trim) {
        None | Some("") => None,
        Some("policy accept") => Some(1),
        Some("policy drop") => Some(0),
        _ => return Err("unsupported input policy".into()),
    };
    if clauses.any(|v| !v.trim().is_empty()) {
        return Err("unexpected chain clause".into());
    }
    let mut hook = Vec::new();
    number(&mut hook, 1, 1); // NF_INET_LOCAL_IN
    number(&mut hook, 2, 0);
    data.extend(nested(4, &hook));
    // An existing chain keeps its policy unless one was explicitly given.
    if let Some(code) = policy {
        number(data, 5, code);
    }
    attr(data, 7, b"filter\0");
    Ok(())
}

fn immediate(code: u32) -> Vec<u8> {
    let mut verdict = Vec::new();
    number(&mut verdict, 1, code);
    let mut load = Vec::new();
    number(&mut load, 1, 0); // NFT_REG_VERDICT
    load.extend(nested(2, &nested(2, &verdict)));
    let mut expr = Vec::new();
    attr(&mut expr, 1, b"immediate\0");
    expr.extend(nested(2, &load));
    nested(4, &nested(1, &expr))
}

fn decode(data: &[u8]) -> Result<&'static str, String> {
    let list = get(data, 4)?;
    let expr = get(list, 1)?;
    // Never describe a conditional or multi-expression rule as unconditional.
    if (u16le(list, 0) as usize).next_multiple_of(4) != list.len()
        || get(expr, 1)? != b"immediate\0"
    {
        return Err("unsupported nft expressions".into());
    }
    let load = get(expr, 2)?;
    if integer(load, 1)? != 0 {
        return Err("expected verdict register".into());
    }
    verdict(integer(get(get(load, 2)?, 2)?, 1)?)
}

pub(super) fn named(bus: &mut Bus, af: u8, args: &[&[u8]]) -> Result<(), String> {
    let [op, object, family, table, chain, rest @ ..] = args else {
        return Err("missing chain".into());
    };
    let mut data = vec![af, 0, 0, 0];
    let table = [*table, b"\0"].concat();
    let chain = [*chain, b"\0"].concat();
    attr(&mut data, 1, &table);
    attr(&mut data, if *object == b"chain" { 3 } else { 2 }, &chain);
    let (kind, flags) = match (*op, *object, rest) {
        (b"add" | b"create", b"chain", spec) => {
            hook(&mut data, spec)?;
            (
                3,
                if *op == b"create" {
                    CREATE_EXCLUSIVE
                } else {
                    0x400
                },
            )
        }
        (b"delete", b"chain", []) => (5, 0),
        (b"add", b"rule", [action @ (b"accept" | b"drop")]) => {
            data.extend(immediate(u32::from(*action == b"accept")));
            (6, 0xc00) // CREATE | APPEND
        }
        (b"list", b"chain", []) => {
            let mut out = String::new();
            let matches = |row: &[u8], name| -> Result<bool, String> {
                Ok(row.len() >= 4
                    && row[0] == af
                    && get(&row[4..], 1)? == table
                    && get(&row[4..], name)? == chain)
            };
            bus.request(0xa04, DUMP, &data[..4], |row| {
                if matches(row, 3)? {
                    let attrs = &row[4..];
                    out = format!(
                        "table {} {} {{\n\tchain {} {{\n",
                        text(family)?,
                        text(args[3])?,
                        text(args[4])?
                    );
                    if field(attrs, 4)?.or(field(attrs, 0x8004)?).is_some() {
                        let hook = get(attrs, 4)?;
                        if get(attrs, 7)? != b"filter\0" || integer(hook, 1)? != 1 {
                            return Err("unsupported hook".into());
                        }
                        let _ = writeln!(
                            out,
                            "\t\ttype filter hook input priority {}; policy {};",
                            integer(hook, 2)? as i32,
                            verdict(integer(attrs, 5)?)?
                        );
                    }
                }
                Ok(())
            })?;
            if out.is_empty() {
                return Err("no such chain".into());
            }
            data.truncate(4);
            attr(&mut data, 1, &table);
            attr(&mut data, 2, &chain);
            bus.request(0xa07, DUMP, &data, |row| {
                if matches(row, 2)? {
                    if out.len() > 1 << 20 {
                        return Err("chain listing too large".into());
                    }
                    let _ = writeln!(out, "\t\t{}", decode(&row[4..])?);
                }
                Ok(())
            })?;
            out.push_str("\t}\n}\n");
            return write_fd(1, out.as_bytes());
        }
        _ => return Err("unsupported chain or rule command".into()),
    };
    bus.request(0xa00 | kind, ACK | flags, &data, |_| Ok(()))
}
