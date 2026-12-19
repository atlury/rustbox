// SPDX-License-Identifier: GPL-3.0-or-later
//! Adapted from the archived util_linux UUID profiles. Reuse the digest,
//! hex, UTC conversion and Linux entropy implementations.
use super::*;
use rustbox_core::{
    base_encoding::{append_hex_lower, decode_hex, decode_hex_nibble},
    digest,
    utmp::unix_to_ymd_hms_utc,
};
const EPOCH: i64 = 0x01B2_1DD2_1381_4000;
type Id = [u8; 16];
fn decode(s: &[u8]) -> Option<Id> {
    if s.len() != 36 {
        return None;
    }
    let mut id = [0; 16];
    let mut n = 0;
    for (i, byte) in id.iter_mut().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            if s[n] != b'-' {
                return None;
            }
            n += 1;
        }
        *byte = decode_hex_nibble(s[n])? << 4 | decode_hex_nibble(s[n + 1])?;
        n += 2
    }
    Some(id)
}
fn namespace(name: &[u8]) -> Option<Id> {
    let n = match name {
        b"@dns" => 0x10,
        b"@url" => 0x11,
        b"@oid" => 0x12,
        b"@x500" => 0x14,
        _ => return decode(name),
    };
    let mut id = decode(b"6ba7b810-9dad-11d1-80b4-00c04fd430c8")?;
    id[3] = n;
    Some(id)
}

pub(super) fn generate(args: &[&[u8]]) -> Result {
    let p = options(
        args,
        &[
            (b'r', b"random"),
            (b't', b"time"),
            (b'6', b"time-v6"),
            (b'7', b"time-v7"),
            (b'm', b"md5"),
            (b's', b"sha1"),
            (b'x', b"hex"),
            (b'n', b"namespace"),
            (b'N', b"name"),
            (b'C', b"count"),
        ],
        false,
        b"nNC",
    )?;
    if p.info(b"uuidgen [-C COUNT] [-r|-t|-6|-7|{-m|-s} -n NAMESPACE -N NAME [-x]]\n")? {
        return Ok(());
    }
    let mut kinds = p.flags.iter().filter(|c| b"rt67ms".contains(c));
    let version = match kinds.next() {
        Some(b't') => 1,
        Some(b'6') => 6,
        Some(b'7') => 7,
        Some(b'm') => 3,
        Some(b's') => 5,
        _ => 4,
    };
    if kinds.next().is_some() || !p.operands.is_empty() {
        return Err("expected one UUID mode".into());
    }
    let n = value(&p, b'C').map(count).transpose()?.unwrap_or(1);
    let mut id = [0; 16];
    if matches!(version, 3 | 5) {
        let ns = value(&p, b'n')
            .and_then(namespace)
            .ok_or("expected UUID namespace")?;
        let raw = value(&p, b'N').ok_or("expected name")?;
        let bytes;
        let name = if p.flags.contains(&b'x') {
            bytes = decode_hex(raw).ok_or("invalid hex name")?;
            bytes.as_slice()
        } else {
            raw
        };
        let msg = [&ns[..], name].concat();
        let mut rest = msg.as_slice();
        let digest = if version == 3 {
            digest::md5
        } else {
            digest::sha1
        };
        let (hash, _) = digest(&mut |buf| {
            let len = buf.len().min(rest.len());
            buf[..len].copy_from_slice(&rest[..len]);
            rest = &rest[len..];
            Ok(len)
        })
        .map_err(|_| "name digest failed")?;
        id.copy_from_slice(&hash[..16]);
    } else if p.flags.iter().any(|c| b"nNx".contains(c)) {
        return Err("expected -m or -s".into());
    }
    let sys = Sys::confine(Access::Env)?;
    let mut line = Vec::with_capacity(37);
    for _ in 0..n {
        if !matches!(version, 3 | 5) {
            sys.random_bytes(&mut id)
                .map_err(|_| "entropy unavailable")?
        }
        if matches!(version, 1 | 6 | 7) {
            let (s, ns) = Sys::wall_time().map_err(|_| "clock unavailable")?;
            if version == 7 {
                let ms = i128::from(s) * 1000 + i128::from(ns) / 1_000_000;
                if !(0..1 << 48).contains(&ms) {
                    return Err("clock outside UUID range".into());
                }
                let ms = ms as u64;
                id[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
            } else {
                let ticks = i128::from(s) * 10_000_000 + i128::from(ns / 100) + i128::from(EPOCH);
                if !(0..1 << 60).contains(&ticks) {
                    return Err("clock outside UUID range".into());
                }
                let ticks = ticks as u64;
                if version == 1 {
                    id[..4].copy_from_slice(&(ticks as u32).to_be_bytes());
                    id[4..6].copy_from_slice(&((ticks >> 32) as u16).to_be_bytes());
                    id[6..8].copy_from_slice(&((ticks >> 48) as u16).to_be_bytes());
                } else {
                    id[..6].copy_from_slice(&(ticks >> 12).to_be_bytes()[2..]);
                    id[6..8].copy_from_slice(&(ticks as u16).to_be_bytes());
                }
                id[10] |= 1; // The node is synthetic.
            }
        }
        id[6] = (id[6] & 15) | (version << 4);
        id[8] = (id[8] & 63) | 128;
        line.clear();
        for (i, chunk) in [&id[..4], &id[4..6], &id[6..8], &id[8..10], &id[10..]]
            .iter()
            .enumerate()
        {
            if i != 0 {
                line.push(b'-')
            }
            append_hex_lower(&mut line, chunk)
        }
        line.push(10);
        write_fd(1, &line)?;
    }
    Ok(())
}

fn stamp(id: Id) -> Vec<u8> {
    let hi = u64::from_be_bytes(id[..8].try_into().unwrap());
    let us = match id[6] >> 4 {
        1 | 6 => {
            let ticks = if id[6] >> 4 == 1 {
                (hi & 4095) << 48 | (hi & 0xffff0000) << 16 | hi >> 32
            } else {
                (hi >> 16) << 12 | (hi & 4095)
            };
            (ticks as i64 - EPOCH).div_euclid(10)
        }
        7 => (hi >> 16) as i64 * 1000,
        _ => return Vec::new(),
    };
    let (y, m, d, h, min, s) = unix_to_ymd_hms_utc(us.div_euclid(1_000_000));
    format!(
        "{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02},{:06}+00:00",
        us.rem_euclid(1_000_000)
    )
    .into_bytes()
}

pub(super) fn parse(args: &[&[u8]]) -> Result {
    let p = options(
        args,
        &[(b'n', b"noheadings"), (b'r', b"raw"), (b'o', b"output")],
        false,
        b"o",
    )?;
    if p.info(b"uuidparse [-rn] [-o UUID,VARIANT,TYPE,TIME] [UUID...]\n")? {
        return Ok(());
    }
    let names: [&[u8]; 4] = [b"UUID", b"VARIANT", b"TYPE", b"TIME"];
    let cols = value(&p, b'o')
        .unwrap_or(b"UUID,VARIANT,TYPE,TIME")
        .split(|&c| c == b',')
        .map(|field| {
            names
                .iter()
                .position(|v| v.eq_ignore_ascii_case(field))
                .ok_or("unknown UUID column")
        })
        .collect::<core::result::Result<Vec<_>, _>>()?;
    let raw = p.flags.contains(&b'r');
    let row = |fields: [&[u8]; 4]| {
        let mut line = Vec::new();
        for (i, &col) in cols.iter().enumerate() {
            let v = fields[col];
            line.extend(v);
            if i + 1 < cols.len() {
                let blank = if raw {
                    0
                } else {
                    [36usize, 9, 10, 32][col].saturating_sub(v.len())
                };
                line.resize(line.len() + 1 + blank, 32);
            }
        }
        line.push(10);
        write_fd(1, &line)
    };
    stream::confine(&[])?;
    let read_stdin = p.operands.is_empty();
    let input = stream::Reader::stdin();
    if read_stdin && input.same_regular_stdout()? {
        return Err("input file is output file".into());
    }
    if !p.flags.contains(&b'n') {
        row(names)?
    }
    let print = |input: &[u8]| {
        let Some(id) = decode(input) else {
            return row([input, b"invalid", b"invalid", b"invalid"]);
        };
        let variant: &[u8] = match id[8] {
            0..128 => b"NCS",
            128..192 => b"DCE",
            192..224 => b"Microsoft",
            _ => b"other",
        };
        if variant != b"DCE" {
            return row([input, variant, b"", b""]);
        }
        let kind: &[u8] = match id[6] >> 4 {
            1 => b"time-based",
            2 => b"DCE",
            3 => b"name-based",
            4 => b"random",
            5 => b"sha1-based",
            6 => b"time-v6",
            7 => b"time-v7",
            8 => b"vendor",
            _ => b"unknown",
        };
        row([input, variant, kind, &stamp(id)])
    };
    if read_stdin {
        let mut records = Records::new(input);
        let mut line = Vec::new();
        while records.next(10, &mut line)? {
            for word in line
                .split(u8::is_ascii_whitespace)
                .filter(|s| !s.is_empty())
            {
                print(word)?
            }
        }
    }
    for arg in p.operands {
        print(arg)?
    }
    Ok(())
}
