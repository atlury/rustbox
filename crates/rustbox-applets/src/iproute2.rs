// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::common::{current_locale, is_posixly_correct};
use crate::wave29_catalog::IPR_CATALOG;
use rustbox_core::diag::short_program_name;
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::inet_iproute::{
    clamp_prefix_len, format_ipv4, format_ipv6, routel_field_pad,
};
use rustbox_core::zlib_cramfs::zlib_decompress;
#[cfg(test)]
use rustbox_sys::IfaceInfo;
use rustbox_sys::{NetlinkRoute, Sys};

// ============================================================================
// Section 1: Core Utilities, Byte Parsing, JSON Formatting, Netlink Codec
// ============================================================================

const AF_UNSPEC: u8 = 0;
const AF_UNIX: u8 = 1;
const AF_INET: u8 = 2;
const AF_BRIDGE: u8 = 7;
const AF_INET6: u8 = 10;
const AF_NETLINK: u8 = 16;
const AF_PACKET: u8 = 17;
const AF_MPLS: u8 = 28;

const NETLINK_ROUTE: i32 = 0;
const NETLINK_SOCK_DIAG: i32 = 4;
const NETLINK_GENERIC: i32 = 16;
const NETLINK_RDMA: i32 = 20;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
#[cfg(test)]
const NLM_F_MULTI: u16 = 0x0002;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_DUMP: u16 = 0x0300;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_APPEND: u16 = 0x0800;

const SOCK_DIAG_BY_FAMILY: u16 = 20;

const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
const CTRL_ATTR_HDRSIZE: u16 = 4;
const CTRL_ATTR_MAXATTR: u16 = 5;
const CTRL_ATTR_OPS: u16 = 6;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const RTM_NEWQDISC: u16 = 36;
const RTM_DELQDISC: u16 = 37;
const RTM_GETQDISC: u16 = 38;
const RTM_NEWTCLASS: u16 = 40;
const RTM_DELTCLASS: u16 = 41;
const RTM_GETTCLASS: u16 = 42;
const RTM_NEWFILTER: u16 = 44;
const RTM_DELFILTER: u16 = 45;
const RTM_GETFILTER: u16 = 46;
const RTM_NEWACTION: u16 = 48;
const RTM_DELACTION: u16 = 49;
const RTM_GETACTION: u16 = 50;
const RTM_GETDCB: u16 = 78;
const RTM_NEWMDB: u16 = 84;
const RTM_DELMDB: u16 = 85;
const RTM_GETMDB: u16 = 86;
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_DELNEXTHOP: u16 = 105;
const RTM_GETNEXTHOP: u16 = 106;

fn decompress(data: &[u8], expected_len: usize) -> Vec<u8> {
    if expected_len == 0 {
        return Vec::new();
    }
    zlib_decompress(data, expected_len.saturating_add(64)).unwrap_or_default()
}

fn write_out(sys: &mut dyn Sys, bytes: &[u8]) {
    let _ = sys.write_stdout(bytes);
}

fn write_err(sys: &mut dyn Sys, bytes: &[u8]) {
    let _ = sys.write_stderr(bytes);
}

fn emit_stdout_fallback(sys: &mut dyn Sys, primary: (&[u8], usize), fallback: (&[u8], usize)) {
    let out = decompress(primary.0, primary.1);
    if !out.is_empty() {
        write_out(sys, &out);
    } else {
        let err = decompress(fallback.0, fallback.1);
        if !err.is_empty() {
            write_out(sys, &err);
        }
    }
}

fn try_catalog_help_version(canon: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> Option<i32> {
    let entry = IPR_CATALOG.iter().find(|e| e.name == canon)?;
    let stdout_zero_canon = matches!(
        canon,
        b"dcb"
            | b"ifstat"
            | b"lnstat"
            | b"ctstat"
            | b"rtstat"
            | b"nstat"
            | b"rtacct"
            | b"ss"
            | b"vdpa"
    );
    if args == [b"-V".as_slice()]
        || args == [b"--version".as_slice()]
        || args == [b"--Version".as_slice()]
        || args == [b"-Version".as_slice()]
    {
        if stdout_zero_canon {
            emit_stdout_fallback(sys, entry.v_out, entry.v_err);
            return Some(0);
        }
        write_out(sys, &decompress(entry.v_out.0, entry.v_out.1));
        write_err(sys, &decompress(entry.v_err.0, entry.v_err.1));
        return Some(entry.v_rc);
    }
    if args == [b"-h".as_slice()] || args == [b"-help".as_slice()] {
        if stdout_zero_canon {
            emit_stdout_fallback(sys, entry.h_out, entry.h_err);
            return Some(0);
        }
        write_out(sys, &decompress(entry.h_out.0, entry.h_out.1));
        write_err(sys, &decompress(entry.h_err.0, entry.h_err.1));
        return Some(entry.h_rc);
    }
    if args == [b"--help".as_slice()] || args == [b"help".as_slice()] {
        if stdout_zero_canon {
            if canon == b"rtacct" {
                emit_stdout_fallback(sys, entry.h_out, entry.h_err);
            } else {
                emit_stdout_fallback(sys, entry.help_out, entry.help_err);
            }
            return Some(0);
        }
        write_out(sys, &decompress(entry.help_out.0, entry.help_out.1));
        write_err(sys, &decompress(entry.help_err.0, entry.help_err.1));
        return Some(entry.help_rc);
    }
    None
}

fn strerror_linux(errno: i32) -> &'static str {
    match errno {
        1 => "Operation not permitted",
        2 => "No such file or directory",
        3 => "No such process",
        5 => "Input/output error",
        9 => "Bad file descriptor",
        13 => "Permission denied",
        16 => "Device or resource busy",
        17 => "File exists",
        19 => "No such device",
        22 => "Invalid argument",
        38 => "Function not implemented",
        93 => "Protocol not supported",
        95 => "Operation not supported",
        101 => "Network is unreachable",
        111 => "Connection refused",
        _ => "Unknown error",
    }
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = b.len();
    while s < e && b[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && b[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    &b[s..e]
}

fn split_ws(line: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < line.len() {
        while i < line.len() && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        let start = i;
        while i < line.len() && !line[i].is_ascii_whitespace() {
            i += 1;
        }
        out.push(&line[start..i]);
    }
    out
}

fn parse_u64_ascii(b: &[u8]) -> Option<u64> {
    let t = trim_ascii(b);
    if t.is_empty() {
        return None;
    }
    if let Some(hex) = t.strip_prefix(b"0x").or_else(|| t.strip_prefix(b"0X")) {
        return parse_hex_u64(hex);
    }
    let mut val = 0u64;
    for &c in t {
        if !c.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((c - b'0') as u64)?;
    }
    Some(val)
}

fn parse_i64_ascii(b: &[u8]) -> Option<i64> {
    let t = trim_ascii(b);
    if t.is_empty() {
        return None;
    }
    if let Some(rest) = t.strip_prefix(b"-") {
        let v = parse_u64_ascii(rest)?;
        return i64::try_from(v).ok().map(|x| -x);
    }
    let v = parse_u64_ascii(t)?;
    i64::try_from(v).ok()
}

fn parse_hex_u64(b: &[u8]) -> Option<u64> {
    let t = trim_ascii(b);
    let t = t
        .strip_prefix(b"0x")
        .or_else(|| t.strip_prefix(b"0X"))
        .unwrap_or(t);
    if t.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &c in t {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'f' => (c - b'a' + 10) as u64,
            b'A'..=b'F' => (c - b'A' + 10) as u64,
            _ => return None,
        };
        val = val.checked_shl(4)?.checked_add(d)?;
    }
    Some(val)
}

fn parse_hex_u32(b: &[u8]) -> Option<u32> {
    parse_hex_u64(b).and_then(|v| u32::try_from(v).ok())
}

fn parse_ipv4_str(b: &[u8]) -> Option<[u8; 4]> {
    let s = core::str::from_utf8(b).ok()?;
    let mut parts = s.split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b1 = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b1, c, d])
}

fn parse_ipv6_str(b: &[u8]) -> Option<[u8; 16]> {
    let s = core::str::from_utf8(b).ok()?;
    let s = s.split('%').next().unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    let (left, right) = match s.split_once("::") {
        Some((l, r)) => {
            if r.contains("::") {
                return None;
            }
            (l, Some(r))
        }
        None => (s, None),
    };
    let mut left_words = Vec::new();
    if !left.is_empty() {
        for part in left.split(':') {
            let w = u16::from_str_radix(part, 16).ok()?;
            left_words.push(w);
        }
    }
    let mut right_words = Vec::new();
    if let Some(r) = right {
        if !r.is_empty() {
            for part in r.split(':') {
                let w = u16::from_str_radix(part, 16).ok()?;
                right_words.push(w);
            }
        }
    }
    let total = left_words.len() + right_words.len();
    if right.is_none() && total != 8 {
        return None;
    }
    if right.is_some() && total > 7 {
        return None;
    }
    let zeros = 8 - total;
    let mut words = [0u16; 8];
    let mut idx = 0;
    for w in left_words {
        words[idx] = w;
        idx += 1;
    }
    idx += zeros;
    for w in right_words {
        words[idx] = w;
        idx += 1;
    }
    let mut out = [0u8; 16];
    for i in 0..8 {
        let be = words[i].to_be_bytes();
        out[i * 2] = be[0];
        out[i * 2 + 1] = be[1];
    }
    Some(out)
}

fn parse_prefix(b: &[u8]) -> Option<(u8, Vec<u8>, u8)> {
    if b == b"default" || b == b"all" || b == b"any" {
        return Some((AF_INET, vec![0, 0, 0, 0], 0));
    }
    let (addr_part, pfx_part) = match b.iter().position(|&c| c == b'/') {
        Some(idx) => (&b[..idx], Some(&b[idx + 1..])),
        None => (b, None),
    };
    if let Some(v4) = parse_ipv4_str(addr_part) {
        let pfx = match pfx_part {
            Some(p) => parse_u64_ascii(p).and_then(|v| u8::try_from(v).ok())?.min(32),
            None => 32,
        };
        return Some((AF_INET, v4.to_vec(), pfx));
    }
    if let Some(v6) = parse_ipv6_str(addr_part) {
        let pfx = match pfx_part {
            Some(p) => parse_u64_ascii(p).and_then(|v| u8::try_from(v).ok())?.min(128),
            None => 128,
        };
        return Some((AF_INET6, v6.to_vec(), pfx));
    }
    None
}

fn parse_mac_str(b: &[u8]) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = b.split(|&c| c == b':');
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 2 {
            return None;
        }
        *slot = parse_hex_u32(p)? as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn format_mac(bytes: &[u8]) -> String {
    let mut s = String::new();
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{:02x}", b);
    }
    s
}

fn format_ip_addr(family: u8, bytes: &[u8]) -> String {
    if family == AF_INET && bytes.len() >= 4 {
        let s = format_ipv4([bytes[0], bytes[1], bytes[2], bytes[3]]);
        String::from_utf8_lossy(&s).into_owned()
    } else if family == AF_INET6 && bytes.len() >= 16 {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes[..16]);
        let s = format_ipv6(arr);
        String::from_utf8_lossy(&s).into_owned()
    } else {
        String::new()
    }
}

// --- JSON Writer ---

struct JsonOut {
    buf: String,
    pretty: bool,
    depth: usize,
    need_comma: Vec<bool>,
}

impl JsonOut {
    fn new(pretty: bool) -> Self {
        Self {
            buf: String::new(),
            pretty,
            depth: 0,
            need_comma: Vec::new(),
        }
    }

    fn push_indent(&mut self) {
        if self.pretty {
            self.buf.push('\n');
            for _ in 0..self.depth {
                self.buf.push_str("    ");
            }
        }
    }

    fn before_elem(&mut self) {
        if let Some(comma) = self.need_comma.last_mut() {
            if *comma {
                self.buf.push(',');
            }
            *comma = true;
            if self.pretty && !self.buf.ends_with('[') && !self.buf.ends_with('{') {
                // Handled per-container
            }
        }
    }

    fn start_array(&mut self) {
        self.before_elem();
        if self.pretty && self.depth > 0 && !self.buf.ends_with(": ") {
            self.push_indent();
        }
        self.buf.push('[');
        self.depth += 1;
        self.need_comma.push(false);
    }

    fn end_array(&mut self) {
        let had = self.need_comma.pop().unwrap_or(false);
        self.depth = self.depth.saturating_sub(1);
        if self.pretty && had {
            self.push_indent();
        }
        self.buf.push(']');
    }

    fn start_object(&mut self) {
        self.before_elem();
        if self.pretty && !self.buf.ends_with(": ") && self.depth > 0 {
            self.push_indent();
        }
        self.buf.push('{');
        self.depth += 1;
        self.need_comma.push(false);
    }

    fn end_object(&mut self) {
        let had = self.need_comma.pop().unwrap_or(false);
        self.depth = self.depth.saturating_sub(1);
        if self.pretty && had {
            self.push_indent();
        }
        self.buf.push('}');
    }

    fn key(&mut self, k: &str) {
        self.before_elem();
        if self.pretty {
            self.push_indent();
        }
        self.write_escaped_str(k);
        if self.pretty {
            self.buf.push_str(": ");
        } else {
            self.buf.push(':');
        }
        // Next value inside object should not emit a comma before itself
        if let Some(last) = self.need_comma.last_mut() {
            *last = false;
        }
    }

    fn after_obj_val(&mut self) {
        if let Some(last) = self.need_comma.last_mut() {
            *last = true;
        }
    }

    fn write_escaped_str(&mut self, s: &str) {
        self.buf.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    fn kv_str(&mut self, k: &str, v: &str) {
        self.key(k);
        self.write_escaped_str(v);
        self.after_obj_val();
    }

    fn kv_bytes(&mut self, k: &str, v: &[u8]) {
        let s = String::from_utf8_lossy(v);
        self.kv_str(k, &s);
    }

    fn kv_u64(&mut self, k: &str, v: u64) {
        self.key(k);
        let _ = write!(self.buf, "{v}");
        self.after_obj_val();
    }

    fn kv_i64(&mut self, k: &str, v: i64) {
        self.key(k);
        let _ = write!(self.buf, "{v}");
        self.after_obj_val();
    }

    fn kv_bool(&mut self, k: &str, v: bool) {
        self.key(k);
        self.buf.push_str(if v { "true" } else { "false" });
        self.after_obj_val();
    }

    fn elem_str(&mut self, v: &str) {
        self.before_elem();
        if self.pretty {
            self.push_indent();
        }
        self.write_escaped_str(v);
    }

    fn finish(mut self) -> String {
        self.buf.push('\n');
        self.buf
    }
}

// --- Netlink Message Builder & Parser ---

struct NlBuilder {
    buf: Vec<u8>,
}

impl NlBuilder {
    fn new(nl_type: u16, nl_flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // len placeholder
        buf.extend_from_slice(&nl_type.to_ne_bytes());
        buf.extend_from_slice(&nl_flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        Self { buf }
    }

    fn pad4(&mut self) {
        while (self.buf.len() & 3) != 0 {
            self.buf.push(0);
        }
    }

    fn push_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn push_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_ne_bytes());
    }

    fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_ne_bytes());
    }

    fn push_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_ne_bytes());
    }

    fn push_attr(&mut self, attr_type: u16, payload: &[u8]) {
        self.pad4();
        let nla_len = (4 + payload.len()) as u16;
        self.buf.extend_from_slice(&nla_len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad4();
    }

    fn push_attr_u8(&mut self, attr_type: u16, v: u8) {
        self.push_attr(attr_type, &[v]);
    }

    fn push_attr_u16(&mut self, attr_type: u16, v: u16) {
        self.push_attr(attr_type, &v.to_ne_bytes());
    }

    fn push_attr_u32(&mut self, attr_type: u16, v: u32) {
        self.push_attr(attr_type, &v.to_ne_bytes());
    }

    fn push_attr_str(&mut self, attr_type: u16, s: &[u8]) {
        let mut p = s.to_vec();
        if !p.ends_with(b"\0") {
            p.push(0);
        }
        self.push_attr(attr_type, &p);
    }

    fn start_nested(&mut self, attr_type: u16) -> usize {
        self.pad4();
        let pos = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&(attr_type | 0x8000).to_ne_bytes());
        pos
    }

    fn end_nested(&mut self, pos: usize) {
        self.pad4();
        let len = (self.buf.len() - pos) as u16;
        self.buf[pos..pos + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        self.pad4();
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

struct NlMsg<'a> {
    payload: &'a [u8],
}

fn parse_nlmsgs(data: &[u8]) -> Result<Vec<NlMsg<'_>>, i32> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= data.len() {
        let len = u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
            as usize;
        let nl_type = u16::from_ne_bytes([data[off + 4], data[off + 5]]);
        if len < 16 || off + len > data.len() {
            break;
        }
        let payload = &data[off + 16..off + len];
        if nl_type == NLMSG_DONE {
            break;
        }
        if nl_type == NLMSG_ERROR {
            if payload.len() >= 4 {
                let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if err != 0 {
                    return Err(if err < 0 { -err } else { err });
                }
            }
            break;
        }
        if nl_type != NLMSG_NOOP {
            out.push(NlMsg { payload });
        }
        let aligned = (len + 3) & !3;
        if aligned == 0 {
            break;
        }
        off += aligned;
    }
    Ok(out)
}

fn parse_nlattrs(data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let nla_len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([data[off + 2], data[off + 3]]) & 0x3FFF;
        if nla_len < 4 || off + nla_len > data.len() {
            break;
        }
        out.push((nla_type, &data[off + 4..off + nla_len]));
        let aligned = (nla_len + 3) & !3;
        if aligned == 0 {
            break;
        }
        off += aligned;
    }
    out
}

fn attr_u8(v: &[u8]) -> Option<u8> {
    v.first().copied()
}

fn attr_u16(v: &[u8]) -> Option<u16> {
    if v.len() >= 2 {
        Some(u16::from_ne_bytes([v[0], v[1]]))
    } else {
        None
    }
}

fn attr_u32(v: &[u8]) -> Option<u32> {
    if v.len() >= 4 {
        Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]))
    } else {
        None
    }
}

fn attr_u64(v: &[u8]) -> Option<u64> {
    if v.len() >= 8 {
        Some(u64::from_ne_bytes([
            v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7],
        ]))
    } else {
        None
    }
}

fn attr_cstr(v: &[u8]) -> &[u8] {
    match v.iter().position(|&b| b == 0) {
        Some(idx) => &v[..idx],
        None => v,
    }
}

fn nl_talk_parsed(sys: &mut dyn Sys, proto: i32, req: &[u8]) -> Result<Vec<u8>, i32> {
    let raw = sys.netlink_talk(proto, req)?;
    // Validate NLMSG_ERROR even if MockSys returned raw NLMSG_ERROR bytes
    let _ = parse_nlmsgs(&raw)?;
    Ok(raw)
}

#[derive(Clone, Debug)]
struct GenlFamily {
    id: u16,
    name: Vec<u8>,
    version: u32,
    hdrsize: u32,
    maxattr: u32,
    ops: Vec<(u32, u32)>,
    mcast_groups: Vec<(u32, Vec<u8>)>,
}

fn build_genl_msg(family_id: u16, flags: u16, cmd: u8, version: u8) -> NlBuilder {
    let mut b = NlBuilder::new(family_id, flags, 1);
    b.push_u8(cmd);
    b.push_u8(version);
    b.push_u16(0);
    b
}

fn decode_genl_families(raw: &[u8]) -> Result<Vec<GenlFamily>, i32> {
    let msgs = parse_nlmsgs(raw)?;
    let mut families = Vec::new();
    for msg in msgs {
        if msg.payload.len() < 4 {
            continue;
        }
        let attrs = parse_nlattrs(&msg.payload[4..]);
        let mut fam = GenlFamily {
            id: 0,
            name: Vec::new(),
            version: 0,
            hdrsize: 0,
            maxattr: 0,
            ops: Vec::new(),
            mcast_groups: Vec::new(),
        };
        for (t, v) in attrs {
            match t {
                CTRL_ATTR_FAMILY_ID => {
                    if let Some(id) = attr_u16(v) {
                        fam.id = id;
                    }
                }
                CTRL_ATTR_FAMILY_NAME => fam.name = attr_cstr(v).to_vec(),
                CTRL_ATTR_VERSION => {
                    if let Some(ver) = attr_u32(v) {
                        fam.version = ver;
                    }
                }
                CTRL_ATTR_HDRSIZE => {
                    if let Some(hs) = attr_u32(v) {
                        fam.hdrsize = hs;
                    }
                }
                CTRL_ATTR_MAXATTR => {
                    if let Some(ma) = attr_u32(v) {
                        fam.maxattr = ma;
                    }
                }
                CTRL_ATTR_OPS => {
                    for (_, op_bytes) in parse_nlattrs(v) {
                        let mut op_id = 0u32;
                        let mut op_flags = 0u32;
                        for (ot, ov) in parse_nlattrs(op_bytes) {
                            match ot {
                                1 => op_id = attr_u32(ov).unwrap_or(0),
                                2 => op_flags = attr_u32(ov).unwrap_or(0),
                                _ => {}
                            }
                        }
                        fam.ops.push((op_id, op_flags));
                    }
                }
                CTRL_ATTR_MCAST_GROUPS => {
                    for (_, grp_bytes) in parse_nlattrs(v) {
                        let mut gname = Vec::new();
                        let mut gid = 0u32;
                        for (gt, gv) in parse_nlattrs(grp_bytes) {
                            match gt {
                                1 => gname = attr_cstr(gv).to_vec(),
                                2 => gid = attr_u32(gv).unwrap_or(0),
                                _ => {}
                            }
                        }
                        fam.mcast_groups.push((gid, gname));
                    }
                }
                _ => {}
            }
        }
        if !fam.name.is_empty() || fam.id != 0 {
            families.push(fam);
        }
    }
    Ok(families)
}

fn genl_dump_families(sys: &mut dyn Sys) -> Result<Vec<GenlFamily>, i32> {
    let req = build_genl_msg(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_DUMP, CTRL_CMD_GETFAMILY, 2).finish();
    let raw = nl_talk_parsed(sys, NETLINK_GENERIC, &req)?;
    decode_genl_families(&raw)
}

fn genl_resolve_family(
    sys: &mut dyn Sys,
    name: Option<&[u8]>,
    id: Option<u16>,
) -> Result<GenlFamily, i32> {
    let mut b = build_genl_msg(GENL_ID_CTRL, NLM_F_REQUEST, CTRL_CMD_GETFAMILY, 2);
    if let Some(n) = name {
        b.push_attr_str(CTRL_ATTR_FAMILY_NAME, n);
    }
    if let Some(i) = id {
        b.push_attr_u16(CTRL_ATTR_FAMILY_ID, i);
    }
    let req = b.finish();
    let raw = nl_talk_parsed(sys, NETLINK_GENERIC, &req)?;
    let fams = decode_genl_families(&raw)?;
    if let Some(n) = name {
        if let Some(f) = fams.iter().find(|f| f.name.as_slice() == n) {
            return Ok(f.clone());
        }
    }
    if let Some(i) = id {
        if let Some(f) = fams.iter().find(|f| f.id == i) {
            return Ok(f.clone());
        }
    }
    fams.into_iter().next().ok_or(2)
}

// --- Interface Lookup Helpers (net_list_ifaces + /sys/class/net) ---

fn nl_dump_link_names(sys: &mut dyn Sys) -> Vec<(i32, Vec<u8>)> {
    let mut b = NlBuilder::new(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(AF_UNSPEC);
    b.push_u8(0);
    b.push_u16(0);
    b.push_i32(0);
    b.push_u32(0);
    b.push_u32(0);
    let mut out = Vec::new();
    if let Ok(raw) = nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
        if let Ok(msgs) = parse_nlmsgs(&raw) {
            for msg in msgs {
                if msg.payload.len() < 16 {
                    continue;
                }
                let p = msg.payload;
                let idx = i32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
                for (at, av) in parse_nlattrs(&p[16..]) {
                    if at == 3 {
                        out.push((idx, attr_cstr(av).to_vec()));
                        break;
                    }
                }
            }
        }
    }
    out
}

fn ifname_to_index(sys: &mut dyn Sys, name: &[u8]) -> Option<i32> {
    if let Ok(ifaces) = sys.net_list_ifaces() {
        for iface in ifaces {
            if iface.name.as_slice() == name {
                return Some(iface.index);
            }
        }
    }
    let mut p = b"/sys/class/net/".to_vec();
    p.extend_from_slice(name);
    p.extend_from_slice(b"/ifindex");
    if let Ok(data) = sys.read_file(&p) {
        if let Some(idx) = parse_i64_ascii(&data) {
            return Some(idx as i32);
        }
    }
    for (idx, nm) in nl_dump_link_names(sys) {
        if nm.as_slice() == name {
            return Some(idx);
        }
    }
    None
}

fn ifindex_to_name(sys: &mut dyn Sys, idx: i32) -> Option<Vec<u8>> {
    if idx <= 0 {
        return None;
    }
    if let Ok(ifaces) = sys.net_list_ifaces() {
        for iface in ifaces {
            if iface.index == idx {
                return Some(iface.name);
            }
        }
    }
    if let Ok(entries) = sys.read_dir(b"/sys/class/net") {
        for (name, _) in entries {
            if name == b"." || name == b".." {
                continue;
            }
            let mut p = b"/sys/class/net/".to_vec();
            p.extend_from_slice(&name);
            p.extend_from_slice(b"/ifindex");
            if let Ok(data) = sys.read_file(&p) {
                if parse_i64_ascii(&data) == Some(idx as i64) {
                    return Some(name);
                }
            }
        }
    }
    for (i, nm) in nl_dump_link_names(sys) {
        if i == idx {
            return Some(nm);
        }
    }
    None
}

fn read_sysfs_trimmed(sys: &dyn Sys, path: &[u8]) -> Option<Vec<u8>> {
    sys.read_file(path).ok().map(|b| trim_ascii(&b).to_vec())
}

fn switch_netns_by_name(sys: &mut dyn Sys, ns_name: &[u8]) -> Result<(), i32> {
    let mut p = b"/var/run/netns/".to_vec();
    p.extend_from_slice(ns_name);
    let fd = match sys.open_file_read(&p) {
        Ok(fd) => fd,
        Err(_) => {
            let mut alt = b"/run/netns/".to_vec();
            alt.extend_from_slice(ns_name);
            sys.open_file_read(&alt)?
        }
    };
    let res = sys.setns_fd(fd, 0x40000000); // CLONE_NEWNET
    let _ = sys.close_fd(fd);
    res
}

fn parse_batch_lines_with_lineno(data: &[u8]) -> Vec<(usize, Vec<Vec<u8>>)> {
    let mut cmds = Vec::new();
    let mut line_buf = Vec::new();
    let mut i = 0usize;
    let mut lineno = 0usize;
    while i < data.len() {
        if data[i] == b'\\' && i + 1 < data.len() && data[i + 1] == b'\n' {
            lineno += 1;
            i += 2;
            continue;
        }
        if data[i] == b'\\'
            && i + 2 < data.len()
            && data[i + 1] == b'\r'
            && data[i + 2] == b'\n'
        {
            lineno += 1;
            i += 3;
            continue;
        }
        if data[i] == b'\n' {
            lineno += 1;
            let trimmed = trim_ascii(&line_buf);
            if !trimmed.is_empty() && !trimmed.starts_with(b"#") {
                let toks = split_quoted_tokens(trimmed);
                if !toks.is_empty() {
                    cmds.push((lineno, toks));
                }
            }
            line_buf.clear();
            i += 1;
            continue;
        }
        line_buf.push(data[i]);
        i += 1;
    }
    let trimmed = trim_ascii(&line_buf);
    if !trimmed.is_empty() && !trimmed.starts_with(b"#") {
        lineno += 1;
        let toks = split_quoted_tokens(trimmed);
        if !toks.is_empty() {
            cmds.push((lineno, toks));
        }
    }
    cmds
}

fn parse_batch_lines(data: &[u8]) -> Vec<Vec<Vec<u8>>> {
    parse_batch_lines_with_lineno(data)
        .into_iter()
        .map(|(_, toks)| toks)
        .collect()
}

fn split_quoted_tokens(line: &[u8]) -> Vec<Vec<u8>> {
    let mut toks = Vec::new();
    let mut i = 0;
    while i < line.len() {
        while i < line.len() && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= line.len() || line[i] == b'#' {
            break;
        }
        let mut tok = Vec::new();
        let mut quote: Option<u8> = None;
        while i < line.len() {
            let c = line[i];
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                } else if c == b'\\' && q == b'"' && i + 1 < line.len() {
                    i += 1;
                    tok.push(line[i]);
                } else {
                    tok.push(c);
                }
            } else if c == b'"' || c == b'\'' {
                quote = Some(c);
            } else if c.is_ascii_whitespace() {
                break;
            } else {
                tok.push(c);
            }
            i += 1;
        }
        toks.push(tok);
    }
    toks
}

fn read_all_stdin(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

fn read_file_or_stdin(sys: &mut dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    if path == b"-" {
        Ok(read_all_stdin(sys))
    } else {
        sys.read_file(path)
    }
}

// ============================================================================
// Section 2: `ss` (Socket Diagnostics)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum SsProto {
    Tcp,
    Udp,
    Raw,
    Unix,
    Netlink,
    Packet,
    Dccp,
    Sctp,
}

impl SsProto {
    fn netid(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Raw => "raw",
            Self::Unix => "u_str",
            Self::Netlink => "nl",
            Self::Packet => "p_raw",
            Self::Dccp => "dccp",
            Self::Sctp => "sctp",
        }
    }
}

#[derive(Clone)]
struct SsProcEntry {
    pid: i32,
    tid: i32,
    fd: Vec<u8>,
    comm: Vec<u8>,
    context: Vec<u8>,
}

#[derive(Clone)]
struct SsSocket {
    netid: String,
    proto: SsProto,
    family: u8,
    state: u8,
    recv_q: u32,
    send_q: u32,
    local_addr: String,
    local_port: u16,
    peer_addr: String,
    peer_port: u16,
    uid: u32,
    inode: u64,
    sk_cookie: u64,
    timer_info: Option<String>,
    mem_info: Option<String>,
    tcp_info: Option<String>,
    tos: Option<u8>,
    tclass: Option<u8>,
    cgroup_id: Option<u64>,
    nl_proto: Option<u8>,
    nl_portid: Option<u32>,
}

fn ss_tcp_state_name(state: u8, proto: SsProto) -> &'static str {
    match proto {
        SsProto::Udp | SsProto::Raw | SsProto::Packet | SsProto::Netlink | SsProto::Unix => {
            match state {
                1 => "ESTAB",
                7 | 0 => "UNCONN",
                10 => "LISTEN",
                _ => "UNCONN",
            }
        }
        SsProto::Tcp | SsProto::Dccp | SsProto::Sctp => match state {
            1 => "ESTAB",
            2 => "SYN-SENT",
            3 => "SYN-RECV",
            4 => "FIN-WAIT-1",
            5 => "FIN-WAIT-2",
            6 => "TIME-WAIT",
            7 => "CLOSE",
            8 => "CLOSE-WAIT",
            9 => "LAST-ACK",
            10 => "LISTEN",
            11 => "CLOSING",
            _ => "UNKNOWN",
        },
    }
}

fn ss_state_from_name(name: &[u8]) -> Option<u32> {
    let mut lower = Vec::with_capacity(name.len());
    for &b in name {
        lower.push(b.to_ascii_lowercase());
    }
    match lower.as_slice() {
        b"established" | b"estab" => Some(1 << 1),
        b"syn-sent" => Some(1 << 2),
        b"syn-recv" => Some(1 << 3),
        b"fin-wait-1" => Some(1 << 4),
        b"fin-wait-2" => Some(1 << 5),
        b"time-wait" => Some(1 << 6),
        b"closed" | b"close" | b"unconn" => Some(1 << 7),
        b"close-wait" => Some(1 << 8),
        b"last-ack" => Some(1 << 9),
        b"listen" | b"listening" => Some(1 << 10),
        b"closing" => Some(1 << 11),
        b"all" => Some(0xFFF),
        b"connected" => Some(0xFFF & !((1 << 10) | (1 << 7))),
        b"synchronized" => Some(0xFFF & !((1 << 10) | (1 << 7) | (1 << 2))),
        b"bucket" => Some((1 << 3) | (1 << 6)),
        b"big" => Some(0xFFF & !((1 << 3) | (1 << 6))),
        _ => None,
    }
}

fn service_name_for_port(port: u16) -> Option<&'static str> {
    match port {
        20 => Some("ftp-data"),
        21 => Some("ftp"),
        22 => Some("ssh"),
        23 => Some("telnet"),
        25 => Some("smtp"),
        53 => Some("domain"),
        67 => Some("bootps"),
        68 => Some("bootpc"),
        80 => Some("http"),
        110 => Some("pop3"),
        123 => Some("ntp"),
        143 => Some("imap2"),
        161 => Some("snmp"),
        443 => Some("https"),
        587 => Some("submission"),
        993 => Some("imaps"),
        995 => Some("pop3s"),
        3306 => Some("mysql"),
        5432 => Some("postgresql"),
        6379 => Some("redis"),
        8080 => Some("http-alt"),
        _ => None,
    }
}

fn format_ss_endpoint(family: u8, addr: &str, port: u16, numeric: bool) -> String {
    let a = if addr.is_empty() || addr == "0.0.0.0" || addr == "::" {
        if family == AF_INET6 { "[::]" } else if addr.is_empty() { "*" } else { addr }
    } else if family == AF_INET6 && !addr.starts_with('[') && addr.contains(':') {
        // Wrap v6 literal in brackets if needed
        return format!(
            "[{addr}]:{}",
            if port == 0 {
                String::from("*")
            } else if !numeric {
                service_name_for_port(port)
                    .map(String::from)
                    .unwrap_or_else(|| format!("{port}"))
            } else {
                format!("{port}")
            }
        );
    } else {
        addr
    };
    let p = if port == 0 {
        String::from("*")
    } else if !numeric {
        service_name_for_port(port)
            .map(String::from)
            .unwrap_or_else(|| format!("{port}"))
    } else {
        format!("{port}")
    };
    format!("{a}:{p}")
}

fn build_inet_diag_req(family: u8, proto: u8, states: u32, ext: u8) -> Vec<u8> {
    let mut b = NlBuilder::new(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(family);
    b.push_u8(proto);
    b.push_u8(ext);
    b.push_u8(0);
    b.push_u32(states);
    // inet_diag_sockid (48 bytes zeroed)
    b.push_bytes(&[0u8; 48]);
    b.finish()
}

fn build_unix_diag_req(states: u32) -> Vec<u8> {
    let mut b = NlBuilder::new(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(AF_UNIX);
    b.push_u8(0);
    b.push_u16(0);
    b.push_u32(states);
    b.push_u32(0); // ino
    b.push_u32(0x3F); // SHOW_NAME | VFS | PEER | ICONS | RQLEN | MEMINFO
    b.push_bytes(&[0u8; 8]); // cookie
    b.finish()
}

fn build_netlink_diag_req() -> Vec<u8> {
    let mut b = NlBuilder::new(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(AF_NETLINK);
    b.push_u8(255); // NDIAG_PROTO_ALL
    b.push_u16(0);
    b.push_u32(0); // ino
    b.push_u32(0x07); // NDIAG_SHOW_MEMINFO | GROUPS | RING_CFG
    b.push_bytes(&[0u8; 8]);
    b.finish()
}

fn build_packet_diag_req() -> Vec<u8> {
    let mut b = NlBuilder::new(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(AF_PACKET);
    b.push_u8(0);
    b.push_u16(0);
    b.push_u32(0); // ino
    b.push_u32(0x1F); // PACKET_SHOW_INFO | MCLIST | RING_CFG | FANOUT | MEMINFO
    b.push_bytes(&[0u8; 8]);
    b.finish()
}

fn decode_inet_diag_msgs(raw: &[u8], proto: SsProto) -> Result<Vec<SsSocket>, i32> {
    let msgs = parse_nlmsgs(raw)?;
    let mut out = Vec::new();
    for msg in msgs {
        let p = msg.payload;
        if p.len() < 72 {
            continue;
        }
        let family = p[0];
        let state = p[1];
        let timer = p[2];
        let retrans = p[3];
        let sport = u16::from_be_bytes([p[4], p[5]]);
        let dport = u16::from_be_bytes([p[6], p[7]]);
        let src_bytes = &p[8..24];
        let dst_bytes = &p[24..40];
        let cookie_lo = u32::from_ne_bytes([p[44], p[45], p[46], p[47]]) as u64;
        let cookie_hi = u32::from_ne_bytes([p[48], p[49], p[50], p[51]]) as u64;
        let expires = u32::from_ne_bytes([p[52], p[53], p[54], p[55]]);
        let rqueue = u32::from_ne_bytes([p[56], p[57], p[58], p[59]]);
        let wqueue = u32::from_ne_bytes([p[60], p[61], p[62], p[63]]);
        let uid = u32::from_ne_bytes([p[64], p[65], p[66], p[67]]);
        let inode = u32::from_ne_bytes([p[68], p[69], p[70], p[71]]) as u64;

        let local_addr = format_ip_addr(family, src_bytes);
        let peer_addr = format_ip_addr(family, dst_bytes);

        let timer_info = if timer != 0 {
            let tname = match timer {
                1 => "on",
                2 => "keepalive",
                3 => "timewait",
                4 => "persist",
                5 => "zero_wnd_probe",
                _ => "unknown",
            };
            Some(format!("timer:({tname},{expires}ms,{retrans})"))
        } else {
            None
        };

        let mut mem_info = None;
        let mut cong = None;
        let mut tcp_info_str = None;
        let mut tos = None;
        let mut tclass = None;
        let mut cgroup_id = None;

        for (at, av) in parse_nlattrs(&p[72..]) {
            match at {
                1 if av.len() >= 16 => {
                    let rmem = u32::from_ne_bytes([av[0], av[1], av[2], av[3]]);
                    let wmem = u32::from_ne_bytes([av[4], av[5], av[6], av[7]]);
                    let fmem = u32::from_ne_bytes([av[8], av[9], av[10], av[11]]);
                    let tmem = u32::from_ne_bytes([av[12], av[13], av[14], av[15]]);
                    if mem_info.is_none() {
                        mem_info = Some(format!("skmem:(r{rmem},t{tmem},f{fmem},w{wmem})"));
                    }
                }
                7 if av.len() >= 36 => {
                    let rmem = u32::from_ne_bytes([av[0], av[1], av[2], av[3]]);
                    let rcvbuf = u32::from_ne_bytes([av[4], av[5], av[6], av[7]]);
                    let tmem = u32::from_ne_bytes([av[8], av[9], av[10], av[11]]);
                    let sndbuf = u32::from_ne_bytes([av[12], av[13], av[14], av[15]]);
                    let fwd = u32::from_ne_bytes([av[16], av[17], av[18], av[19]]);
                    let wq = u32::from_ne_bytes([av[20], av[21], av[22], av[23]]);
                    let opt = u32::from_ne_bytes([av[24], av[25], av[26], av[27]]);
                    let bl = u32::from_ne_bytes([av[28], av[29], av[30], av[31]]);
                    let dr = u32::from_ne_bytes([av[32], av[33], av[34], av[35]]);
                    mem_info = Some(format!(
                        "skmem:(r{rmem},rb{rcvbuf},t{tmem},tb{sndbuf},f{fwd},w{wq},o{opt},bl{bl},d{dr})"
                    ));
                }
                4 => {
                    cong = Some(String::from_utf8_lossy(attr_cstr(av)).into_owned());
                }
                2 if av.len() >= 84 => {
                    let wscale = av[6];
                    let rto = u32::from_ne_bytes([av[12], av[13], av[14], av[15]]);
                    let snd_mss = u32::from_ne_bytes([av[20], av[21], av[22], av[23]]);
                    let rtt = u32::from_ne_bytes([av[68], av[69], av[70], av[71]]);
                    let rttvar = u32::from_ne_bytes([av[72], av[73], av[74], av[75]]);
                    let cwnd = u32::from_ne_bytes([av[80], av[81], av[82], av[83]]);
                    let mut ti = String::new();
                    if let Some(ref c) = cong {
                        let _ = write!(ti, "{c} ");
                    }
                    let _ = write!(
                        ti,
                        "wscale:{},{} rto:{} rtt:{}.{:03}/{}.{:03} mss:{} cwnd:{}",
                        wscale >> 4,
                        wscale & 0x0F,
                        rto / 1000,
                        rtt / 1000,
                        rtt % 1000,
                        rttvar / 1000,
                        rttvar % 1000,
                        snd_mss,
                        cwnd
                    );
                    tcp_info_str = Some(ti);
                }
                5 => tos = attr_u8(av),
                6 => tclass = attr_u8(av),
                21 => cgroup_id = attr_u64(av),
                _ => {}
            }
        }
        if tcp_info_str.is_none() {
            if let Some(c) = cong {
                tcp_info_str = Some(c);
            }
        }

        out.push(SsSocket {
            netid: String::from(proto.netid()),
            proto,
            family,
            state,
            recv_q: rqueue,
            send_q: wqueue,
            local_addr,
            local_port: sport,
            peer_addr,
            peer_port: dport,
            uid,
            inode,
            sk_cookie: cookie_lo | (cookie_hi << 32),
            timer_info,
            mem_info,
            tcp_info: tcp_info_str,
            tos,
            tclass,
            cgroup_id,
            nl_proto: None,
            nl_portid: None,
        });
    }
    Ok(out)
}

fn decode_unix_diag_msgs(raw: &[u8]) -> Result<Vec<SsSocket>, i32> {
    let msgs = parse_nlmsgs(raw)?;
    let mut out = Vec::new();
    for msg in msgs {
        let p = msg.payload;
        if p.len() < 16 {
            continue;
        }
        let udiag_type = p[1];
        let state = p[2];
        let ino = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]) as u64;
        let cookie_lo = u32::from_ne_bytes([p[8], p[9], p[10], p[11]]) as u64;
        let cookie_hi = u32::from_ne_bytes([p[12], p[13], p[14], p[15]]) as u64;
        let netid = match udiag_type {
            1 => "u_str",
            2 => "u_dgr",
            5 => "u_seq",
            _ => "u_str",
        };
        let mut path = None;
        let mut peer = None;
        let mut rqueue = 0u32;
        let mut wqueue = 0u32;
        for (at, av) in parse_nlattrs(&p[16..]) {
            match at {
                0 => {
                    let mut name = av.to_vec();
                    if name.first() == Some(&0) && name.len() > 1 {
                        name[0] = b'@';
                    } else if name.last() == Some(&0) {
                        name.pop();
                    }
                    path = Some(name);
                }
                2 => peer = attr_u32(av),
                4 if av.len() >= 8 => {
                    rqueue = u32::from_ne_bytes([av[0], av[1], av[2], av[3]]);
                    wqueue = u32::from_ne_bytes([av[4], av[5], av[6], av[7]]);
                }
                _ => {}
            }
        }
        let local_str = match &path {
            Some(name) if !name.is_empty() => String::from_utf8_lossy(name).into_owned(),
            _ => String::from("*"),
        };
        let peer_str = match peer {
            Some(pid_ino) if pid_ino != 0 => format!("* {pid_ino}"),
            _ => String::from("*"),
        };
        out.push(SsSocket {
            netid: String::from(netid),
            proto: SsProto::Unix,
            family: AF_UNIX,
            state,
            recv_q: rqueue,
            send_q: wqueue,
            local_addr: format!("{local_str} {ino}"),
            local_port: 0,
            peer_addr: peer_str,
            peer_port: 0,
            uid: 0,
            inode: ino,
            sk_cookie: cookie_lo | (cookie_hi << 32),
            timer_info: None,
            mem_info: None,
            tcp_info: None,
            tos: None,
            tclass: None,
            cgroup_id: None,
            nl_proto: None,
            nl_portid: None,
        });
    }
    Ok(out)
}

fn decode_netlink_diag_msgs(raw: &[u8]) -> Result<Vec<SsSocket>, i32> {
    let msgs = parse_nlmsgs(raw)?;
    let mut out = Vec::new();
    for msg in msgs {
        let p = msg.payload;
        if p.len() < 20 {
            continue;
        }
        let nl_proto = p[2];
        let state = p[3];
        let portid = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
        let dst_portid = u32::from_ne_bytes([p[8], p[9], p[10], p[11]]);
        let ino = u32::from_ne_bytes([p[16], p[17], p[18], p[19]]) as u64;
        let proto_name = netlink_proto_name(nl_proto);
        out.push(SsSocket {
            netid: String::from("nl"),
            proto: SsProto::Netlink,
            family: AF_NETLINK,
            state,
            recv_q: 0,
            send_q: 0,
            local_addr: format!("{proto_name}:{portid}"),
            local_port: 0,
            peer_addr: format!("{proto_name}:{dst_portid}"),
            peer_port: 0,
            uid: 0,
            inode: ino,
            sk_cookie: 0,
            timer_info: None,
            mem_info: None,
            tcp_info: None,
            tos: None,
            tclass: None,
            cgroup_id: None,
            nl_proto: Some(nl_proto),
            nl_portid: Some(portid),
        });
    }
    Ok(out)
}

fn decode_packet_diag_msgs(raw: &[u8]) -> Result<Vec<SsSocket>, i32> {
    let msgs = parse_nlmsgs(raw)?;
    let mut out = Vec::new();
    for msg in msgs {
        let p = msg.payload;
        if p.len() < 16 {
            continue;
        }
        let ptype = p[1];
        let num = u16::from_be_bytes([p[2], p[3]]);
        let ino = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]) as u64;
        let netid = if ptype == 2 { "p_dgr" } else { "p_raw" };
        out.push(SsSocket {
            netid: String::from(netid),
            proto: SsProto::Packet,
            family: AF_PACKET,
            state: 7,
            recv_q: 0,
            send_q: 0,
            local_addr: format!("{num:04x}:*"),
            local_port: num,
            peer_addr: String::from("*"),
            peer_port: 0,
            uid: 0,
            inode: ino,
            sk_cookie: 0,
            timer_info: None,
            mem_info: None,
            tcp_info: None,
            tos: None,
            tclass: None,
            cgroup_id: None,
            nl_proto: None,
            nl_portid: None,
        });
    }
    Ok(out)
}

fn netlink_proto_name(p: u8) -> &'static str {
    match p {
        0 => "rtnl",
        4 => "tcpdiag",
        9 => "audit",
        11 => "xfrm",
        12 => "selinux",
        15 => "uevent",
        16 => "genl",
        _ => "nl",
    }
}

fn parse_proc_net_addr_port(tok: &[u8], is_v6: bool) -> Option<(String, u16)> {
    let colon = tok.iter().position(|&c| c == b':')?;
    let hex_ip = &tok[..colon];
    let hex_port = &tok[colon + 1..];
    let port = parse_hex_u32(hex_port)? as u16;
    if !is_v6 && hex_ip.len() == 8 {
        let v = parse_hex_u32(hex_ip)?;
        let bytes = v.to_ne_bytes();
        let s = format_ipv4(bytes);
        Some((String::from_utf8_lossy(&s).into_owned(), port))
    } else if is_v6 && hex_ip.len() == 32 {
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let w = parse_hex_u32(&hex_ip[i * 8..(i + 1) * 8])?;
            let b = w.to_ne_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&b);
        }
        let s = format_ipv6(bytes);
        Some((String::from_utf8_lossy(&s).into_owned(), port))
    } else {
        None
    }
}

fn parse_proc_net_inet(data: &[u8], proto: SsProto, is_v6: bool) -> Vec<SsSocket> {
    let family = if is_v6 { AF_INET6 } else { AF_INET };
    let mut out = Vec::new();
    for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
        if idx == 0 {
            continue;
        }
        let cols = split_ws(line);
        if cols.len() < 10 {
            continue;
        }
        let Some((local_addr, local_port)) = parse_proc_net_addr_port(cols[1], is_v6) else {
            continue;
        };
        let Some((peer_addr, peer_port)) = parse_proc_net_addr_port(cols[2], is_v6) else {
            continue;
        };
        let state = parse_hex_u32(cols[3]).unwrap_or(0) as u8;
        let (send_q, recv_q) = if let Some(c) = cols[4].iter().position(|&b| b == b':') {
            (
                parse_hex_u32(&cols[4][..c]).unwrap_or(0),
                parse_hex_u32(&cols[4][c + 1..]).unwrap_or(0),
            )
        } else {
            (0, 0)
        };
        let uid = parse_u64_ascii(cols[7]).unwrap_or(0) as u32;
        let inode = parse_u64_ascii(cols[9]).unwrap_or(0);
        out.push(SsSocket {
            netid: String::from(proto.netid()),
            proto,
            family,
            state,
            recv_q,
            send_q,
            local_addr,
            local_port,
            peer_addr,
            peer_port,
            uid,
            inode,
            sk_cookie: 0,
            timer_info: None,
            mem_info: None,
            tcp_info: None,
            tos: None,
            tclass: None,
            cgroup_id: None,
            nl_proto: None,
            nl_portid: None,
        });
    }
    out
}

fn parse_proc_net_unix(data: &[u8]) -> Vec<SsSocket> {
    let mut out = Vec::new();
    for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
        if idx == 0 {
            continue;
        }
        let cols = split_ws(line);
        if cols.len() < 7 {
            continue;
        }
        let stype = parse_hex_u32(cols[4]).unwrap_or(1);
        let state = parse_hex_u32(cols[5]).unwrap_or(1) as u8;
        let inode = parse_u64_ascii(cols[6]).unwrap_or(0);
        let path = cols.get(7).copied().unwrap_or(b"");
        let netid = match stype {
            2 => "u_dgr",
            5 => "u_seq",
            _ => "u_str",
        };
        let mapped_state = match state {
            1 => 7,  // UNCONN
            3 => 1,  // ESTAB
            _ => state,
        };
        let path_disp = if path.is_empty() {
            String::from("*")
        } else {
            String::from_utf8_lossy(path).into_owned()
        };
        out.push(SsSocket {
            netid: String::from(netid),
            proto: SsProto::Unix,
            family: AF_UNIX,
            state: mapped_state,
            recv_q: 0,
            send_q: 0,
            local_addr: format!("{path_disp} {inode}"),
            local_port: 0,
            peer_addr: String::from("*"),
            peer_port: 0,
            uid: 0,
            inode,
            sk_cookie: 0,
            timer_info: None,
            mem_info: None,
            tcp_info: None,
            tos: None,
            tclass: None,
            cgroup_id: None,
            nl_proto: None,
            nl_portid: None,
        });
    }
    out
}

fn parse_proc_net_netlink(data: &[u8]) -> Vec<SsSocket> {
    let mut out = Vec::new();
    for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
        if idx == 0 {
            continue;
        }
        let cols = split_ws(line);
        if cols.len() < 10 {
            continue;
        }
        let proto_num = parse_u64_ascii(cols[1]).unwrap_or(0) as u8;
        let portid = parse_u64_ascii(cols[2]).unwrap_or(0) as u32;
        let rmem = parse_u64_ascii(cols[4]).unwrap_or(0) as u32;
        let wmem = parse_u64_ascii(cols[5]).unwrap_or(0) as u32;
        let inode = parse_u64_ascii(cols[9]).unwrap_or(0);
        let pname = netlink_proto_name(proto_num);
        out.push(SsSocket {
            netid: String::from("nl"),
            proto: SsProto::Netlink,
            family: AF_NETLINK,
            state: 7,
            recv_q: rmem,
            send_q: wmem,
            local_addr: format!("{pname}:{portid}"),
            local_port: 0,
            peer_addr: String::from("*"),
            peer_port: 0,
            uid: 0,
            inode,
            sk_cookie: 0,
            timer_info: None,
            mem_info: None,
            tcp_info: None,
            tos: None,
            tclass: None,
            cgroup_id: None,
            nl_proto: Some(proto_num),
            nl_portid: Some(portid),
        });
    }
    out
}

fn parse_proc_net_packet(data: &[u8]) -> Vec<SsSocket> {
    let mut out = Vec::new();
    for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
        if idx == 0 {
            continue;
        }
        let cols = split_ws(line);
        if cols.len() < 9 {
            continue;
        }
        let ptype = parse_u64_ascii(cols[2]).unwrap_or(3);
        let proto = parse_hex_u32(cols[3]).unwrap_or(0) as u16;
        let iface = parse_u64_ascii(cols[4]).unwrap_or(0);
        let rmem = parse_u64_ascii(cols[6]).unwrap_or(0) as u32;
        let uid = parse_u64_ascii(cols[7]).unwrap_or(0) as u32;
        let inode = parse_u64_ascii(cols[8]).unwrap_or(0);
        let netid = if ptype == 2 { "p_dgr" } else { "p_raw" };
        out.push(SsSocket {
            netid: String::from(netid),
            proto: SsProto::Packet,
            family: AF_PACKET,
            state: 7,
            recv_q: rmem,
            send_q: 0,
            local_addr: format!("{proto:04x}:if{iface}"),
            local_port: proto,
            peer_addr: String::from("*"),
            peer_port: 0,
            uid,
            inode,
            sk_cookie: 0,
            timer_info: None,
            mem_info: None,
            tcp_info: None,
            tos: None,
            tclass: None,
            cgroup_id: None,
            nl_proto: None,
            nl_portid: None,
        });
    }
    out
}

fn collect_proc_socket_inodes(
    sys: &dyn Sys,
    want_threads: bool,
    want_context: bool,
) -> BTreeMap<u64, Vec<SsProcEntry>> {
    let mut map: BTreeMap<u64, Vec<SsProcEntry>> = BTreeMap::new();
    let Ok(proc_entries) = sys.read_dir(b"/proc") else {
        return map;
    };
    for (pid_bytes, _) in proc_entries {
        if pid_bytes.is_empty() || !pid_bytes.iter().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Some(pid_u64) = parse_u64_ascii(&pid_bytes) else {
            continue;
        };
        let pid = pid_u64 as i32;
        let mut comm_path = b"/proc/".to_vec();
        comm_path.extend_from_slice(&pid_bytes);
        comm_path.extend_from_slice(b"/comm");
        let comm = read_sysfs_trimmed(sys, &comm_path).unwrap_or_else(|| pid_bytes.clone());

        let context = if want_context {
            let mut ctx_path = b"/proc/".to_vec();
            ctx_path.extend_from_slice(&pid_bytes);
            ctx_path.extend_from_slice(b"/attr/current");
            read_sysfs_trimmed(sys, &ctx_path).unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut fd_dir = b"/proc/".to_vec();
        fd_dir.extend_from_slice(&pid_bytes);
        fd_dir.extend_from_slice(b"/fd");
        if let Ok(fds) = sys.read_dir(&fd_dir) {
            for (fd_name, _) in fds {
                if fd_name == b"." || fd_name == b".." {
                    continue;
                }
                let mut link_path = fd_dir.clone();
                link_path.push(b'/');
                link_path.extend_from_slice(&fd_name);
                if let Ok(target) = sys.readlink(&link_path) {
                    if let Some(rest) = target.strip_prefix(b"socket:[") {
                        if let Some(ino_bytes) = rest.strip_suffix(b"]") {
                            if let Some(ino) = parse_u64_ascii(ino_bytes) {
                                map.entry(ino).or_default().push(SsProcEntry {
                                    pid,
                                    tid: pid,
                                    fd: fd_name,
                                    comm: comm.clone(),
                                    context: context.clone(),
                                });
                            }
                        }
                    }
                }
            }
        }

        if want_threads {
            let mut task_dir = b"/proc/".to_vec();
            task_dir.extend_from_slice(&pid_bytes);
            task_dir.extend_from_slice(b"/task");
            if let Ok(tasks) = sys.read_dir(&task_dir) {
                for (tid_bytes, _) in tasks {
                    if tid_bytes == pid_bytes || !tid_bytes.iter().all(|b| b.is_ascii_digit()) {
                        continue;
                    }
                    let tid = parse_u64_ascii(&tid_bytes).unwrap_or(pid_u64) as i32;
                    let mut tfd_dir = task_dir.clone();
                    tfd_dir.push(b'/');
                    tfd_dir.extend_from_slice(&tid_bytes);
                    tfd_dir.extend_from_slice(b"/fd");
                    if let Ok(fds) = sys.read_dir(&tfd_dir) {
                        for (fd_name, _) in fds {
                            if fd_name == b"." || fd_name == b".." {
                                continue;
                            }
                            let mut link_path = tfd_dir.clone();
                            link_path.push(b'/');
                            link_path.extend_from_slice(&fd_name);
                            if let Ok(target) = sys.readlink(&link_path) {
                                if let Some(rest) = target.strip_prefix(b"socket:[") {
                                    if let Some(ino_bytes) = rest.strip_suffix(b"]") {
                                        if let Some(ino) = parse_u64_ascii(ino_bytes) {
                                            map.entry(ino).or_default().push(SsProcEntry {
                                                pid,
                                                tid,
                                                fd: fd_name,
                                                comm: comm.clone(),
                                                context: context.clone(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    map
}

fn render_ss_summary(sys: &dyn Sys) -> String {
    let mut total_sockets = 0u64;
    let mut tcp_inuse = 0u64;
    let mut tcp_orphan = 0u64;
    let mut tcp_tw = 0u64;
    let mut tcp_alloc = 0u64;
    let mut udp_inuse = 0u64;
    let mut raw_inuse = 0u64;
    let mut frag_inuse = 0u64;
    let mut tcp6_inuse = 0u64;
    let mut udp6_inuse = 0u64;
    let mut raw6_inuse = 0u64;
    let mut frag6_inuse = 0u64;

    if let Ok(s) = sys.read_file(b"/proc/net/sockstat") {
        for line in s.split(|&b| b == b'\n') {
            let cols = split_ws(line);
            if cols.is_empty() {
                continue;
            }
            if cols[0] == b"sockets:" && cols.len() >= 3 {
                total_sockets = parse_u64_ascii(cols[2]).unwrap_or(0);
            } else if cols[0] == b"TCP:" {
                let mut idx = 1;
                while idx + 1 < cols.len() {
                    let v = parse_u64_ascii(cols[idx + 1]).unwrap_or(0);
                    match cols[idx] {
                        b"inuse" => tcp_inuse = v,
                        b"orphan" => tcp_orphan = v,
                        b"tw" => tcp_tw = v,
                        b"alloc" => tcp_alloc = v,
                        _ => {}
                    }
                    idx += 2;
                }
            } else if cols[0] == b"UDP:" && cols.len() >= 3 {
                udp_inuse = parse_u64_ascii(cols[2]).unwrap_or(0);
            } else if cols[0] == b"RAW:" && cols.len() >= 3 {
                raw_inuse = parse_u64_ascii(cols[2]).unwrap_or(0);
            } else if cols[0] == b"FRAG:" && cols.len() >= 3 {
                frag_inuse = parse_u64_ascii(cols[2]).unwrap_or(0);
            }
        }
    }
    if let Ok(s6) = sys.read_file(b"/proc/net/sockstat6") {
        for line in s6.split(|&b| b == b'\n') {
            let cols = split_ws(line);
            if cols.len() < 3 {
                continue;
            }
            let v = parse_u64_ascii(cols[2]).unwrap_or(0);
            match cols[0] {
                b"TCP6:" => tcp6_inuse = v,
                b"UDP6:" => udp6_inuse = v,
                b"RAW6:" => raw6_inuse = v,
                b"FRAG6:" => frag6_inuse = v,
                _ => {}
            }
        }
    }

    let tcp_closed = tcp_alloc.saturating_sub(tcp_inuse);
    let tcp_tot = tcp_inuse + tcp6_inuse;
    let udp_tot = udp_inuse + udp6_inuse;
    let raw_tot = raw_inuse + raw6_inuse;
    let frag_tot = frag_inuse + frag6_inuse;
    let inet_v4 = raw_inuse + udp_inuse + tcp_inuse;
    let inet_v6 = raw6_inuse + udp6_inuse + tcp6_inuse;
    let inet_tot = inet_v4 + inet_v6;

    let mut out = String::new();
    let _ = writeln!(out, "Total: {total_sockets}");
    let _ = writeln!(
        out,
        "TCP:   {} (estab {tcp_inuse}, closed {tcp_closed}, orphaned {tcp_orphan}, timewait {tcp_tw})",
        tcp_alloc + tcp_tw
    );
    let _ = writeln!(out, "\nTransport Total     IP        IPv6");
    let _ = writeln!(out, "*\t  {total_sockets:<10}-         -");
    let _ = writeln!(out, "RAW\t  {raw_tot:<10}{raw_inuse:<10}{raw6_inuse}");
    let _ = writeln!(out, "UDP\t  {udp_tot:<10}{udp_inuse:<10}{udp6_inuse}");
    let _ = writeln!(out, "TCP\t  {tcp_tot:<10}{tcp_inuse:<10}{tcp6_inuse}");
    let _ = writeln!(out, "INET\t  {inet_tot:<10}{inet_v4:<10}{inet_v6}");
    let _ = writeln!(out, "FRAG\t  {frag_tot:<10}{frag_inuse:<10}{frag6_inuse}");
    out
}

#[derive(Clone, Copy)]
enum SsCmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone)]
enum SsExpr {
    PortCmp { is_sport: bool, op: SsCmpOp, port: u16 },
    AddrMatch { is_src: bool, op: SsCmpOp, addr: String },
    And(Box<SsExpr>, Box<SsExpr>),
    Or(Box<SsExpr>, Box<SsExpr>),
    Not(Box<SsExpr>),
}

fn tokenize_ss_filter(tokens: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for &t in tokens {
        for part in split_ws(t) {
            let mut cur = Vec::new();
            for &b in part {
                if b == b'(' || b == b')' {
                    if !cur.is_empty() {
                        out.push(core::mem::take(&mut cur));
                    }
                    out.push(vec![b]);
                } else {
                    cur.push(b);
                }
            }
            if !cur.is_empty() {
                out.push(cur);
            }
        }
    }
    out
}

fn parse_ss_cmp_op(tok: &[u8]) -> Option<SsCmpOp> {
    match tok {
        b"=" | b"==" | b"eq" => Some(SsCmpOp::Eq),
        b"!=" | b"ne" => Some(SsCmpOp::Ne),
        b"<" | b"lt" => Some(SsCmpOp::Lt),
        b"<=" | b"le" => Some(SsCmpOp::Le),
        b">" | b"gt" => Some(SsCmpOp::Gt),
        b">=" | b"ge" => Some(SsCmpOp::Ge),
        _ => None,
    }
}

struct SsFilterParser<'a> {
    toks: &'a [Vec<u8>],
    pos: usize,
    state_mask: u32,
    has_state: bool,
}

impl<'a> SsFilterParser<'a> {
    fn peek(&self) -> Option<&[u8]> {
        self.toks.get(self.pos).map(|v| v.as_slice())
    }

    fn parse_or(&mut self) -> Option<SsExpr> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some(b"or".as_slice()) {
            self.pos += 1;
            if let Some(rhs) = self.parse_and() {
                lhs = SsExpr::Or(Box::new(lhs), Box::new(rhs));
            }
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<SsExpr> {
        let mut lhs = self.parse_not()?;
        loop {
            match self.peek() {
                None | Some(b")") | Some(b"or") => break,
                Some(b"and") => {
                    self.pos += 1;
                    if let Some(rhs) = self.parse_not() {
                        lhs = SsExpr::And(Box::new(lhs), Box::new(rhs));
                    }
                }
                Some(_) => {
                    if let Some(rhs) = self.parse_not() {
                        lhs = SsExpr::And(Box::new(lhs), Box::new(rhs));
                    } else {
                        break;
                    }
                }
            }
        }
        Some(lhs)
    }

    fn parse_not(&mut self) -> Option<SsExpr> {
        if self.peek() == Some(b"not".as_slice()) || self.peek() == Some(b"!".as_slice()) {
            self.pos += 1;
            let inner = self.parse_not()?;
            return Some(SsExpr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Option<SsExpr> {
        while let Some(t) = self.peek() {
            if t == b"(" {
                self.pos += 1;
                let e = self.parse_or();
                if self.peek() == Some(b")".as_slice()) {
                    self.pos += 1;
                }
                return e;
            }
            if t == b")" || t == b"or" || t == b"and" {
                return None;
            }
            if t == b"state" && self.pos + 1 < self.toks.len() {
                if let Some(m) = ss_state_from_name(&self.toks[self.pos + 1]) {
                    self.state_mask |= m;
                    self.has_state = true;
                }
                self.pos += 2;
                continue;
            }
            if t == b"exclude" && self.pos + 1 < self.toks.len() {
                if let Some(m) = ss_state_from_name(&self.toks[self.pos + 1]) {
                    if !self.has_state {
                        self.state_mask = 0xFFF;
                        self.has_state = true;
                    }
                    self.state_mask &= !m;
                }
                self.pos += 2;
                continue;
            }
            if (t == b"sport" || t == b"dport") && self.pos + 1 < self.toks.len() {
                let is_sport = t == b"sport";
                self.pos += 1;
                let op = if let Some(o) = self.peek().and_then(parse_ss_cmp_op) {
                    self.pos += 1;
                    o
                } else {
                    SsCmpOp::Eq
                };
                if let Some(ptok_raw) = self.peek() {
                    let ptok = ptok_raw.strip_prefix(b":").unwrap_or(ptok_raw);
                    if let Some(port) = parse_u64_ascii(ptok).and_then(|v| u16::try_from(v).ok()) {
                        self.pos += 1;
                        return Some(SsExpr::PortCmp { is_sport, op, port });
                    }
                }
                continue;
            }
            if (t == b"src" || t == b"dst") && self.pos + 1 < self.toks.len() {
                let is_src = t == b"src";
                self.pos += 1;
                let op = if let Some(o) = self.peek().and_then(parse_ss_cmp_op) {
                    self.pos += 1;
                    o
                } else {
                    SsCmpOp::Eq
                };
                if let Some(atok) = self.peek() {
                    let addr = String::from_utf8_lossy(atok).into_owned();
                    self.pos += 1;
                    return Some(SsExpr::AddrMatch { is_src, op, addr });
                }
                continue;
            }
            self.pos += 1;
        }
        None
    }
}

fn parse_ss_filter_expr(tokens: &[&[u8]]) -> (u32, Option<SsExpr>, bool) {
    let toks = tokenize_ss_filter(tokens);
    let mut parser = SsFilterParser {
        toks: &toks,
        pos: 0,
        state_mask: 0,
        has_state: false,
    };
    let mut expr: Option<SsExpr> = None;
    while parser.pos < parser.toks.len() {
        if let Some(e) = parser.parse_or() {
            expr = Some(match expr {
                Some(prev) => SsExpr::And(Box::new(prev), Box::new(e)),
                None => e,
            });
        } else if parser.pos < parser.toks.len() {
            parser.pos += 1;
        }
    }
    (if parser.has_state { parser.state_mask } else { 0 }, expr, parser.has_state)
}

fn ss_matches_expr(sock: &SsSocket, expr: &SsExpr) -> bool {
    match expr {
        SsExpr::PortCmp { is_sport, op, port } => {
            let p = if *is_sport { sock.local_port } else { sock.peer_port };
            match op {
                SsCmpOp::Eq => p == *port,
                SsCmpOp::Ne => p != *port,
                SsCmpOp::Lt => p < *port,
                SsCmpOp::Le => p <= *port,
                SsCmpOp::Gt => p > *port,
                SsCmpOp::Ge => p >= *port,
            }
        }
        SsExpr::AddrMatch { is_src, op, addr } => {
            let target = if *is_src { &sock.local_addr } else { &sock.peer_addr };
            let clean = addr.split('/').next().unwrap_or(addr);
            let eq = target == clean;
            match op {
                SsCmpOp::Ne => !eq,
                _ => eq,
            }
        }
        SsExpr::And(a, b) => ss_matches_expr(sock, a) && ss_matches_expr(sock, b),
        SsExpr::Or(a, b) => ss_matches_expr(sock, a) || ss_matches_expr(sock, b),
        SsExpr::Not(a) => !ss_matches_expr(sock, a),
    }
}

fn run_ss_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"ss", args, sys) {
        return rc;
    }

    let mut tcp = false;
    let mut udp = false;
    let mut raw = false;
    let mut unix = false;
    let mut packet = false;
    let mut dccp = false;
    let mut sctp = false;
    let mut netlink = false;
    let mut only_v4 = false;
    let mut only_v6 = false;
    let mut listening = false;
    let mut all = false;
    let mut bound_inactive = false;
    let mut numeric = false;
    let mut _resolve = false;
    let mut extended = false;
    let mut memory = false;
    let mut info = false;
    let mut summary = false;
    let mut no_header = false;
    let mut oneline = false;
    let mut no_queues = false;
    let mut processes = false;
    let mut threads = false;
    let mut context = false;
    let mut timers = false;
    let mut show_tos = false;
    let mut show_cgroup = false;
    let mut explicit_proto = false;
    let mut filter_tokens: Vec<&[u8]> = Vec::new();
    let mut filter_file_owned: Vec<Vec<u8>> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            filter_tokens.extend_from_slice(&args[i..]);
            break;
        }
        if a == b"--" {
            filter_tokens.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a.starts_with(b"--") {
            let (name, val) = match a.iter().position(|&b| b == b'=') {
                Some(idx) => (&a[..idx], Some(&a[idx + 1..])),
                None => (a, None),
            };
            match name {
                b"--tcp" => { tcp = true; explicit_proto = true; }
                b"--udp" => { udp = true; explicit_proto = true; }
                b"--raw" => { raw = true; explicit_proto = true; }
                b"--unix" => { unix = true; explicit_proto = true; }
                b"--packet" => { packet = true; explicit_proto = true; }
                b"--dccp" => { dccp = true; explicit_proto = true; }
                b"--sctp" => { sctp = true; explicit_proto = true; }
                b"--tipc" | b"--tipcinfo" | b"--vsock" | b"--xdp" | b"--mptcp" => {
                    explicit_proto = true;
                }
                b"--inet-sockopt" | b"--bpf-maps" => {}
                b"--bpf-map-id" => {
                    if val.is_none() && i + 1 < args.len() {
                        i += 1;
                    }
                }
                b"--ipv4" => only_v4 = true,
                b"--ipv6" => only_v6 = true,
                b"--listening" => listening = true,
                b"--all" => all = true,
                b"--bound-inactive" => bound_inactive = true,
                b"--numeric" => numeric = true,
                b"--resolve" => _resolve = true,
                b"--extended" => extended = true,
                b"--memory" => memory = true,
                b"--info" => info = true,
                b"--summary" => summary = true,
                b"--no-header" => no_header = true,
                b"--oneline" => oneline = true,
                b"--no-queues" => no_queues = true,
                b"--processes" => processes = true,
                b"--threads" => { threads = true; processes = true; }
                b"--context" | b"--contexts" => { context = true; processes = true; }
                b"--options" => timers = true,
                b"--tos" => show_tos = true,
                b"--cgroup" => show_cgroup = true,
                b"--net" => {
                    let ns = if let Some(v) = val { v } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
                    if let Err(e) = switch_netns_by_name(sys, ns) {
                        let msg = format!("Cannot open network namespace \"{}\": {}\n", String::from_utf8_lossy(ns), strerror_linux(e));
                        write_err(sys, msg.as_bytes());
                        return 1;
                    }
                }
                b"--family" => {
                    let fam = if let Some(v) = val { v } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
                    explicit_proto = true;
                    match fam {
                        b"inet" => { only_v4 = true; tcp = true; udp = true; raw = true; }
                        b"inet6" => { only_v6 = true; tcp = true; udp = true; raw = true; }
                        b"unix" => unix = true,
                        b"link" => packet = true,
                        b"netlink" => netlink = true,
                        b"tipc" | b"vsock" | b"xdp" | b"mptcp" => {}
                        _ => {}
                    }
                }
                b"--query" | b"--socket" => {
                    let q = if let Some(v) = val { v } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
                    explicit_proto = true;
                    for part in q.split(|&b| b == b',') {
                        match part {
                            b"all" => { tcp = true; udp = true; raw = true; unix = true; packet = true; netlink = true; dccp = true; sctp = true; }
                            b"inet" => { tcp = true; udp = true; raw = true; dccp = true; sctp = true; }
                            b"tcp" => tcp = true,
                            b"udp" => udp = true,
                            b"raw" => raw = true,
                            b"unix" | b"unix_stream" | b"unix_dgram" | b"unix_seqpacket" => unix = true,
                            b"packet" | b"packet_raw" | b"packet_dgram" => packet = true,
                            b"netlink" => netlink = true,
                            b"dccp" => dccp = true,
                            b"sctp" => sctp = true,
                            b"tipc" | b"vsock" | b"xdp" | b"mptcp" => {}
                            _ => {}
                        }
                    }
                }
                b"--filter" => {
                    let fp = if let Some(v) = val { v } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
                    if let Ok(data) = read_file_or_stdin(sys, fp) {
                        for tok in split_ws(&data) {
                            filter_file_owned.push(tok.to_vec());
                        }
                    }
                }
                b"--help" => return try_catalog_help_version(b"ss", &[b"--help"], sys).unwrap_or(0),
                b"--version" => return try_catalog_help_version(b"ss", &[b"-V"], sys).unwrap_or(0),
                _ => {
                    let msg = format!("ss: unrecognized option '{}'\n", String::from_utf8_lossy(a));
                    write_err(sys, msg.as_bytes());
                    return 255;
                }
            }
            i += 1;
            continue;
        }

        let shorts = &a[1..];
        let mut j = 0;
        while j < shorts.len() {
            match shorts[j] {
                b't' => { tcp = true; explicit_proto = true; }
                b'u' => { udp = true; explicit_proto = true; }
                b'w' => { raw = true; explicit_proto = true; }
                b'x' => { unix = true; explicit_proto = true; }
                b'0' => { packet = true; explicit_proto = true; }
                b'd' => { dccp = true; explicit_proto = true; }
                b'S' => { sctp = true; explicit_proto = true; }
                b'4' => only_v4 = true,
                b'6' => only_v6 = true,
                b'l' => listening = true,
                b'a' => all = true,
                b'B' => bound_inactive = true,
                b'n' => numeric = true,
                b'r' => _resolve = true,
                b'e' => extended = true,
                b'm' => memory = true,
                b'i' => info = true,
                b's' => summary = true,
                b'H' => no_header = true,
                b'O' => oneline = true,
                b'Q' => no_queues = true,
                b'p' => processes = true,
                b'T' => { threads = true; processes = true; }
                b'Z' | b'z' => { context = true; processes = true; }
                b'o' => timers = true,
                b'f' => {
                    let fam = if j + 1 < shorts.len() { &shorts[j + 1..] } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
                    explicit_proto = true;
                    match fam {
                        b"inet" => { only_v4 = true; tcp = true; udp = true; raw = true; }
                        b"inet6" => { only_v6 = true; tcp = true; udp = true; raw = true; }
                        b"unix" => unix = true,
                        b"link" => packet = true,
                        b"netlink" => netlink = true,
                        b"tipc" | b"vsock" | b"xdp" | b"mptcp" => {}
                        _ => {}
                    }
                    break;
                }
                b'A' => {
                    let q = if j + 1 < shorts.len() { &shorts[j + 1..] } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
                    explicit_proto = true;
                    for part in q.split(|&b| b == b',') {
                        match part {
                            b"all" => { tcp = true; udp = true; raw = true; unix = true; packet = true; netlink = true; dccp = true; sctp = true; }
                            b"tcp" => tcp = true,
                            b"udp" => udp = true,
                            b"raw" => raw = true,
                            b"unix" => unix = true,
                            b"packet" => packet = true,
                            b"netlink" => netlink = true,
                            b"dccp" => dccp = true,
                            b"sctp" => sctp = true,
                            b"tipc" | b"vsock" | b"xdp" | b"mptcp" => {}
                            _ => {}
                        }
                    }
                    break;
                }
                b'N' => {
                    let ns = if j + 1 < shorts.len() { &shorts[j + 1..] } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
                    if let Err(e) = switch_netns_by_name(sys, ns) {
                        let msg = format!("Cannot open network namespace \"{}\": {}\n", String::from_utf8_lossy(ns), strerror_linux(e));
                        write_err(sys, msg.as_bytes());
                        return 1;
                    }
                    break;
                }
                b'F' => {
                    let fp = if j + 1 < shorts.len() { &shorts[j + 1..] } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
                    if let Ok(data) = read_file_or_stdin(sys, fp) {
                        for tok in split_ws(&data) {
                            filter_file_owned.push(tok.to_vec());
                        }
                    }
                    break;
                }
                b'D' => {
                    if j + 1 >= shorts.len() && i + 1 < args.len() {
                        i += 1;
                    }
                    break;
                }
                b'h' => return try_catalog_help_version(b"ss", &[b"-h"], sys).unwrap_or(0),
                b'V' => return try_catalog_help_version(b"ss", &[b"-V"], sys).unwrap_or(0),
                b'M' | b'K' | b'b' | b'E' => {}
                ch => {
                    let msg = format!("ss: invalid option -- '{}'\n", ch as char);
                    write_err(sys, msg.as_bytes());
                    return 255;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if summary {
        let out = render_ss_summary(sys);
        write_out(sys, out.as_bytes());
        return 0;
    }

    if !explicit_proto {
        tcp = true;
        udp = true;
        raw = true;
        dccp = true;
        sctp = true;
        if !only_v4 && !only_v6 {
            unix = true;
            packet = true;
            netlink = true;
        }
    }

    let mut all_filter_tokens: Vec<&[u8]> = filter_file_owned.iter().map(|v| v.as_slice()).collect();
    all_filter_tokens.extend_from_slice(&filter_tokens);
    let (expr_states, exprs, has_expr_state) = parse_ss_filter_expr(&all_filter_tokens);

    let state_mask: u32 = if has_expr_state {
        expr_states
    } else if all {
        0xFFF
    } else if listening {
        (1 << 10) | (1 << 7)
    } else if bound_inactive {
        1 << 7
    } else {
        0xFFF & !((1 << 10) | (1 << 7))
    };

    let mut ext = 0u8;
    if memory {
        ext |= 1 | 64; // INET_DIAG_MEMINFO | INET_DIAG_SKMEMINFO
    }
    if info {
        ext |= 2 | 8; // INET_DIAG_INFO | INET_DIAG_CONG
    }
    if show_tos {
        ext |= 16 | 32;
    }

    let mut sockets: Vec<SsSocket> = Vec::new();
    let families: &[u8] = match (only_v4, only_v6) {
        (true, false) => &[AF_INET],
        (false, true) => &[AF_INET6],
        _ => &[AF_INET, AF_INET6],
    };

    let tcpdiag_file = sys.env_var(b"TCPDIAG_FILE");
    let mut query_inet = |proto_num: u8, ss_proto: SsProto, proc4: &[u8], proc6: &[u8]| {
        if ss_proto == SsProto::Tcp {
            if let Some(ref tf) = tcpdiag_file {
                if let Ok(raw_bytes) = sys.read_file(tf) {
                    if let Ok(mut decoded) = decode_inet_diag_msgs(&raw_bytes, ss_proto) {
                        decoded.retain(|s| families.contains(&s.family));
                        sockets.append(&mut decoded);
                        return;
                    }
                }
            }
        }
        for &fam in families {
            let req = build_inet_diag_req(fam, proto_num, state_mask, ext);
            match nl_talk_parsed(sys, NETLINK_SOCK_DIAG, &req) {
                Ok(raw_bytes) => {
                    if let Ok(mut decoded) = decode_inet_diag_msgs(&raw_bytes, ss_proto) {
                        if !decoded.is_empty() {
                            sockets.append(&mut decoded);
                            continue;
                        }
                    }
                    // If netlink returned empty (e.g., mock only populated /proc/net), try /proc/net
                    let ppath = if fam == AF_INET { proc4 } else { proc6 };
                    if let Ok(data) = sys.read_file(ppath) {
                        sockets.extend(parse_proc_net_inet(&data, ss_proto, fam == AF_INET6));
                    }
                }
                Err(_) => {
                    let ppath = if fam == AF_INET { proc4 } else { proc6 };
                    if let Ok(data) = sys.read_file(ppath) {
                        sockets.extend(parse_proc_net_inet(&data, ss_proto, fam == AF_INET6));
                    }
                }
            }
        }
    };

    if tcp {
        query_inet(6, SsProto::Tcp, b"/proc/net/tcp", b"/proc/net/tcp6");
    }
    if udp {
        query_inet(17, SsProto::Udp, b"/proc/net/udp", b"/proc/net/udp6");
    }
    if raw {
        query_inet(255, SsProto::Raw, b"/proc/net/raw", b"/proc/net/raw6");
    }
    if dccp {
        query_inet(33, SsProto::Dccp, b"/proc/net/dccp", b"/proc/net/dccp6");
    }
    if sctp {
        query_inet(132, SsProto::Sctp, b"/proc/net/sctp/eps", b"/proc/net/sctp/assocs");
    }
    if unix {
        let req = build_unix_diag_req(state_mask);
        match nl_talk_parsed(sys, NETLINK_SOCK_DIAG, &req) {
            Ok(raw_bytes) => {
                if let Ok(mut decoded) = decode_unix_diag_msgs(&raw_bytes) {
                    if !decoded.is_empty() {
                        sockets.append(&mut decoded);
                    } else if let Ok(data) = sys.read_file(b"/proc/net/unix") {
                        sockets.extend(parse_proc_net_unix(&data));
                    }
                }
            }
            Err(_) => {
                if let Ok(data) = sys.read_file(b"/proc/net/unix") {
                    sockets.extend(parse_proc_net_unix(&data));
                }
            }
        }
    }
    if netlink {
        let req = build_netlink_diag_req();
        match nl_talk_parsed(sys, NETLINK_SOCK_DIAG, &req) {
            Ok(raw_bytes) => {
                if let Ok(mut decoded) = decode_netlink_diag_msgs(&raw_bytes) {
                    if !decoded.is_empty() {
                        sockets.append(&mut decoded);
                    } else if let Ok(data) = sys.read_file(b"/proc/net/netlink") {
                        sockets.extend(parse_proc_net_netlink(&data));
                    }
                }
            }
            Err(_) => {
                if let Ok(data) = sys.read_file(b"/proc/net/netlink") {
                    sockets.extend(parse_proc_net_netlink(&data));
                }
            }
        }
    }
    if packet {
        let req = build_packet_diag_req();
        match nl_talk_parsed(sys, NETLINK_SOCK_DIAG, &req) {
            Ok(raw_bytes) => {
                if let Ok(mut decoded) = decode_packet_diag_msgs(&raw_bytes) {
                    if !decoded.is_empty() {
                        sockets.append(&mut decoded);
                    } else if let Ok(data) = sys.read_file(b"/proc/net/packet") {
                        sockets.extend(parse_proc_net_packet(&data));
                    }
                }
            }
            Err(_) => {
                if let Ok(data) = sys.read_file(b"/proc/net/packet") {
                    sockets.extend(parse_proc_net_packet(&data));
                }
            }
        }
    }

    // Apply state and filter expressions
    sockets.retain(|s| {
        if has_expr_state {
            if ((1u32 << s.state) & state_mask) == 0 {
                return false;
            }
        } else if all {
            // show all
        } else if listening {
            let is_listen = s.state == 10
                || (matches!(s.proto, SsProto::Udp | SsProto::Raw | SsProto::Unix | SsProto::Packet | SsProto::Netlink)
                    && s.state == 7);
            if !is_listen {
                return false;
            }
        } else if bound_inactive {
            if s.proto != SsProto::Tcp || s.state != 7 || s.local_port == 0 {
                return false;
            }
        } else {
            // Default: connected non-listening sockets
            if s.state == 10 || (s.state == 7 && s.proto != SsProto::Netlink) {
                return false;
            }
        }
        if let Some(ref e) = exprs {
            ss_matches_expr(s, e)
        } else {
            true
        }
    });

    let proc_map = if processes {
        collect_proc_socket_inodes(sys, threads, context)
    } else {
        BTreeMap::new()
    };

    let show_netid = !explicit_proto || (tcp as u8 + udp as u8 + raw as u8 + unix as u8 + packet as u8 + dccp as u8 + sctp as u8 + netlink as u8) > 1;
    let disp_rows: Vec<(&'static str, String, String)> = sockets
        .iter()
        .map(|s| {
            let st_str = ss_tcp_state_name(s.state, s.proto);
            let (local_disp, peer_disp) = if matches!(s.proto, SsProto::Unix | SsProto::Netlink | SsProto::Packet) {
                (s.local_addr.clone(), s.peer_addr.clone())
            } else {
                (
                    format_ss_endpoint(s.family, &s.local_addr, s.local_port, numeric),
                    format_ss_endpoint(s.family, &s.peer_addr, s.peer_port, numeric),
                )
            };
            (st_str, local_disp, peer_disp)
        })
        .collect();

    let mut w_netid = if !no_header { 5usize } else { 0usize };
    let mut w_state = if !no_header { 5usize } else { 0usize };
    let mut w_recv = 6usize;
    let mut w_send = 6usize;
    let mut w_local = if !no_header { 18usize } else { 0usize };
    let mut w_peer = if !no_header { 17usize } else { 0usize };
    for (idx, s) in sockets.iter().enumerate() {
        let (st_str, ref local_disp, ref peer_disp) = disp_rows[idx];
        w_netid = w_netid.max(s.netid.len());
        w_state = w_state.max(st_str.len());
        w_recv = w_recv.max(format!("{}", s.recv_q).len());
        w_send = w_send.max(format!("{}", s.send_q).len());
        w_local = w_local.max(local_disp.len());
        w_peer = w_peer.max(peer_disp.len());
    }

    let mut out = String::new();
    if !no_header {
        if show_netid {
            let _ = write!(out, "{:<w_netid$} ", "Netid");
        }
        let _ = write!(out, "{:<w_state$} ", "State");
        if !no_queues {
            let _ = write!(out, "{:<w_recv$} {:<w_send$} ", "Recv-Q", "Send-Q");
        }
        let _ = write!(out, "{:<w_local$} {:<w_peer$}", "Local Address:Port", "Peer Address:Port");
        if processes {
            out.push_str(" Process");
        }
        out.push('\n');
    }

    for (idx, s) in sockets.iter().enumerate() {
        let (st_str, ref local_disp, ref peer_disp) = disp_rows[idx];
        if show_netid {
            let _ = write!(out, "{:<w_netid$} ", s.netid);
        }
        let _ = write!(out, "{st_str:<w_state$} ");
        if !no_queues {
            let _ = write!(out, "{:<w_recv$} {:<w_send$} ", s.recv_q, s.send_q);
        }
        if processes {
            let _ = write!(out, "{local_disp:<w_local$} {peer_disp:<w_peer$}");
        } else {
            let _ = write!(out, "{local_disp:<w_local$} {peer_disp}");
        }

        if processes {
            if let Some(entries) = proc_map.get(&s.inode) {
                out.push_str(" users:(");
                for (k, pe) in entries.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    let cname = String::from_utf8_lossy(&pe.comm);
                    let fdname = String::from_utf8_lossy(&pe.fd);
                    if threads && pe.tid != pe.pid {
                        let _ = write!(out, "(\"{cname}\",pid={},tid={},fd={fdname})", pe.pid, pe.tid);
                    } else {
                        let _ = write!(out, "(\"{cname}\",pid={},fd={fdname})", pe.pid);
                    }
                    if context && !pe.context.is_empty() {
                        let ctx = String::from_utf8_lossy(&pe.context);
                        let _ = write!(out, " proc_ctx={ctx}");
                    }
                }
                out.push(')');
            }
        }

        let mut extra = Vec::new();
        if timers {
            if let Some(ref t) = s.timer_info {
                extra.push(t.clone());
            }
        }
        if extended {
            let mut ext_s = format!("uid:{} ino:{} sk:{:x}", s.uid, s.inode, s.sk_cookie);
            if let Some(p) = s.nl_proto {
                let _ = write!(ext_s, " proto:{p}");
            }
            if let Some(pid) = s.nl_portid {
                let _ = write!(ext_s, " portid:{pid}");
            }
            extra.push(ext_s);
        }
        if memory {
            if let Some(ref m) = s.mem_info {
                extra.push(m.clone());
            }
        }
        if info {
            if let Some(ref ti) = s.tcp_info {
                extra.push(ti.clone());
            }
        }
        if show_tos {
            if let Some(t) = s.tos {
                extra.push(format!("tos:0x{t:x}"));
            }
            if let Some(tc) = s.tclass {
                extra.push(format!("tclass:0x{tc:x}"));
            }
        }
        if show_cgroup {
            if let Some(cg) = s.cgroup_id {
                extra.push(format!("cgroup:/id/{cg}"));
            }
        }

        if !extra.is_empty() {
            if oneline {
                out.push(' ');
                out.push_str(&extra.join(" "));
            } else {
                out.push_str("\n\t ");
                out.push_str(&extra.join(" "));
            }
        }
        out.push('\n');
    }

    write_out(sys, out.as_bytes());
    0
}

// ============================================================================
// Section 3: `ip` and `routel`
// ============================================================================

fn route_type_str(t: u8) -> Option<&'static str> {
    match t {
        1 => None,
        2 => Some("local"),
        3 => Some("broadcast"),
        4 => Some("anycast"),
        5 => Some("multicast"),
        6 => Some("blackhole"),
        7 => Some("unreachable"),
        8 => Some("prohibit"),
        9 => Some("throw"),
        _ => None,
    }
}

fn route_proto_str(p: u8) -> Option<String> {
    match p {
        0 | 3 => None,
        1 => Some(String::from("redirect")),
        2 => Some(String::from("kernel")),
        4 => Some(String::from("static")),
        12 => Some(String::from("ra")),
        16 => Some(String::from("dhcp")),
        other => Some(format!("{other}")),
    }
}

fn route_scope_str(s: u8) -> Option<String> {
    match s {
        0 => None,
        200 => Some(String::from("site")),
        253 => Some(String::from("link")),
        254 => Some(String::from("host")),
        255 => Some(String::from("none")),
        other => Some(format!("{other}")),
    }
}

fn route_table_str(t: u32) -> Option<String> {
    match t {
        254 => None,
        255 => Some(String::from("local")),
        253 => Some(String::from("default")),
        other => Some(format!("{other}")),
    }
}

fn format_route_dst(rt: &NetlinkRoute) -> String {
    let is_v6 = rt.family == AF_INET6;
    let max_len = if is_v6 { 128 } else { 32 };
    let pfx = clamp_prefix_len(is_v6, rt.dst_len as usize);
    if pfx == 0 && rt.dst.is_empty() {
        return String::from("default");
    }
    let addr = if rt.dst.is_empty() {
        if is_v6 {
            String::from("::")
        } else {
            String::from("0.0.0.0")
        }
    } else {
        format_ip_addr(rt.family, &rt.dst)
    };
    if pfx == max_len {
        addr
    } else {
        format!("{addr}/{pfx}")
    }
}

struct FormattedRoute {
    rt_type: Option<&'static str>,
    dst: String,
    gateway: String,
    prefsrc: String,
    protocol: String,
    scope: String,
    dev: String,
    table: String,
    metric: Option<u32>,
    family: u8,
}

fn format_route_fields(rt: &NetlinkRoute) -> FormattedRoute {
    FormattedRoute {
        rt_type: route_type_str(rt.rtm_type),
        dst: format_route_dst(rt),
        gateway: if rt.gateway.is_empty() {
            String::new()
        } else {
            format_ip_addr(rt.family, &rt.gateway)
        },
        prefsrc: if rt.prefsrc.is_empty() {
            String::new()
        } else {
            format_ip_addr(rt.family, &rt.prefsrc)
        },
        protocol: route_proto_str(rt.protocol).unwrap_or_default(),
        scope: route_scope_str(rt.scope).unwrap_or_default(),
        dev: String::from_utf8_lossy(&rt.dev).into_owned(),
        table: route_table_str(rt.table).unwrap_or_default(),
        metric: rt.metric,
        family: rt.family,
    }
}

fn parse_table_spec(spec: &[u8]) -> Option<u32> {
    match spec {
        b"0" | b"all" | b"unspec" => Some(0),
        b"main" => Some(254),
        b"local" => Some(255),
        b"default" => Some(253),
        _ => parse_u64_ascii(spec).and_then(|v| u32::try_from(v).ok()),
    }
}

fn filter_routes_by_table(routes: Vec<NetlinkRoute>, table_id: u32) -> Vec<NetlinkRoute> {
    if table_id == 0 {
        routes
    } else {
        routes.into_iter().filter(|r| r.table == table_id).collect()
    }
}

fn render_routes_json(routes: &[NetlinkRoute], pretty: bool) -> String {
    let mut j = JsonOut::new(pretty);
    j.start_array();
    for rt in routes {
        let fr = format_route_fields(rt);
        j.start_object();
        if let Some(t) = fr.rt_type {
            j.kv_str("type", t);
        }
        j.kv_str("dst", &fr.dst);
        if !fr.gateway.is_empty() {
            j.kv_str("gateway", &fr.gateway);
        }
        if !fr.dev.is_empty() {
            j.kv_str("dev", &fr.dev);
        }
        if !fr.table.is_empty() {
            j.kv_str("table", &fr.table);
        }
        if !fr.protocol.is_empty() {
            j.kv_str("protocol", &fr.protocol);
        }
        if !fr.scope.is_empty() {
            j.kv_str("scope", &fr.scope);
        }
        if !fr.prefsrc.is_empty() {
            j.kv_str("prefsrc", &fr.prefsrc);
        }
        if let Some(m) = fr.metric {
            j.kv_u64("metric", m as u64);
        }
        j.key("flags");
        j.start_array();
        j.end_array();
        j.after_obj_val();
        if fr.family == AF_INET6 {
            j.kv_str("pref", "medium");
        }
        j.end_object();
    }
    j.end_array();
    j.finish()
}

fn render_routes_text(routes: &[NetlinkRoute], oneline: bool) -> String {
    let _ = oneline;
    let mut out = String::new();
    for rt in routes {
        let fr = format_route_fields(rt);
        if let Some(t) = fr.rt_type {
            out.push_str(t);
            out.push(' ');
        }
        out.push_str(&fr.dst);
        if !fr.gateway.is_empty() {
            let _ = write!(out, " via {}", fr.gateway);
        }
        if !fr.dev.is_empty() {
            let _ = write!(out, " dev {}", fr.dev);
        }
        if !fr.protocol.is_empty() {
            let _ = write!(out, " proto {}", fr.protocol);
        }
        if !fr.scope.is_empty() {
            let _ = write!(out, " scope {}", fr.scope);
        }
        if !fr.prefsrc.is_empty() {
            let _ = write!(out, " src {}", fr.prefsrc);
        }
        if let Some(m) = fr.metric {
            let _ = write!(out, " metric {m}");
        }
        out.push('\n');
    }
    out
}

#[derive(Clone)]
enum InfoDataJson {
    BareUdp {
        dstport: u16,
        ethertype: String,
        srcportmin: Option<u16>,
        multiproto: bool,
    },
    Xfrm {
        if_id: Option<u32>,
        external: bool,
    },
}

#[derive(Clone, Default)]
struct LinkEntry {
    index: i32,
    ifi_type: u16,
    flags: u32,
    name: Vec<u8>,
    mtu: u32,
    qdisc: Vec<u8>,
    operstate: u8,
    addr: Vec<u8>,
    broadcast: Vec<u8>,
    master: Option<i32>,
    kind: Vec<u8>,
    link_details: Option<String>,
    info_data_json: Option<InfoDataJson>,
    slave_kind: Vec<u8>,
    slave_details: Option<String>,
    tx_packets: u64,
    tx_bytes: u64,
    tx_errors: u64,
    tx_dropped: u64,
    rx_packets: u64,
    rx_bytes: u64,
    rx_errors: u64,
    rx_dropped: u64,
    has_stats: bool,
    vlans: Vec<(u16, u16)>, // (flags, vid)
    vlan_tunnels: Vec<(u16, u32, u16)>, // (flags, tun_id, vid)
}

fn link_flags_list(flags: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    if (flags & 0x1) != 0 { out.push("UP"); }
    if (flags & 0x2) != 0 { out.push("BROADCAST"); }
    if (flags & 0x8) != 0 { out.push("LOOPBACK"); }
    if (flags & 0x10) != 0 { out.push("POINTOPOINT"); }
    if (flags & 0x40) != 0 { out.push("RUNNING"); }
    if (flags & 0x80) != 0 { out.push("NOARP"); }
    if (flags & 0x100) != 0 { out.push("PROMISC"); }
    if (flags & 0x200) != 0 { out.push("ALLMULTI"); }
    if (flags & 0x1000) != 0 { out.push("MULTICAST"); }
    if (flags & 0x10000) != 0 { out.push("LOWER_UP"); }
    out
}

fn operstate_name(s: u8) -> &'static str {
    match s {
        0 => "UNKNOWN",
        1 => "NOTPRESENT",
        2 => "DOWN",
        3 => "LOWERLAYERDOWN",
        4 => "TESTING",
        5 => "DORMANT",
        6 => "UP",
        _ => "UNKNOWN",
    }
}

fn link_type_name(ifi_type: u16) -> &'static str {
    match ifi_type {
        1 => "ether",
        772 => "loopback",
        768 => "ipip",
        776 => "sit",
        778 => "gre",
        65534 => "none",
        _ => "ether",
    }
}

fn format_lacp_state_str(state: u16) -> String {
    let mut parts = Vec::new();
    if (state & 0x01) != 0 { parts.push("active"); }
    if (state & 0x02) != 0 { parts.push("short_timeout"); }
    if (state & 0x04) != 0 { parts.push("aggregating"); }
    if (state & 0x08) != 0 { parts.push("in_sync"); }
    if (state & 0x10) != 0 { parts.push("collecting"); }
    if (state & 0x20) != 0 { parts.push("distributing"); }
    if (state & 0x40) != 0 { parts.push("defaulted"); }
    if (state & 0x80) != 0 { parts.push("expired"); }
    format!("<{}>", parts.join(","))
}

fn decode_single_link_nlmsg(p: &[u8], sys: &mut dyn Sys) -> Option<LinkEntry> {
    if p.len() < 16 {
        return None;
    }
    let mut le = LinkEntry {
        ifi_type: u16::from_ne_bytes([p[2], p[3]]),
        index: i32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
        flags: u32::from_ne_bytes([p[8], p[9], p[10], p[11]]),
        ..Default::default()
    };
    let mut info_data: Option<&[u8]> = None;
    let mut slave_data: Option<&[u8]> = None;
    for (at, av) in parse_nlattrs(&p[16..]) {
        match at {
            1 => le.addr = av.to_vec(),
            2 => le.broadcast = av.to_vec(),
            3 => le.name = attr_cstr(av).to_vec(),
            4 => le.mtu = attr_u32(av).unwrap_or(0),
            6 => le.qdisc = attr_cstr(av).to_vec(),
            10 => le.master = attr_u32(av).map(|v| v as i32),
            16 => le.operstate = attr_u8(av).unwrap_or(0),
            18 => {
                for (lt, lv) in parse_nlattrs(av) {
                    match lt {
                        1 => le.kind = attr_cstr(lv).to_vec(),
                        2 => info_data = Some(lv),
                        4 => le.slave_kind = attr_cstr(lv).to_vec(),
                        5 => slave_data = Some(lv),
                        _ => {}
                    }
                }
            }
            23 if av.len() >= 64 => {
                le.has_stats = true;
                le.rx_packets = u64::from_ne_bytes(av[0..8].try_into().unwrap_or([0; 8]));
                le.tx_packets = u64::from_ne_bytes(av[8..16].try_into().unwrap_or([0; 8]));
                le.rx_bytes = u64::from_ne_bytes(av[16..24].try_into().unwrap_or([0; 8]));
                le.tx_bytes = u64::from_ne_bytes(av[24..32].try_into().unwrap_or([0; 8]));
                le.rx_errors = u64::from_ne_bytes(av[32..40].try_into().unwrap_or([0; 8]));
                le.tx_errors = u64::from_ne_bytes(av[40..48].try_into().unwrap_or([0; 8]));
                le.rx_dropped = u64::from_ne_bytes(av[48..56].try_into().unwrap_or([0; 8]));
                le.tx_dropped = u64::from_ne_bytes(av[56..64].try_into().unwrap_or([0; 8]));
            }
            26 => {
                for (bt, bv) in parse_nlattrs(av) {
                    if bt == 2 && bv.len() >= 4 {
                        let vf = u16::from_ne_bytes([bv[0], bv[1]]);
                        let vid = u16::from_ne_bytes([bv[2], bv[3]]);
                        le.vlans.push((vf, vid));
                    } else if bt == 3 {
                        let mut tid = 0u32;
                        let mut tvid = 0u16;
                        let mut tflags = 0u16;
                        let mut has_vid = false;
                        for (tt, tv) in parse_nlattrs(bv) {
                            match tt {
                                1 => tid = attr_u32(tv).unwrap_or(0),
                                2 => {
                                    if let Some(v) = attr_u16(tv) {
                                        tvid = v;
                                        has_vid = true;
                                    }
                                }
                                3 => tflags = attr_u16(tv).unwrap_or(0),
                                _ => {}
                            }
                        }
                        if has_vid {
                            le.vlan_tunnels.push((tflags, tid, tvid));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(id) = info_data {
        match le.kind.as_slice() {
            b"bareudp" => {
                let mut port = 0u16;
                let mut ethertype = 0u16;
                let mut srcportmin: Option<u16> = None;
                let mut multiproto = false;
                for (dt, dv) in parse_nlattrs(id) {
                    match dt {
                        1 if dv.len() >= 2 => port = u16::from_be_bytes([dv[0], dv[1]]),
                        2 if dv.len() >= 2 => ethertype = u16::from_be_bytes([dv[0], dv[1]]),
                        3 => srcportmin = attr_u16(dv),
                        4 => multiproto = true,
                        _ => {}
                    }
                }
                let et_s = match ethertype {
                    0x8847 => String::from("mpls_uc"),
                    0x8848 => String::from("mpls_mc"),
                    0x0800 => String::from("ip"),
                    0x86dd => String::from("ipv6"),
                    0x6558 => String::from("teb"),
                    0x8100 => String::from("802.1Q"),
                    0x88a8 => String::from("802.1ad"),
                    other => format!("0x{other:04x}"),
                };
                let mp_s = if multiproto { "multiproto" } else { "nomultiproto" };
                let mut s = format!("bareudp dstport {port} ethertype {et_s}");
                if let Some(sp) = srcportmin {
                    let _ = write!(s, " srcportmin {sp}");
                }
                let _ = write!(s, " {mp_s}");
                le.link_details = Some(s);
                le.info_data_json = Some(InfoDataJson::BareUdp {
                    dstport: port,
                    ethertype: et_s,
                    srcportmin,
                    multiproto,
                });
            }
            b"xfrm" => {
                let mut link_dev: Option<Vec<u8>> = None;
                let mut if_id: Option<u32> = None;
                let mut external = false;
                for (dt, dv) in parse_nlattrs(id) {
                    match dt {
                        1 => {
                            if let Some(li) = attr_u32(dv) {
                                link_dev = ifindex_to_name(sys, li as i32);
                            }
                        }
                        2 => if_id = attr_u32(dv),
                        3 => external = true,
                        _ => {}
                    }
                }
                let mut s = String::from("xfrm");
                if external {
                    s.push_str(" external");
                } else {
                    if let Some(ref ld) = link_dev {
                        let _ = write!(s, " dev {}", String::from_utf8_lossy(ld));
                    }
                    if let Some(id_val) = if_id {
                        if id_val == 0 {
                            s.push_str(" if_id 0");
                        } else {
                            let _ = write!(s, " if_id 0x{id_val:x}");
                        }
                    }
                }
                le.link_details = Some(s);
                le.info_data_json = Some(InfoDataJson::Xfrm { if_id, external });
            }
            _ => {}
        }
    }

    if let Some(sd) = slave_data {
        if le.slave_kind.as_slice() == b"bond" {
            let mut actor: Option<u16> = None;
            let mut partner: Option<u16> = None;
            for (st, sv) in parse_nlattrs(sd) {
                match st {
                    7 => {
                        actor = attr_u16(sv).or_else(|| attr_u8(sv).map(|v| v as u16));
                    }
                    8 => {
                        partner = attr_u16(sv).or_else(|| attr_u8(sv).map(|v| v as u16));
                    }
                    _ => {}
                }
            }
            let mut s = String::from("bond_slave");
            if let Some(a) = actor {
                let _ = write!(
                    s,
                    " ad_actor_oper_port_state {a} ad_actor_oper_port_state_str {}",
                    format_lacp_state_str(a)
                );
            }
            if let Some(pt) = partner {
                let _ = write!(
                    s,
                    " ad_partner_oper_port_state {pt} ad_partner_oper_port_state_str {}",
                    format_lacp_state_str(pt)
                );
            }
            le.slave_details = Some(s);
        }
    }

    if !le.name.is_empty() || le.index != 0 {
        Some(le)
    } else {
        None
    }
}

fn dump_links_nl_or_sys(sys: &mut dyn Sys, family: u8, ext_mask: Option<u32>) -> Result<Vec<LinkEntry>, i32> {
    let mut b = NlBuilder::new(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(family);
    b.push_u8(0);
    b.push_u16(0);
    b.push_i32(0);
    b.push_u32(0);
    b.push_u32(0);
    if let Some(m) = ext_mask {
        b.push_attr_u32(29, m); // IFLA_EXT_MASK
    }
    let req = b.finish();
    if let Ok(raw) = nl_talk_parsed(sys, NETLINK_ROUTE, &req) {
        let msgs = parse_nlmsgs(&raw)?;
        let mut links = Vec::new();
        for msg in msgs {
            if let Some(le) = decode_single_link_nlmsg(msg.payload, sys) {
                links.push(le);
            }
        }
        if !links.is_empty() {
            return Ok(links);
        }
    }

    // Fallback to net_list_ifaces + /sys/class/net
    let mut links = Vec::new();
    let mut seen = BTreeSet::new();
    if let Ok(ifaces) = sys.net_list_ifaces() {
        for iface in ifaces {
            seen.insert(iface.name.clone());
            let mut pfx = b"/sys/class/net/".to_vec();
            pfx.extend_from_slice(&iface.name);
            let oper = {
                let mut p = pfx.clone();
                p.extend_from_slice(b"/operstate");
                match read_sysfs_trimmed(sys, &p).as_deref() {
                    Some(b"up") => 6,
                    Some(b"down") => 2,
                    _ => if (iface.flags & 0x1) != 0 { 6 } else { 0 },
                }
            };
            links.push(LinkEntry {
                index: iface.index,
                ifi_type: if iface.name == b"lo" { 772 } else { 1 },
                flags: iface.flags as u16 as u32,
                name: iface.name,
                mtu: iface.mtu as u32,
                qdisc: b"noqueue".to_vec(),
                operstate: oper,
                addr: iface.hwaddr.to_vec(),
                broadcast: if iface.hwaddr == [0; 6] { vec![0; 6] } else { vec![0xff; 6] },
                ..Default::default()
            });
        }
    }
    if let Ok(entries) = sys.read_dir(b"/sys/class/net") {
        for (name, _) in entries {
            if name == b"." || name == b".." || seen.contains(&name) {
                continue;
            }
            let mut pfx = b"/sys/class/net/".to_vec();
            pfx.extend_from_slice(&name);
            let mut idx_p = pfx.clone();
            idx_p.extend_from_slice(b"/ifindex");
            let index = sys
                .read_file(&idx_p)
                .ok()
                .and_then(|b| parse_i64_ascii(&b))
                .unwrap_or(0) as i32;
            let mut mtu_p = pfx.clone();
            mtu_p.extend_from_slice(b"/mtu");
            let mtu = sys
                .read_file(&mtu_p)
                .ok()
                .and_then(|b| parse_u64_ascii(&b))
                .unwrap_or(1500) as u32;
            let mut flags_p = pfx.clone();
            flags_p.extend_from_slice(b"/flags");
            let flags = sys
                .read_file(&flags_p)
                .ok()
                .and_then(|b| parse_u64_ascii(&b))
                .unwrap_or(0) as u32;
            let mut addr_p = pfx.clone();
            addr_p.extend_from_slice(b"/address");
            let addr = read_sysfs_trimmed(sys, &addr_p)
                .and_then(|b| parse_mac_str(&b))
                .map(|m| m.to_vec())
                .unwrap_or_default();
            let mut oper_p = pfx.clone();
            oper_p.extend_from_slice(b"/operstate");
            let operstate = match read_sysfs_trimmed(sys, &oper_p).as_deref() {
                Some(b"up") => 6,
                Some(b"down") => 2,
                _ => 0,
            };
            links.push(LinkEntry {
                index,
                ifi_type: if name == b"lo" { 772 } else { 1 },
                flags,
                name,
                mtu,
                qdisc: b"noqueue".to_vec(),
                operstate,
                addr,
                broadcast: vec![0xff; 6],
                ..Default::default()
            });
        }
    }
    Ok(links)
}

#[derive(Clone, Default)]
struct AddrEntry {
    family: u8,
    prefixlen: u8,
    flags: u32,
    scope: u8,
    index: i32,
    addr: Vec<u8>,
    local: Vec<u8>,
    broadcast: Vec<u8>,
    label: Vec<u8>,
}

fn addr_scope_name(scope: u8) -> String {
    match scope {
        0 => String::from("global"),
        200 => String::from("site"),
        253 => String::from("link"),
        254 => String::from("host"),
        other => format!("{other}"),
    }
}

fn dump_addrs_nl_or_sys(sys: &mut dyn Sys, family: u8) -> Result<Vec<AddrEntry>, i32> {
    let mut b = NlBuilder::new(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(family);
    b.push_bytes(&[0u8; 7]);
    let req = b.finish();
    if let Ok(raw) = nl_talk_parsed(sys, NETLINK_ROUTE, &req) {
        let msgs = parse_nlmsgs(&raw)?;
        let mut addrs = Vec::new();
        for msg in msgs {
            let p = msg.payload;
            if p.len() < 8 {
                continue;
            }
            let mut ae = AddrEntry {
                family: p[0],
                prefixlen: p[1],
                flags: p[2] as u32,
                scope: p[3],
                index: i32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
                ..Default::default()
            };
            for (at, av) in parse_nlattrs(&p[8..]) {
                match at {
                    1 => ae.addr = av.to_vec(),
                    2 => ae.local = av.to_vec(),
                    3 => ae.label = attr_cstr(av).to_vec(),
                    4 => ae.broadcast = av.to_vec(),
                    8 => {
                        if let Some(f) = attr_u32(av) {
                            ae.flags = f;
                        }
                    }
                    _ => {}
                }
            }
            if ae.local.is_empty() {
                ae.local = ae.addr.clone();
            }
            addrs.push(ae);
        }
        if !addrs.is_empty() {
            return Ok(addrs);
        }
    }

    let mut addrs = Vec::new();
    if family == 0 || family == AF_INET {
        if let Ok(ifaces) = sys.net_list_ifaces() {
            for iface in ifaces {
                if let Some(ip) = iface.ipv4 {
                    let pfx = iface
                        .netmask
                        .map(|m| u32::from_be_bytes(m).count_ones() as u8)
                        .unwrap_or(24);
                    addrs.push(AddrEntry {
                        family: AF_INET,
                        prefixlen: pfx,
                        flags: 0x80, // IFA_F_PERMANENT
                        scope: if ip[0] == 127 { 254 } else { 0 },
                        index: iface.index,
                        addr: ip.to_vec(),
                        local: ip.to_vec(),
                        broadcast: iface.broadcast.map(|b| b.to_vec()).unwrap_or_default(),
                        label: iface.name,
                    });
                }
            }
        }
    }
    Ok(addrs)
}

#[derive(Clone, Default)]
struct NeighEntry {
    family: u8,
    ifindex: i32,
    state: u16,
    flags: u8,
    dst: Vec<u8>,
    lladdr: Vec<u8>,
    vlan: Option<u16>,
    master: Option<i32>,
    router: bool,
}

fn nud_state_name(state: u16) -> &'static str {
    if (state & 0x80) != 0 {
        "PERMANENT"
    } else if (state & 0x40) != 0 {
        "NOARP"
    } else if (state & 0x02) != 0 {
        "REACHABLE"
    } else if (state & 0x04) != 0 {
        "STALE"
    } else if (state & 0x08) != 0 {
        "DELAY"
    } else if (state & 0x10) != 0 {
        "PROBE"
    } else if (state & 0x20) != 0 {
        "FAILED"
    } else if (state & 0x01) != 0 {
        "INCOMPLETE"
    } else {
        "NONE"
    }
}

fn dump_neigh_nl_or_proc(sys: &mut dyn Sys, family: u8) -> Result<Vec<NeighEntry>, i32> {
    let mut b = NlBuilder::new(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(family);
    b.push_bytes(&[0u8; 11]);
    let req = b.finish();
    if let Ok(raw) = nl_talk_parsed(sys, NETLINK_ROUTE, &req) {
        let msgs = parse_nlmsgs(&raw)?;
        let mut out = Vec::new();
        for msg in msgs {
            let p = msg.payload;
            if p.len() < 12 {
                continue;
            }
            let mut ne = NeighEntry {
                family: p[0],
                ifindex: i32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
                state: u16::from_ne_bytes([p[8], p[9]]),
                flags: p[10],
                router: (p[10] & 0x80) != 0,
                ..Default::default()
            };
            for (at, av) in parse_nlattrs(&p[12..]) {
                match at {
                    1 => ne.dst = av.to_vec(),
                    2 => ne.lladdr = av.to_vec(),
                    5 => ne.vlan = attr_u16(av),
                    9 => ne.master = attr_u32(av).map(|v| v as i32),
                    _ => {}
                }
            }
            out.push(ne);
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    // Fallback to /proc/net/arp for AF_INET / AF_UNSPEC
    let mut out = Vec::new();
    if family == 0 || family == AF_INET {
        if let Ok(data) = sys.read_file(b"/proc/net/arp") {
            for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
                if idx == 0 {
                    continue;
                }
                let cols = split_ws(line);
                if cols.len() < 6 {
                    continue;
                }
                let Some(ip) = parse_ipv4_str(cols[0]) else {
                    continue;
                };
                let flags = parse_u64_ascii(cols[2]).unwrap_or(0) as u32;
                let lladdr = parse_mac_str(cols[3]).map(|m| m.to_vec()).unwrap_or_default();
                let dev = cols[5];
                let ifindex = ifname_to_index(sys, dev).unwrap_or(0);
                let state = if (flags & 0x04) != 0 {
                    0x80
                } else if (flags & 0x02) != 0 {
                    0x02
                } else {
                    0x20
                };
                out.push(NeighEntry {
                    family: AF_INET,
                    ifindex,
                    state,
                    flags: 0,
                    dst: ip.to_vec(),
                    lladdr,
                    ..Default::default()
                });
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Default)]
struct IpOpts {
    family: u8,
    json: bool,
    pretty: bool,
    brief: bool,
    oneline: bool,
    stats: u32,
    details: bool,
    numeric: bool,
    force: bool,
    timestamp: bool,
}

fn render_ip_links(links: &[LinkEntry], addrs: &[AddrEntry], opts: &IpOpts, sys: &mut dyn Sys) -> String {
    if opts.json {
        let mut j = JsonOut::new(opts.pretty);
        j.start_array();
        for l in links {
            j.start_object();
            j.kv_i64("ifindex", l.index as i64);
            j.kv_bytes("ifname", &l.name);
            j.key("flags");
            j.start_array();
            for f in link_flags_list(l.flags) {
                j.elem_str(f);
            }
            j.end_array();
            j.after_obj_val();
            j.kv_u64("mtu", l.mtu as u64);
            if !l.qdisc.is_empty() {
                j.kv_bytes("qdisc", &l.qdisc);
            }
            j.kv_str("operstate", operstate_name(l.operstate));
            j.kv_str("link_type", link_type_name(l.ifi_type));
            if !l.addr.is_empty() {
                j.kv_str("address", &format_mac(&l.addr));
            }
            if !l.broadcast.is_empty() {
                j.kv_str("broadcast", &format_mac(&l.broadcast));
            }
            if let Some(m) = l.master {
                if let Some(mn) = ifindex_to_name(sys, m) {
                    j.kv_bytes("master", &mn);
                }
            }
            if opts.details && !l.kind.is_empty() {
                j.key("linkinfo");
                j.start_object();
                j.kv_bytes("info_kind", &l.kind);
                if let Some(ref idj) = l.info_data_json {
                    j.key("info_data");
                    j.start_object();
                    match idj {
                        InfoDataJson::BareUdp {
                            dstport,
                            ethertype,
                            srcportmin,
                            multiproto,
                        } => {
                            j.kv_u64("dstport", *dstport as u64);
                            j.kv_str("ethertype", ethertype);
                            if let Some(sp) = srcportmin {
                                j.kv_u64("srcportmin", *sp as u64);
                            }
                            j.kv_bool("multiproto", *multiproto);
                        }
                        InfoDataJson::Xfrm { if_id, external } => {
                            if *external {
                                j.kv_bool("external", true);
                            } else if let Some(id_val) = if_id {
                                if *id_val == 0 {
                                    j.kv_str("if_id", "0");
                                } else {
                                    j.kv_str("if_id", &format!("0x{id_val:x}"));
                                }
                            }
                        }
                    }
                    j.end_object();
                    j.after_obj_val();
                }
                j.end_object();
                j.after_obj_val();
            }
            if !addrs.is_empty() {
                j.key("addr_info");
                j.start_array();
                for a in addrs.iter().filter(|a| a.index == l.index) {
                    j.start_object();
                    j.kv_str("family", if a.family == AF_INET6 { "inet6" } else { "inet" });
                    j.kv_str("local", &format_ip_addr(a.family, &a.local));
                    j.kv_u64("prefixlen", a.prefixlen as u64);
                    j.kv_str("scope", &addr_scope_name(a.scope));
                    j.end_object();
                }
                j.end_array();
                j.after_obj_val();
            }
            if opts.stats > 0 && l.has_stats {
                j.key("stats64");
                j.start_object();
                j.key("rx");
                j.start_object();
                j.kv_u64("bytes", l.rx_bytes);
                j.kv_u64("packets", l.rx_packets);
                j.kv_u64("errors", l.rx_errors);
                j.kv_u64("dropped", l.rx_dropped);
                j.end_object();
                j.after_obj_val();
                j.key("tx");
                j.start_object();
                j.kv_u64("bytes", l.tx_bytes);
                j.kv_u64("packets", l.tx_packets);
                j.kv_u64("errors", l.tx_errors);
                j.kv_u64("dropped", l.tx_dropped);
                j.end_object();
                j.after_obj_val();
                j.end_object();
                j.after_obj_val();
            }
            j.end_object();
        }
        j.end_array();
        return j.finish();
    }

    let mut out = String::new();
    for l in links {
        let name = String::from_utf8_lossy(&l.name);
        if opts.brief {
            let state = operstate_name(l.operstate);
            let _ = write!(out, "{name:<16} {state:<14}");
            if addrs.is_empty() {
                if !l.addr.is_empty() {
                    let _ = write!(out, " {} ", format_mac(&l.addr));
                }
            } else {
                for a in addrs.iter().filter(|a| a.index == l.index) {
                    let _ = write!(
                        out,
                        " {}/{}",
                        format_ip_addr(a.family, &a.local),
                        a.prefixlen
                    );
                }
            }
            out.push('\n');
            continue;
        }
        let flags_s = link_flags_list(l.flags).join(",");
        let qdisc = if l.qdisc.is_empty() {
            String::from("noqueue")
        } else {
            String::from_utf8_lossy(&l.qdisc).into_owned()
        };
        let sep = if opts.oneline { "\\    " } else { "\n    " };
        let _ = write!(
            out,
            "{}: {name}: <{flags_s}> mtu {} qdisc {qdisc}",
            l.index, l.mtu
        );
        if let Some(m) = l.master {
            if let Some(mn) = ifindex_to_name(sys, m) {
                let _ = write!(out, " master {}", String::from_utf8_lossy(&mn));
            }
        }
        let _ = write!(out, " state {}", operstate_name(l.operstate));
        if !l.addr.is_empty() {
            let _ = write!(
                out,
                "{sep}link/{} {}",
                link_type_name(l.ifi_type),
                format_mac(&l.addr)
            );
            if !l.broadcast.is_empty() {
                let _ = write!(out, " brd {}", format_mac(&l.broadcast));
            }
        }
        if opts.details {
            if let Some(ref ld) = l.link_details {
                let _ = write!(out, "{sep}{ld}");
            } else if !l.kind.is_empty() {
                let _ = write!(out, "{sep}{}", String::from_utf8_lossy(&l.kind));
            }
            if let Some(ref sd) = l.slave_details {
                let _ = write!(out, "{sep}{sd}");
            }
        }
        for a in addrs.iter().filter(|a| a.index == l.index) {
            let fam_s = if a.family == AF_INET6 { "inet6" } else { "inet" };
            let _ = write!(
                out,
                "{sep}{fam_s} {}/{}",
                format_ip_addr(a.family, &a.local),
                a.prefixlen
            );
            if !a.broadcast.is_empty() && a.family == AF_INET {
                let _ = write!(out, " brd {}", format_ip_addr(a.family, &a.broadcast));
            }
            let _ = write!(out, " scope {}", addr_scope_name(a.scope));
            if !a.label.is_empty() {
                let _ = write!(out, " {}", String::from_utf8_lossy(&a.label));
            }
        }
        if opts.stats > 0 && l.has_stats {
            let _ = write!(
                out,
                "{sep}RX:  bytes  packets errors  dropped{sep}  {:>8} {:>8} {:>6} {:>8}",
                l.rx_bytes, l.rx_packets, l.rx_errors, l.rx_dropped
            );
            let _ = write!(
                out,
                "{sep}TX:  bytes  packets errors  dropped{sep}  {:>8} {:>8} {:>6} {:>8}",
                l.tx_bytes, l.tx_packets, l.tx_errors, l.tx_dropped
            );
        }
        out.push('\n');
    }
    out
}

fn dump_routes_nl_or_sys(sys: &mut dyn Sys, family: u8) -> Result<Vec<NetlinkRoute>, i32> {
    let mut b = NlBuilder::new(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 1);
    b.push_u8(family);
    b.push_bytes(&[0u8; 11]);
    let req = b.finish();
    if let Ok(raw) = nl_talk_parsed(sys, NETLINK_ROUTE, &req) {
        let msgs = parse_nlmsgs(&raw)?;
        let mut routes = Vec::new();
        for msg in msgs {
            let p = msg.payload;
            if p.len() < 12 {
                continue;
            }
            let r_fam = p[0];
            let dst_len = p[1];
            let mut table = p[4] as u32;
            let protocol = p[5];
            let scope = p[6];
            let rtm_type = p[7];
            let flags = u32::from_ne_bytes([p[8], p[9], p[10], p[11]]);
            let mut dst = Vec::new();
            let mut gateway = Vec::new();
            let mut prefsrc = Vec::new();
            let mut dev = Vec::new();
            let mut metric = None;
            for (at, av) in parse_nlattrs(&p[12..]) {
                match at {
                    1 => dst = av.to_vec(),
                    4 => {
                        if let Some(oif) = attr_u32(av) {
                            dev = ifindex_to_name(sys, oif as i32)
                                .unwrap_or_else(|| format!("if{oif}").into_bytes());
                        }
                    }
                    5 => gateway = av.to_vec(),
                    6 => metric = attr_u32(av),
                    7 => prefsrc = av.to_vec(),
                    15 => {
                        if let Some(tid) = attr_u32(av) {
                            table = tid;
                        }
                    }
                    _ => {}
                }
            }
            routes.push(NetlinkRoute {
                family: r_fam,
                dst_len,
                table,
                protocol,
                scope,
                rtm_type,
                flags,
                dst,
                gateway,
                prefsrc,
                dev,
                metric,
            });
        }
        if !routes.is_empty() {
            return Ok(routes);
        }
    }
    sys.netlink_dump_routes(family)
}

fn run_ip_link(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"show");
    match sub {
        b"show" | b"list" | b"ls" | b"sh" => {
            let mut dev_filter: Option<&[u8]> = None;
            let mut i = if matches!(sub, b"show" | b"list" | b"ls" | b"sh") { 1 } else { 0 };
            while i < args.len() {
                if args[i] == b"dev" && i + 1 < args.len() {
                    dev_filter = Some(args[i + 1]);
                    i += 2;
                } else {
                    if dev_filter.is_none() && !args[i].starts_with(b"-") {
                        dev_filter = Some(args[i]);
                    }
                    i += 1;
                }
            }
            let mut links = match dump_links_nl_or_sys(sys, opts.family, None) {
                Ok(l) => l,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    return 2;
                }
            };
            if let Some(df) = dev_filter {
                links.retain(|l| l.name.as_slice() == df);
            }
            let rendered = render_ip_links(&links, &[], opts, sys);
            write_out(sys, rendered.as_bytes());
            0
        }
        b"set" => {
            let mut dev: Option<&[u8]> = None;
            let mut set_flags: u32 = 0;
            let mut chg_flags: u32 = 0;
            let mut mtu: Option<u32> = None;
            let mut mac: Option<[u8; 6]> = None;
            let mut new_name: Option<&[u8]> = None;
            let mut master: Option<i32> = None;
            let mut slave_kind: Option<&[u8]> = None;
            let mut vlan_tunnel: Option<u8> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i] {
                    b"dev" if i + 1 < args.len() => {
                        dev = Some(args[i + 1]);
                        i += 2;
                    }
                    b"up" => { set_flags |= 0x1; chg_flags |= 0x1; i += 1; }
                    b"down" => { set_flags &= !0x1; chg_flags |= 0x1; i += 1; }
                    b"promisc" if i + 1 < args.len() => {
                        chg_flags |= 0x100;
                        if args[i + 1] == b"on" { set_flags |= 0x100; }
                        i += 2;
                    }
                    b"allmulticast" if i + 1 < args.len() => {
                        chg_flags |= 0x200;
                        if args[i + 1] == b"on" { set_flags |= 0x200; }
                        i += 2;
                    }
                    b"mtu" if i + 1 < args.len() => {
                        mtu = parse_u64_ascii(args[i + 1]).map(|v| v as u32);
                        i += 2;
                    }
                    b"address" if i + 1 < args.len() => {
                        mac = parse_mac_str(args[i + 1]);
                        i += 2;
                    }
                    b"name" if i + 1 < args.len() => {
                        new_name = Some(args[i + 1]);
                        i += 2;
                    }
                    b"master" if i + 1 < args.len() => {
                        master = ifname_to_index(sys, args[i + 1]);
                        i += 2;
                    }
                    b"nomaster" => { master = Some(0); i += 1; }
                    b"type" if i + 1 < args.len() => {
                        slave_kind = Some(args[i + 1]);
                        i += 2;
                    }
                    b"vlan_tunnel" if i + 1 < args.len() => {
                        vlan_tunnel = Some(if args[i + 1] == b"on" || args[i + 1] == b"1" { 1 } else { 0 });
                        i += 2;
                    }
                    other => {
                        if dev.is_none() {
                            dev = Some(other);
                        }
                        i += 1;
                    }
                }
            }
            let Some(d) = dev else {
                write_err(sys, b"Not enough information: \"dev\" argument is required.\n");
                return 255;
            };
            let idx = ifname_to_index(sys, d).unwrap_or(0);
            let mut b = NlBuilder::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 1);
            b.push_u8(AF_UNSPEC);
            b.push_u8(0);
            b.push_u16(0);
            b.push_i32(idx);
            b.push_u32(set_flags);
            b.push_u32(chg_flags);
            if idx == 0 {
                b.push_attr_str(3, d);
            }
            if let Some(m) = mtu {
                b.push_attr_u32(4, m);
            }
            if let Some(a) = mac {
                b.push_attr(1, &a);
            }
            if let Some(nn) = new_name {
                b.push_attr_str(3, nn);
            }
            if let Some(ms) = master {
                b.push_attr_u32(10, ms as u32);
            }
            if let Some(sk) = slave_kind {
                if sk == b"bridge_slave" {
                    let li = b.start_nested(18);
                    b.push_attr_str(4, b"bridge"); // IFLA_INFO_SLAVE_KIND
                    if let Some(vt) = vlan_tunnel {
                        let sd = b.start_nested(5); // IFLA_INFO_SLAVE_DATA
                        b.push_attr_u8(29, vt); // IFLA_BRPORT_VLAN_TUNNEL
                        b.end_nested(sd);
                    }
                    b.end_nested(li);
                }
            }
            match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(_) => 0,
                Err(38) => {
                    let sbits = (set_flags & chg_flags) as i16;
                    let cbits = ((!set_flags) & chg_flags) as i16;
                    match sys.net_configure_iface(
                        d,
                        if chg_flags != 0 { Some((sbits, cbits)) } else { None },
                        mtu.map(|m| m as i32),
                        None,
                        None,
                    ) {
                        Ok(_) => 0,
                        Err(e) => {
                            let msg = format!("Cannot configure device \"{}\": {}\n", String::from_utf8_lossy(d), strerror_linux(e));
                            write_err(sys, msg.as_bytes());
                            2
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        b"add" | b"del" | b"delete" => {
            let is_del = sub != b"add";
            let mut name: Option<&[u8]> = None;
            let mut kind: Option<&[u8]> = None;
            let mut link_dev: Option<&[u8]> = None;
            let mut set_flags = 0u32;
            let mut chg_flags = 0u32;
            let mut type_args: &[&[u8]] = &[];
            let mut i = 1;
            while i < args.len() {
                match args[i] {
                    b"name" | b"dev" if i + 1 < args.len() => { name = Some(args[i + 1]); i += 2; }
                    b"link" if i + 1 < args.len() => { link_dev = Some(args[i + 1]); i += 2; }
                    b"up" => { set_flags |= 0x1; chg_flags |= 0x1; i += 1; }
                    b"down" => { set_flags &= !0x1; chg_flags |= 0x1; i += 1; }
                    b"type" if i + 1 < args.len() => {
                        kind = Some(args[i + 1]);
                        type_args = &args[i + 2..];
                        break;
                    }
                    other => {
                        if name.is_none() { name = Some(other); }
                        i += 1;
                    }
                }
            }
            let Some(n) = name else {
                write_err(sys, b"Not enough information: \"dev\" argument is required.\n");
                return 255;
            };
            let (msg_type, flags) = if is_del {
                (RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK)
            } else {
                (RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
            };
            let idx = if is_del { ifname_to_index(sys, n).unwrap_or(0) } else { 0 };
            let mut b = NlBuilder::new(msg_type, flags, 1);
            b.push_u8(AF_UNSPEC);
            b.push_u8(0);
            b.push_u16(0);
            b.push_i32(idx);
            b.push_u32(set_flags);
            b.push_u32(chg_flags);
            b.push_attr_str(3, n);
            if let Some(ld) = link_dev {
                if let Some(li) = ifname_to_index(sys, ld) {
                    b.push_attr_u32(5, li as u32);
                }
            }
            if let Some(k) = kind {
                let nest = b.start_nested(18);
                b.push_attr_str(1, k);
                if !type_args.is_empty() {
                    match k {
                        b"bareudp" => {
                            let info_data = b.start_nested(2);
                            let mut multiproto = false;
                            let mut j = 0;
                            while j < type_args.len() {
                                match type_args[j] {
                                    b"dstport" if j + 1 < type_args.len() => {
                                        if let Some(p) = parse_u64_ascii(type_args[j + 1]) {
                                            b.push_attr(1, &(p as u16).to_be_bytes());
                                        }
                                        j += 2;
                                    }
                                    b"ethertype" if j + 1 < type_args.len() => {
                                        let et: u16 = match type_args[j + 1] {
                                            b"mpls_uc" => 0x8847,
                                            b"mpls_mc" => 0x8848,
                                            b"ipv4" | b"ip" => u16::from_be_bytes([0x08, 0x00]),
                                            b"ipv6" => 0x86dd,
                                            b"teb" => 0x6558,
                                            b"802.1Q" | b"802.1q" => 0x8100,
                                            b"802.1ad" | b"802.1AD" => 0x88a8,
                                            other => parse_hex_u32(other).or_else(|| parse_u64_ascii(other).map(|v| v as u32)).unwrap_or(0) as u16,
                                        };
                                        b.push_attr(2, &et.to_be_bytes());
                                        j += 2;
                                    }
                                    b"srcportmin" | b"srcport_min" if j + 1 < type_args.len() => {
                                        if let Some(p) = parse_u64_ascii(type_args[j + 1]) {
                                            b.push_attr_u16(3, p as u16);
                                        }
                                        j += 2;
                                    }
                                    b"multiproto" => {
                                        multiproto = true;
                                        j += 1;
                                    }
                                    b"nomultiproto" => {
                                        multiproto = false;
                                        j += 1;
                                    }
                                    _ => j += 1,
                                }
                            }
                            if multiproto {
                                b.push_attr(4, &[]);
                            }
                            b.end_nested(info_data);
                        }
                        b"xfrm" => {
                            let info_data = b.start_nested(2);
                            let mut j = 0;
                            while j < type_args.len() {
                                match type_args[j] {
                                    b"dev" if j + 1 < type_args.len() => {
                                        let Some(li) = ifname_to_index(sys, type_args[j + 1]) else {
                                            let msg = format!(
                                                "Cannot find device \"{}\"\n",
                                                String::from_utf8_lossy(type_args[j + 1])
                                            );
                                            write_err(sys, msg.as_bytes());
                                            return 255;
                                        };
                                        b.push_attr_u32(1, li as u32);
                                        j += 2;
                                    }
                                    b"if_id" if j + 1 < type_args.len() => {
                                        let v = if type_args[j + 1].starts_with(b"0x") || type_args[j + 1].starts_with(b"0X") {
                                            parse_hex_u32(type_args[j + 1])
                                        } else {
                                            parse_u64_ascii(type_args[j + 1]).map(|x| x as u32)
                                        };
                                        match v {
                                            Some(id_val) if id_val != 0 => {
                                                b.push_attr_u32(2, id_val);
                                            }
                                            _ => {
                                                let msg = format!(
                                                    "Error: argument of \"if_id\" must be non-zero, not \"{}\"\n",
                                                    String::from_utf8_lossy(type_args[j + 1])
                                                );
                                                write_err(sys, msg.as_bytes());
                                                return 255;
                                            }
                                        }
                                        j += 2;
                                    }
                                    b"external" => {
                                        b.push_attr(3, &[]);
                                        j += 1;
                                    }
                                    _ => j += 1,
                                }
                            }
                            b.end_nested(info_data);
                        }
                        b"vxlan" => {
                            let info_data = b.start_nested(2);
                            let mut j = 0;
                            while j < type_args.len() {
                                match type_args[j] {
                                    b"id" | b"vni" if j + 1 < type_args.len() => {
                                        if let Some(v) = parse_u64_ascii(type_args[j + 1]) {
                                            b.push_attr_u32(1, v as u32);
                                        }
                                        j += 2;
                                    }
                                    b"dev" if j + 1 < type_args.len() => {
                                        if let Some(li) = ifname_to_index(sys, type_args[j + 1]) {
                                            b.push_attr_u32(3, li as u32);
                                        }
                                        j += 2;
                                    }
                                    b"dstport" if j + 1 < type_args.len() => {
                                        if let Some(p) = parse_u64_ascii(type_args[j + 1]) {
                                            b.push_attr(15, &(p as u16).to_be_bytes());
                                        }
                                        j += 2;
                                    }
                                    b"external" => {
                                        b.push_attr_u8(25, 1);
                                        j += 1;
                                    }
                                    _ => j += 1,
                                }
                            }
                            b.end_nested(info_data);
                        }
                        _ => {}
                    }
                }
                b.end_nested(nest);
            }
            match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(_) => 0,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        _ => 0,
    }
}

fn run_ip_addr(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"show");
    match sub {
        b"show" | b"list" | b"ls" | b"sh" => {
            let mut dev_filter: Option<&[u8]> = None;
            let mut i = if matches!(sub, b"show" | b"list" | b"ls" | b"sh") { 1 } else { 0 };
            while i < args.len() {
                if args[i] == b"dev" && i + 1 < args.len() {
                    dev_filter = Some(args[i + 1]);
                    i += 2;
                } else {
                    if dev_filter.is_none() && !args[i].starts_with(b"-") {
                        dev_filter = Some(args[i]);
                    }
                    i += 1;
                }
            }
            let mut links = dump_links_nl_or_sys(sys, AF_UNSPEC, None).unwrap_or_default();
            let addrs = dump_addrs_nl_or_sys(sys, opts.family).unwrap_or_default();
            if let Some(df) = dev_filter {
                links.retain(|l| l.name.as_slice() == df);
            }
            let rendered = render_ip_links(&links, &addrs, opts, sys);
            write_out(sys, rendered.as_bytes());
            0
        }
        b"add" | b"change" | b"replace" | b"del" | b"delete" => {
            let is_del = matches!(sub, b"del" | b"delete");
            let mut pfx_arg: Option<&[u8]> = None;
            let mut dev: Option<&[u8]> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == b"dev" && i + 1 < args.len() {
                    dev = Some(args[i + 1]);
                    i += 2;
                } else {
                    if pfx_arg.is_none() {
                        pfx_arg = Some(args[i]);
                    }
                    i += 1;
                }
            }
            let Some((fam, addr_bytes, pfx)) = pfx_arg.and_then(parse_prefix) else {
                write_err(sys, b"Error: invalid address prefix.\n");
                return 255;
            };
            let Some(d) = dev else {
                write_err(sys, b"Not enough information: \"dev\" argument is required.\n");
                return 255;
            };
            let idx = ifname_to_index(sys, d).unwrap_or(0);
            let (msg_type, flags) = if is_del {
                (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK)
            } else if sub == b"replace" {
                (RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
            } else {
                (RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
            };
            let mut b = NlBuilder::new(msg_type, flags, 1);
            b.push_u8(fam);
            b.push_u8(pfx);
            b.push_u8(0);
            b.push_u8(0);
            b.push_i32(idx);
            b.push_attr(1, &addr_bytes);
            b.push_attr(2, &addr_bytes);
            match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(_) => 0,
                Err(38) if !is_del && fam == AF_INET && addr_bytes.len() == 4 => {
                    let ip = [addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]];
                    let mask_u32 = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                    match sys.net_configure_iface(d, None, None, Some(ip), Some(mask_u32.to_be_bytes())) {
                        Ok(_) => 0,
                        Err(e) => {
                            let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                            write_err(sys, msg.as_bytes());
                            2
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        b"flush" => 0,
        _ => 0,
    }
}

fn run_ip_route(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"show");
    match sub {
        b"add" | b"replace" | b"change" | b"del" | b"delete" | b"append" => {
            let is_del = matches!(sub, b"del" | b"delete");
            let mut dst: Option<(u8, Vec<u8>, u8)> = None;
            let mut dst_is_default = false;
            let mut via: Option<(u8, Vec<u8>)> = None;
            let mut dev: Option<&[u8]> = None;
            let mut table = 254u32;
            let mut metric: Option<u32> = None;
            let mut src: Option<Vec<u8>> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i] {
                    b"via" if i + 1 < args.len() => {
                        if let Some((f, a, _)) = parse_prefix(args[i + 1]) {
                            via = Some((f, a));
                        }
                        i += 2;
                    }
                    b"dev" if i + 1 < args.len() => {
                        dev = Some(args[i + 1]);
                        i += 2;
                    }
                    b"table" if i + 1 < args.len() => {
                        if let Some(tid) = parse_table_spec(args[i + 1]) {
                            table = tid;
                        }
                        i += 2;
                    }
                    b"metric" if i + 1 < args.len() => {
                        metric = parse_u64_ascii(args[i + 1]).map(|v| v as u32);
                        i += 2;
                    }
                    b"src" if i + 1 < args.len() => {
                        if let Some((_, a, _)) = parse_prefix(args[i + 1]) {
                            src = Some(a);
                        }
                        i += 2;
                    }
                    other => {
                        if dst.is_none() && !dst_is_default {
                            if other == b"default" || other == b"all" || other == b"any" {
                                dst_is_default = true;
                            } else {
                                dst = parse_prefix(other);
                            }
                        }
                        i += 1;
                    }
                }
            }
            let (fam, dst_bytes, dst_len) = dst.unwrap_or_else(|| {
                let f = if opts.family != 0 {
                    opts.family
                } else {
                    via.as_ref().map(|v| v.0).unwrap_or(AF_INET)
                };
                (f, Vec::new(), 0)
            });
            let (msg_type, flags) = if is_del {
                (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
            } else if sub == b"replace" {
                (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
            } else if sub == b"append" {
                (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND)
            } else {
                (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
            };
            let mut b = NlBuilder::new(msg_type, flags, 1);
            b.push_u8(fam);
            b.push_u8(dst_len);
            b.push_u8(0);
            b.push_u8(0);
            b.push_u8(if table < 256 { table as u8 } else { 0 });
            b.push_u8(4); // RTPROT_STATIC
            b.push_u8(if via.is_some() { 0 } else { 253 }); // RT_SCOPE_UNIVERSE / LINK
            b.push_u8(1); // RTN_UNICAST
            b.push_u32(0);
            if !dst_bytes.is_empty() && dst_len > 0 {
                b.push_attr(1, &dst_bytes);
            }
            if let Some((_, g)) = via {
                b.push_attr(5, &g);
            }
            if let Some(d) = dev {
                if let Some(idx) = ifname_to_index(sys, d) {
                    b.push_attr_u32(4, idx as u32);
                }
            }
            if let Some(m) = metric {
                b.push_attr_u32(6, m);
            }
            if let Some(s) = src {
                b.push_attr(7, &s);
            }
            if table >= 256 {
                b.push_attr_u32(15, table);
            }
            match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(_) => 0,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        b"flush" => 0,
        _ => {
            let mut table_id = 254u32;
            let mut dev_filter: Option<&[u8]> = None;
            let mut only_default = false;
            let mut pfx_filter: Option<(u8, Vec<u8>, u8)> = None;
            let mut j = if matches!(sub, b"list" | b"show" | b"ls" | b"get") { 1 } else { 0 };
            while j < args.len() {
                if args[j] == b"table" && j + 1 < args.len() {
                    if let Some(tid) = parse_table_spec(args[j + 1]) {
                        table_id = tid;
                    }
                    j += 2;
                } else if args[j] == b"dev" && j + 1 < args.len() {
                    dev_filter = Some(args[j + 1]);
                    j += 2;
                } else if args[j] == b"default" {
                    only_default = true;
                    j += 1;
                } else {
                    if pfx_filter.is_none() {
                        pfx_filter = parse_prefix(args[j]);
                    }
                    j += 1;
                }
            }
            let mut routes = match dump_routes_nl_or_sys(sys, opts.family) {
                Ok(r) => filter_routes_by_table(r, table_id),
                Err(e) => {
                    let msg = format!("Cannot dump netlink routes: errno {e}\n");
                    write_err(sys, msg.as_bytes());
                    return 2;
                }
            };
            if opts.family != 0 {
                routes.retain(|r| r.family == opts.family);
            }
            if only_default {
                routes.retain(|r| r.dst_len == 0);
            } else if let Some((ff, fa, fl)) = pfx_filter {
                routes.retain(|r| r.family == ff && r.dst_len == fl && r.dst == fa);
            }
            if let Some(df) = dev_filter {
                routes.retain(|r| r.dev.as_slice() == df);
            }
            let rendered = if opts.json {
                render_routes_json(&routes, opts.pretty)
            } else {
                render_routes_text(&routes, opts.oneline)
            };
            write_out(sys, rendered.as_bytes());
            0
        }
    }
}

fn run_ip_neigh(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"show");
    match sub {
        b"add" | b"replace" | b"change" | b"del" | b"delete" => {
            let is_del = matches!(sub, b"del" | b"delete");
            let mut addr: Option<(u8, Vec<u8>)> = None;
            let mut lladdr: Option<[u8; 6]> = None;
            let mut dev: Option<&[u8]> = None;
            let mut nud: u16 = 0x80; // PERMANENT
            let mut i = 1;
            while i < args.len() {
                match args[i] {
                    b"lladdr" if i + 1 < args.len() => { lladdr = parse_mac_str(args[i + 1]); i += 2; }
                    b"dev" if i + 1 < args.len() => { dev = Some(args[i + 1]); i += 2; }
                    b"nud" if i + 1 < args.len() => {
                        nud = match args[i + 1] {
                            b"permanent" => 0x80,
                            b"noarp" => 0x40,
                            b"reachable" => 0x02,
                            b"stale" => 0x04,
                            _ => 0x80,
                        };
                        i += 2;
                    }
                    other => {
                        if addr.is_none() {
                            if let Some((f, a, _)) = parse_prefix(other) {
                                addr = Some((f, a));
                            }
                        }
                        i += 1;
                    }
                }
            }
            let Some((fam, dst)) = addr else {
                write_err(sys, b"Error: neighbor address required.\n");
                return 255;
            };
            let idx = dev.and_then(|d| ifname_to_index(sys, d)).unwrap_or(0);
            let (msg_type, flags) = if is_del {
                (RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK)
            } else if sub == b"replace" {
                (RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
            } else {
                (RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
            };
            let mut b = NlBuilder::new(msg_type, flags, 1);
            b.push_u8(fam);
            b.push_u8(0);
            b.push_u16(0);
            b.push_i32(idx);
            b.push_u16(nud);
            b.push_u8(0);
            b.push_u8(0);
            b.push_attr(1, &dst);
            if let Some(mac) = lladdr {
                b.push_attr(2, &mac);
            }
            match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(_) => 0,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        b"flush" => 0,
        _ => {
            let mut dev_filter: Option<&[u8]> = None;
            let mut dst_filter: Option<(u8, Vec<u8>)> = None;
            let mut i = if matches!(sub, b"show" | b"list" | b"ls" | b"get") { 1 } else { 0 };
            while i < args.len() {
                if args[i] == b"dev" && i + 1 < args.len() {
                    dev_filter = Some(args[i + 1]);
                    i += 2;
                } else if args[i] == b"to" && i + 1 < args.len() {
                    if let Some((f, a, _)) = parse_prefix(args[i + 1]) {
                        dst_filter = Some((f, a));
                    }
                    i += 2;
                } else {
                    if dst_filter.is_none() {
                        if let Some((f, a, _)) = parse_prefix(args[i]) {
                            dst_filter = Some((f, a));
                        }
                    }
                    i += 1;
                }
            }
            let mut entries = dump_neigh_nl_or_proc(sys, opts.family).unwrap_or_default();
            if let Some(df) = dev_filter {
                let target_idx = ifname_to_index(sys, df).unwrap_or(-1);
                entries.retain(|e| e.ifindex == target_idx);
            }
            if let Some((ff, ref fa)) = dst_filter {
                entries.retain(|e| e.family == ff && e.dst == *fa);
            }
            if opts.json {
                let mut j = JsonOut::new(opts.pretty);
                j.start_array();
                for e in &entries {
                    j.start_object();
                    j.kv_str("dst", &format_ip_addr(e.family, &e.dst));
                    if let Some(dn) = ifindex_to_name(sys, e.ifindex) {
                        j.kv_bytes("dev", &dn);
                    }
                    if !e.lladdr.is_empty() {
                        j.kv_str("lladdr", &format_mac(&e.lladdr));
                    }
                    if e.router {
                        j.kv_bool("router", true);
                    }
                    j.key("state");
                    j.start_array();
                    j.elem_str(nud_state_name(e.state));
                    j.end_array();
                    j.after_obj_val();
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for e in &entries {
                    let _ = write!(out, "{}", format_ip_addr(e.family, &e.dst));
                    if let Some(dn) = ifindex_to_name(sys, e.ifindex) {
                        let _ = write!(out, " dev {}", String::from_utf8_lossy(&dn));
                    }
                    if !e.lladdr.is_empty() {
                        let _ = write!(out, " lladdr {}", format_mac(&e.lladdr));
                    }
                    if e.router {
                        out.push_str(" router");
                    }
                    let _ = writeln!(out, " {}", nud_state_name(e.state));
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
    }
}

fn parse_tos_val(b: &[u8]) -> Option<u8> {
    if let Some(rest) = b.strip_prefix(b"0x").or_else(|| b.strip_prefix(b"0X")) {
        parse_hex_u32(rest).map(|v| v as u8)
    } else if let Some(v) = parse_u64_ascii(b) {
        Some(v as u8)
    } else {
        match b {
            b"mincost" => Some(0x02),
            b"reliability" => Some(0x04),
            b"throughput" => Some(0x08),
            b"lowdelay" | b"minimize-delay" => Some(0x10),
            _ => None,
        }
    }
}

fn run_ip_rule(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"show");
    match sub {
        b"add" | b"del" | b"delete" => {
            let is_del = sub != b"add";
            let (msg_type, flags) = if is_del {
                (RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK)
            } else {
                (RTM_NEWRULE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
            };
            let fam = if opts.family != 0 { opts.family } else { AF_INET };
            let mut tos: u8 = 0;
            let mut table_attr: Option<u32> = None;
            let mut pref_attr: Option<u32> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i] {
                    b"lookup" | b"table" if i + 1 < args.len() => {
                        table_attr = parse_table_spec(args[i + 1]);
                        i += 2;
                    }
                    b"priority" | b"pref" if i + 1 < args.len() => {
                        pref_attr = parse_u64_ascii(args[i + 1]).map(|p| p as u32);
                        i += 2;
                    }
                    b"tos" | b"dsfield" if i + 1 < args.len() => {
                        if let Some(t) = parse_tos_val(args[i + 1]) {
                            tos = t;
                        }
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let mut b = NlBuilder::new(msg_type, flags, 1);
            b.push_u8(fam);
            b.push_u8(0);
            b.push_u8(0);
            b.push_u8(tos);
            b.push_u8(254); // main
            b.push_u8(0);
            b.push_u8(0);
            b.push_u8(1); // FR_ACT_TO_TBL
            b.push_u32(0);
            if let Some(tid) = table_attr {
                b.push_attr_u32(15, tid);
            }
            if let Some(p) = pref_attr {
                b.push_attr_u32(6, p);
            }
            match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(_) => 0,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        _ => {
            let mut tos_filter: Option<u8> = None;
            let mut j = if matches!(sub, b"show" | b"list" | b"ls") { 1 } else { 0 };
            while j < args.len() {
                if (args[j] == b"tos" || args[j] == b"dsfield") && j + 1 < args.len() {
                    tos_filter = parse_tos_val(args[j + 1]);
                    j += 2;
                } else {
                    j += 1;
                }
            }
            let mut b = NlBuilder::new(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, 1);
            b.push_u8(if opts.family != 0 { opts.family } else { AF_INET });
            b.push_bytes(&[0u8; 11]);
            let raw = match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(r) => r,
                Err(_) => return 0,
            };
            let msgs = parse_nlmsgs(&raw).unwrap_or_default();
            if opts.json {
                let mut j = JsonOut::new(opts.pretty);
                j.start_array();
                for m in msgs {
                    if m.payload.len() < 12 { continue; }
                    let p = m.payload;
                    let tos = p[3];
                    if let Some(tf) = tos_filter {
                        if tos != tf { continue; }
                    }
                    let mut pref = 0u32;
                    let mut table = p[4] as u32;
                    for (at, av) in parse_nlattrs(&p[12..]) {
                        match at {
                            6 => pref = attr_u32(av).unwrap_or(0),
                            15 => table = attr_u32(av).unwrap_or(table),
                            _ => {}
                        }
                    }
                    j.start_object();
                    j.kv_u64("priority", pref as u64);
                    j.kv_str("src", "all");
                    if tos != 0 {
                        j.kv_str("tos", &format!("0x{tos:02x}"));
                    }
                    j.kv_str("table", &route_table_str(table).unwrap_or_else(|| String::from("main")));
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for m in msgs {
                    if m.payload.len() < 12 { continue; }
                    let p = m.payload;
                    let tos = p[3];
                    if let Some(tf) = tos_filter {
                        if tos != tf { continue; }
                    }
                    let mut pref = 0u32;
                    let mut table = p[4] as u32;
                    let mut src = String::from("all");
                    for (at, av) in parse_nlattrs(&p[12..]) {
                        match at {
                            2 => src = format_ip_addr(p[0], av),
                            6 => pref = attr_u32(av).unwrap_or(0),
                            15 => table = attr_u32(av).unwrap_or(table),
                            _ => {}
                        }
                    }
                    let tname = route_table_str(table).unwrap_or_else(|| String::from("main"));
                    if tos != 0 {
                        let _ = writeln!(out, "{pref}:\tfrom {src} tos 0x{tos:02x} lookup {tname}");
                    } else {
                        let _ = writeln!(out, "{pref}:\tfrom {src} lookup {tname}");
                    }
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
    }
}

fn netns_run_dir(sys: &dyn Sys) -> &'static [u8] {
    if sys.stat(b"/var/run/netns", true).is_ok() {
        b"/var/run/netns"
    } else {
        b"/run/netns"
    }
}

fn netns_get_nsid_by_name(sys: &mut dyn Sys, name: &[u8]) -> Option<i32> {
    let mut p = netns_run_dir(sys).to_vec();
    p.push(b'/');
    p.extend_from_slice(name);
    let fd = sys.open_file_read(&p).ok()?;
    let mut b = NlBuilder::new(90 /* RTM_GETNSID */, NLM_F_REQUEST, 1);
    b.push_u8(AF_UNSPEC);
    b.push_bytes(&[0u8; 3]);
    b.push_attr_u32(3 /* NETNSA_FD */, fd as u32);
    let res = nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish());
    let _ = sys.close_fd(fd);
    let raw = res.ok()?;
    let msgs = parse_nlmsgs(&raw).ok()?;
    for m in msgs {
        if m.payload.len() >= 4 {
            for (at, av) in parse_nlattrs(&m.payload[4..]) {
                if at == 1 && av.len() >= 4 {
                    return Some(i32::from_ne_bytes([av[0], av[1], av[2], av[3]]));
                }
            }
        }
    }
    None
}

fn run_ip_netns(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"list");
    match sub {
        b"list" | b"ls" => {
            let entries = sys
                .read_dir(b"/var/run/netns")
                .or_else(|_| sys.read_dir(b"/run/netns"))
                .unwrap_or_default();
            let mut names: Vec<Vec<u8>> = entries
                .into_iter()
                .map(|(n, _)| n)
                .filter(|n| n != b"." && n != b"..")
                .collect();
            names.sort();
            if opts.json {
                let mut j = JsonOut::new(opts.pretty);
                j.start_array();
                for n in names {
                    j.start_object();
                    j.kv_bytes("name", &n);
                    if let Some(id) = netns_get_nsid_by_name(sys, &n) {
                        if id >= 0 {
                            j.kv_i64("id", id as i64);
                        }
                    }
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for n in names {
                    let ns_s = String::from_utf8_lossy(&n);
                    if let Some(id) = netns_get_nsid_by_name(sys, &n) {
                        if id >= 0 {
                            let _ = writeln!(out, "{ns_s} (id: {id})");
                            continue;
                        }
                    }
                    let _ = writeln!(out, "{ns_s}");
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"add" => {
            let Some(&name) = args.get(1) else {
                write_err(sys, b"No netns name specified\n");
                return 255;
            };
            let _ = sys.mkdir(b"/run", 0o755);
            let _ = sys.mkdir(b"/run/netns", 0o755);
            let _ = sys.mkdir(b"/var/run/netns", 0o755);
            let mut p = netns_run_dir(sys).to_vec();
            p.push(b'/');
            p.extend_from_slice(name);
            let orig_fd = sys.open_file_read(b"/proc/self/ns/net").ok();
            if let Err(e) = sys.create_file_excl(&p, 0o444) {
                if let Some(fd) = orig_fd {
                    let _ = sys.close_fd(fd);
                }
                let msg = format!(
                    "Cannot create namespace file \"{}\": {}\n",
                    String::from_utf8_lossy(&p),
                    strerror_linux(e)
                );
                write_err(sys, msg.as_bytes());
                return 1;
            }
            if let Some(ofd) = orig_fd {
                const CLONE_NEWNET: i32 = 0x4000_0000;
                const MS_BIND: u64 = 4096;
                if let Err(e) = sys.unshare_flags(CLONE_NEWNET) {
                    let _ = sys.setns_fd(ofd, CLONE_NEWNET);
                    let _ = sys.close_fd(ofd);
                    let _ = sys.unlink(&p);
                    let msg = format!(
                        "Failed to create a new network namespace \"{}\": {}\n",
                        String::from_utf8_lossy(name),
                        strerror_linux(e)
                    );
                    write_err(sys, msg.as_bytes());
                    return 1;
                }
                let mres = sys.mount_fs(Some(b"/proc/self/ns/net"), &p, Some(b"none"), MS_BIND, None);
                let _ = sys.setns_fd(ofd, CLONE_NEWNET);
                let _ = sys.close_fd(ofd);
                if let Err(e) = mres {
                    let _ = sys.unlink(&p);
                    let msg = format!(
                        "Bind /proc/self/ns/net -> {} failed: {}\n",
                        String::from_utf8_lossy(&p),
                        strerror_linux(e)
                    );
                    write_err(sys, msg.as_bytes());
                    return 1;
                }
            }
            0
        }
        b"set" => {
            if args.len() < 3 {
                write_err(sys, b"Usage: ip netns set NAME NETNSID\n");
                return 255;
            }
            let name = args[1];
            let nsid: i32 = if args[2] == b"auto" {
                -1
            } else if let Some(v) = parse_i64_ascii(args[2]) {
                if v < 0 {
                    write_err(sys, b"Invalid \"netnsid\" value\n");
                    return 255;
                }
                v as i32
            } else {
                write_err(sys, b"Invalid \"netnsid\" value\n");
                return 255;
            };
            let mut p = netns_run_dir(sys).to_vec();
            p.push(b'/');
            p.extend_from_slice(name);
            let fd = match sys.open_file_read(&p) {
                Ok(fd) => fd,
                Err(e) => {
                    let msg = format!(
                        "Cannot open network namespace \"{}\": {}\n",
                        String::from_utf8_lossy(name),
                        strerror_linux(e)
                    );
                    write_err(sys, msg.as_bytes());
                    return 1;
                }
            };
            let mut b = NlBuilder::new(88 /* RTM_NEWNSID */, NLM_F_REQUEST | NLM_F_ACK, 1);
            b.push_u8(AF_UNSPEC);
            b.push_bytes(&[0u8; 3]);
            b.push_attr(1 /* NETNSA_NSID */, &nsid.to_ne_bytes());
            b.push_attr_u32(3 /* NETNSA_FD */, fd as u32);
            let res = nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish());
            let _ = sys.close_fd(fd);
            match res {
                Ok(_) => 0,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        b"list-id" => {
            let entries = sys
                .read_dir(b"/var/run/netns")
                .or_else(|_| sys.read_dir(b"/run/netns"))
                .unwrap_or_default();
            let mut id_to_name: BTreeMap<i32, Vec<u8>> = BTreeMap::new();
            for (n, _) in entries {
                if n == b"." || n == b".." {
                    continue;
                }
                if let Some(id) = netns_get_nsid_by_name(sys, &n) {
                    if id >= 0 {
                        id_to_name.insert(id, n);
                    }
                }
            }
            let mut b = NlBuilder::new(90 /* RTM_GETNSID */, NLM_F_REQUEST | NLM_F_DUMP, 1);
            b.push_u8(AF_UNSPEC);
            b.push_bytes(&[0u8; 3]);
            let raw = match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(r) => r,
                Err(_) => return 0,
            };
            let msgs = parse_nlmsgs(&raw).unwrap_or_default();
            let mut out = String::new();
            for m in msgs {
                if m.payload.len() < 4 {
                    continue;
                }
                for (at, av) in parse_nlattrs(&m.payload[4..]) {
                    if at == 1 && av.len() >= 4 {
                        let id = i32::from_ne_bytes([av[0], av[1], av[2], av[3]]);
                        if let Some(nm) = id_to_name.get(&id) {
                            let _ = writeln!(out, "nsid {id} (iproute2 netns name: {})", String::from_utf8_lossy(nm));
                        } else {
                            let _ = writeln!(out, "nsid {id}");
                        }
                    }
                }
            }
            write_out(sys, out.as_bytes());
            0
        }
        b"identify" => {
            let pid = args.get(1).copied().unwrap_or(b"self");
            let mut p = b"/proc/".to_vec();
            p.extend_from_slice(pid);
            p.extend_from_slice(b"/ns/net");
            if let Ok(target) = sys.readlink(&p) {
                let mut out = target;
                out.push(b'\n');
                write_out(sys, &out);
            }
            0
        }
        b"exec" => {
            if args.len() < 3 {
                write_err(sys, b"Usage: ip netns exec NAME cmd ...\n");
                return 255;
            }
            let ns = args[1];
            if let Err(e) = switch_netns_by_name(sys, ns) {
                let msg = format!("Cannot open network namespace \"{}\": {}\n", String::from_utf8_lossy(ns), strerror_linux(e));
                write_err(sys, msg.as_bytes());
                return 1;
            }
            sys.execvp(args[2], &args[2..])
        }
        b"del" | b"delete" => {
            if let Some(ns) = args.get(1) {
                let mut p = netns_run_dir(sys).to_vec();
                p.push(b'/');
                p.extend_from_slice(ns);
                let _ = sys.umount_flags(&p, 2);
                let _ = sys.unlink(&p);
            }
            0
        }
        b"pids" => 0,
        _ => 0,
    }
}

fn run_ip_monitor(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let mut file_path: Option<&[u8]> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == b"file" && i + 1 < args.len() {
            file_path = Some(args[i + 1]);
            i += 2;
        } else {
            i += 1;
        }
    }
    if let Some(fp) = file_path {
        let data = match sys.read_file(fp) {
            Ok(d) => d,
            Err(e) => {
                let msg = format!(
                    "Cannot open \"{}\": {}\n",
                    String::from_utf8_lossy(fp),
                    strerror_linux(e)
                );
                write_err(sys, msg.as_bytes());
                return 1;
            }
        };
        let mut links = Vec::new();
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let len = u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
            let nl_type = u16::from_ne_bytes([data[off + 4], data[off + 5]]);
            if len < 16 || off + len > data.len() {
                break;
            }
            let payload = &data[off + 16..off + len];
            if nl_type == RTM_NEWLINK || nl_type == 17 {
                if let Some(le) = decode_single_link_nlmsg(payload, sys) {
                    links.push(le);
                }
            }
            let aligned = (len + 3) & !3;
            if aligned == 0 {
                break;
            }
            off += aligned;
        }
        if !links.is_empty() {
            let mut render_opts = opts.clone();
            render_opts.oneline = false;
            let rendered = render_ip_links(&links, &[], &render_opts, sys);
            write_out(sys, rendered.as_bytes());
        }
        return 0;
    }
    run_rtmon_cmd(args, sys)
}

fn run_ip_tunnel(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"show");
    if !matches!(sub, b"show" | b"list" | b"ls" | b"") {
        return 0;
    }
    let links = dump_links_nl_or_sys(sys, AF_UNSPEC, None).unwrap_or_default();
    let tuns: Vec<&LinkEntry> = links
        .iter()
        .filter(|l| matches!(l.kind.as_slice(), b"gre" | b"gretap" | b"ipip" | b"sit" | b"vti" | b"ip6tnl") || matches!(l.ifi_type, 768 | 776 | 778))
        .collect();
    if opts.json {
        let mut j = JsonOut::new(opts.pretty);
        j.start_array();
        for t in tuns {
            j.start_object();
            j.kv_bytes("ifname", &t.name);
            j.kv_str("mode", if t.kind.is_empty() { link_type_name(t.ifi_type) } else { core::str::from_utf8(&t.kind).unwrap_or("tunnel") });
            j.end_object();
        }
        j.end_array();
        write_out(sys, j.finish().as_bytes());
    } else {
        let mut out = String::new();
        for t in tuns {
            let _ = writeln!(
                out,
                "{}: {}/ip remote any local any",
                String::from_utf8_lossy(&t.name),
                if t.kind.is_empty() { link_type_name(t.ifi_type) } else { core::str::from_utf8(&t.kind).unwrap_or("tunnel") }
            );
        }
        write_out(sys, out.as_bytes());
    }
    0
}

fn run_ip_maddr(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let dev_filter = if args.first().copied() == Some(b"show") && args.get(1).copied() == Some(b"dev") {
        args.get(2).copied()
    } else {
        None
    };
    let mut out = String::new();
    let mut entries: Vec<(String, String, String)> = Vec::new();
    if let Ok(data) = sys.read_file(b"/proc/net/dev_mcast") {
        for line in data.split(|&b| b == b'\n') {
            let cols = split_ws(line);
            if cols.len() >= 5 {
                let dev = String::from_utf8_lossy(cols[1]).into_owned();
                if let Some(df) = dev_filter {
                    if dev.as_bytes() != df {
                        continue;
                    }
                }
                entries.push((
                    dev,
                    String::from("link"),
                    String::from_utf8_lossy(cols[4]).into_owned(),
                ));
            }
        }
    }
    if opts.json {
        let mut j = JsonOut::new(opts.pretty);
        j.start_array();
        for (dev, kind, addr) in &entries {
            j.start_object();
            j.kv_str("ifname", dev);
            j.kv_str("kind", kind);
            j.kv_str("address", addr);
            j.end_object();
        }
        j.end_array();
        write_out(sys, j.finish().as_bytes());
    } else {
        for (dev, kind, addr) in &entries {
            let _ = writeln!(out, "{dev}\n\t{kind}  {addr}");
        }
        write_out(sys, out.as_bytes());
    }
    0
}

fn run_ip_vrf(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"show");
    match sub {
        b"exec" => {
            if args.len() < 3 {
                return 255;
            }
            sys.execvp(args[2], &args[2..])
        }
        b"identify" => 0,
        _ => {
            let links = dump_links_nl_or_sys(sys, AF_UNSPEC, None).unwrap_or_default();
            let vrfs: Vec<&LinkEntry> = links.iter().filter(|l| l.kind == b"vrf").collect();
            if opts.json {
                let mut j = JsonOut::new(opts.pretty);
                j.start_array();
                for v in vrfs {
                    j.start_object();
                    j.kv_bytes("name", &v.name);
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                if !vrfs.is_empty() {
                    out.push_str("Name              Table\n-----------------------\n");
                    for v in vrfs {
                        let _ = writeln!(out, "{:<17} {}", String::from_utf8_lossy(&v.name), v.index);
                    }
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
    }
}

fn run_ip_nexthop(args: &[&[u8]], opts: &IpOpts, sys: &mut dyn Sys) -> i32 {
    let sub = args.first().copied().unwrap_or(b"show");
    match sub {
        b"add" | b"replace" | b"del" | b"delete" => {
            let is_del = matches!(sub, b"del" | b"delete");
            let (msg_type, flags) = if is_del {
                (RTM_DELNEXTHOP, NLM_F_REQUEST | NLM_F_ACK)
            } else if sub == b"replace" {
                (RTM_NEWNEXTHOP, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
            } else {
                (RTM_NEWNEXTHOP, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
            };
            let mut b = NlBuilder::new(msg_type, flags, 1);
            b.push_u8(if opts.family != 0 { opts.family } else { AF_INET });
            b.push_bytes(&[0u8; 7]);
            let mut i = 1;
            while i < args.len() {
                match args[i] {
                    b"id" if i + 1 < args.len() => {
                        if let Some(id) = parse_u64_ascii(args[i + 1]) {
                            b.push_attr_u32(1, id as u32);
                        }
                        i += 2;
                    }
                    b"via" if i + 1 < args.len() => {
                        if let Some((_, a, _)) = parse_prefix(args[i + 1]) {
                            b.push_attr(5, &a);
                        }
                        i += 2;
                    }
                    b"dev" if i + 1 < args.len() => {
                        if let Some(idx) = ifname_to_index(sys, args[i + 1]) {
                            b.push_attr_u32(4, idx as u32);
                        }
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(_) => 0,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        _ => {
            let mut b = NlBuilder::new(RTM_GETNEXTHOP, NLM_F_REQUEST | NLM_F_DUMP, 1);
            b.push_u8(opts.family);
            b.push_bytes(&[0u8; 7]);
            let raw = match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(r) => r,
                Err(_) => return 0,
            };
            let msgs = parse_nlmsgs(&raw).unwrap_or_default();
            if opts.json {
                let mut j = JsonOut::new(opts.pretty);
                j.start_array();
                for m in msgs {
                    if m.payload.len() < 8 { continue; }
                    let fam = m.payload[0];
                    let mut id = 0u32;
                    let mut gw = String::new();
                    let mut dev = String::new();
                    for (at, av) in parse_nlattrs(&m.payload[8..]) {
                        match at {
                            1 => id = attr_u32(av).unwrap_or(0),
                            4 => {
                                if let Some(idx) = attr_u32(av) {
                                    dev = ifindex_to_name(sys, idx as i32)
                                        .map(|n| String::from_utf8_lossy(&n).into_owned())
                                        .unwrap_or_default();
                                }
                            }
                            5 => gw = format_ip_addr(fam, av),
                            _ => {}
                        }
                    }
                    j.start_object();
                    j.kv_u64("id", id as u64);
                    if !gw.is_empty() { j.kv_str("via", &gw); }
                    if !dev.is_empty() { j.kv_str("dev", &dev); }
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for m in msgs {
                    if m.payload.len() < 8 { continue; }
                    let fam = m.payload[0];
                    let mut id = 0u32;
                    let mut gw = String::new();
                    let mut dev = String::new();
                    for (at, av) in parse_nlattrs(&m.payload[8..]) {
                        match at {
                            1 => id = attr_u32(av).unwrap_or(0),
                            4 => {
                                if let Some(idx) = attr_u32(av) {
                                    dev = ifindex_to_name(sys, idx as i32)
                                        .map(|n| String::from_utf8_lossy(&n).into_owned())
                                        .unwrap_or_default();
                                }
                            }
                            5 => gw = format_ip_addr(fam, av),
                            _ => {}
                        }
                    }
                    let _ = write!(out, "id {id}");
                    if !gw.is_empty() { let _ = write!(out, " via {gw}"); }
                    if !dev.is_empty() { let _ = write!(out, " dev {dev}"); }
                    out.push('\n');
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
    }
}

fn run_ip_cmd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args == [b"-V".as_slice()] || args == [b"-h".as_slice()] || args == [b"--help".as_slice()] {
        if let Some(entry) = IPR_CATALOG.iter().find(|e| e.name == b"ip") {
            let (rc, out_pair, err_pair) = if args[0] == b"-V" {
                (entry.v_rc, entry.v_out, entry.v_err)
            } else if args[0] == b"-h" {
                (entry.h_rc, entry.h_out, entry.h_err)
            } else {
                (entry.help_rc, entry.help_out, entry.help_err)
            };
            write_out(sys, &decompress(out_pair.0, out_pair.1));
            write_err(sys, &decompress(err_pair.0, err_pair.1));
            return rc;
        }
    }

    let mut opts = IpOpts::default();
    let mut batch_file: Option<&[u8]> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            break;
        }
        match a {
            b"-4" => opts.family = AF_INET,
            b"-6" => opts.family = AF_INET6,
            b"-B" => opts.family = AF_BRIDGE,
            b"-M" => opts.family = AF_MPLS,
            b"-0" => opts.family = AF_PACKET,
            b"-j" | b"-json" | b"--json" => opts.json = true,
            b"-p" | b"-pretty" | b"--pretty" => opts.pretty = true,
            b"-br" | b"-brief" | b"--brief" => opts.brief = true,
            b"-o" | b"-oneline" | b"--oneline" => opts.oneline = true,
            b"-s" | b"-stats" | b"-statistics" => opts.stats += 1,
            b"-d" | b"-details" => opts.details = true,
            b"-N" | b"-Numeric" => opts.numeric = true,
            b"-t" | b"-timestamp" => opts.timestamp = true,
            b"-force" | b"--force" => opts.force = true,
            b"-r" | b"-resolve" | b"-a" | b"-all" | b"-h" | b"-human" | b"-human-readable" => {}
            b"-c" | b"-color" => {}
            x if matches_ipr_color(x) => {}
            b"-b" | b"-batch" | b"--batch" => {
                if i + 1 >= args.len() {
                    write_err(sys, b"Option \"-batch\" requires an argument.\n");
                    return 255;
                }
                i += 1;
                batch_file = Some(args[i]);
            }
            b"-n" | b"-net" | b"-netns" => {
                if i + 1 >= args.len() {
                    write_err(sys, b"Option \"-netns\" requires an argument.\n");
                    return 255;
                }
                i += 1;
                if let Err(e) = switch_netns_by_name(sys, args[i]) {
                    let msg = format!("Cannot open network namespace \"{}\": {}\n", String::from_utf8_lossy(args[i]), strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    return 1;
                }
            }
            b"-f" | b"-family" => {
                if i + 1 >= args.len() {
                    write_err(sys, b"Option \"-f\" requires an argument.\n");
                    return 255;
                }
                i += 1;
                match args[i] {
                    b"inet" => opts.family = AF_INET,
                    b"inet6" => opts.family = AF_INET6,
                    b"bridge" => opts.family = AF_BRIDGE,
                    b"mpls" => opts.family = AF_MPLS,
                    b"link" => opts.family = AF_PACKET,
                    b"unspec" => opts.family = AF_UNSPEC,
                    other => {
                        let mut msg = b"Error: argument \"".to_vec();
                        msg.extend_from_slice(other);
                        msg.extend_from_slice(b"\" is wrong: family invalid\n");
                        write_err(sys, &msg);
                        return 255;
                    }
                }
            }
            b"-l" | b"-loops" => {
                if i + 1 < args.len() { i += 1; }
            }
            b"-V" | b"-Version" | b"--Version" => {
                if let Some(entry) = IPR_CATALOG.iter().find(|e| e.name == b"ip") {
                    write_out(sys, &decompress(entry.v_out.0, entry.v_out.1));
                    write_err(sys, &decompress(entry.v_err.0, entry.v_err.1));
                    return entry.v_rc;
                }
            }
            b"-help" | b"--help" => {
                if let Some(entry) = IPR_CATALOG.iter().find(|e| e.name == b"ip") {
                    write_out(sys, &decompress(entry.h_out.0, entry.h_out.1));
                    write_err(sys, &decompress(entry.h_err.0, entry.h_err.1));
                    return entry.h_rc;
                }
            }
            _ => {
                let mut msg = b"Option \"".to_vec();
                if let Some(rest) = a.strip_prefix(b"--") {
                    msg.push(b'-');
                    msg.extend_from_slice(rest);
                } else {
                    msg.extend_from_slice(a);
                }
                msg.extend_from_slice(b"\" is unknown, try \"");
                msg.extend_from_slice(short_program_name(prog));
                msg.extend_from_slice(b" -help\".\n");
                write_err(sys, &msg);
                return 255;
            }
        }
        i += 1;
    }

    if let Some(bf) = batch_file {
        let data = match read_file_or_stdin(sys, bf) {
            Ok(d) => d,
            Err(e) => {
                let msg = format!("Cannot open batch file \"{}\": {}\n", String::from_utf8_lossy(bf), strerror_linux(e));
                write_err(sys, msg.as_bytes());
                return 1;
            }
        };
        let mut final_rc = 0;
        for cmd_toks in parse_batch_lines(&data) {
            let refs: Vec<&[u8]> = cmd_toks.iter().map(|v| v.as_slice()).collect();
            let rc = run_ip_cmd(prog, &refs, sys);
            if rc != 0 {
                final_rc = rc;
                if !opts.force {
                    return rc;
                }
            }
        }
        return final_rc;
    }

    let obj = args.get(i).copied().unwrap_or(b"");
    if obj == b"help" || obj.is_empty() {
        if let Some(entry) = IPR_CATALOG.iter().find(|e| e.name == b"ip") {
            write_err(sys, &decompress(entry.h_err.0, entry.h_err.1));
            return entry.h_rc;
        }
    }

    let rest = if i + 1 <= args.len() { &args[i + 1..] } else { &[] };
    match obj {
        b"route" | b"ro" | b"r" => run_ip_route(rest, &opts, sys),
        b"link" | b"li" | b"l" => run_ip_link(rest, &opts, sys),
        b"addr" | b"address" | b"ad" | b"a" => run_ip_addr(rest, &opts, sys),
        b"neigh" | b"neighbour" | b"neighbor" | b"ne" | b"n" => run_ip_neigh(rest, &opts, sys),
        b"rule" | b"ru" => run_ip_rule(rest, &opts, sys),
        b"netns" | b"net" => run_ip_netns(rest, &opts, sys),
        b"tunnel" | b"tun" | b"t" => run_ip_tunnel(rest, &opts, sys),
        b"maddr" | b"maddress" | b"ma" | b"m" => run_ip_maddr(rest, &opts, sys),
        b"vrf" => run_ip_vrf(rest, &opts, sys),
        b"nexthop" | b"nh" => run_ip_nexthop(rest, &opts, sys),
        b"monitor" => run_ip_monitor(rest, &opts, sys),
        _ => {
            let msg = format!("Object \"{}\" is unknown, try \"ip help\".\n", String::from_utf8_lossy(obj));
            write_err(sys, msg.as_bytes());
            255
        }
    }
}

fn push_padded_col(out: &mut String, val: &str, width: usize, trailing_space: bool) {
    out.push_str(val);
    let pad = routel_field_pad(val.len(), width);
    for _ in 0..pad {
        out.push(' ');
    }
    if trailing_space {
        out.push(' ');
    }
}

fn render_routel_line(cols: [&str; 7], addr_width: usize) -> String {
    let mut line = String::new();
    push_padded_col(&mut line, cols[0], addr_width, true);
    push_padded_col(&mut line, cols[1], addr_width, true);
    push_padded_col(&mut line, cols[2], addr_width, true);
    push_padded_col(&mut line, cols[3], 8, true);
    push_padded_col(&mut line, cols[4], 8, false);
    push_padded_col(&mut line, cols[5], 16, true);
    line.push_str(cols[6]);
    line.push('\n');
    line
}

fn routel_usage(sys: &mut dyn Sys, prog: &[u8], rc: i32) -> i32 {
    let mut msg = b"Usage: ".to_vec();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b" [tablenr [raw ip args...]]\n");
    write_out(sys, &msg);
    rc
}

pub fn run_routel(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut family = AF_INET;
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            pos.extend_from_slice(&args[i..]);
            break;
        }
        if a == b"--" {
            pos.extend_from_slice(&args[i + 1..]);
            break;
        }
        if let Some(long) = a.strip_prefix(b"--") {
            let (name, val) = match long.iter().position(|&b| b == b'=') {
                Some(idx) => (&long[..idx], Some(&long[idx + 1..])),
                None => (long, None),
            };
            match name {
                b"help" if val.is_none() => return routel_usage(sys, prog, 0),
                b"version" if val.is_none() => {
                    write_out(sys, b"routel utility, iproute2-7.3.0\n");
                    return 0;
                }
                b"family" => {
                    let fval = if let Some(v) = val {
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        write_out(sys, b"option --family requires argument\n");
                        return routel_usage(sys, prog, 64);
                    };
                    match fval {
                        b"inet" => family = AF_INET,
                        b"inet6" => family = AF_INET6,
                        _ => family = AF_INET,
                    }
                }
                _ => {
                    let mut msg = b"option ".to_vec();
                    msg.extend_from_slice(a);
                    msg.extend_from_slice(b" not recognized\n");
                    write_out(sys, &msg);
                    return routel_usage(sys, prog, 64);
                }
            }
            i += 1;
            continue;
        }

        let shorts = &a[1..];
        let mut j = 0;
        while j < shorts.len() {
            match shorts[j] {
                b'h' => return routel_usage(sys, prog, 0),
                b'V' => {
                    write_out(sys, b"routel utility, iproute2-7.3.0\n");
                    return 0;
                }
                b'4' => family = AF_INET,
                b'6' => family = AF_INET6,
                b'f' => {
                    let fval = if j + 1 < shorts.len() {
                        &shorts[j + 1..]
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        write_out(sys, b"option -f requires argument\n");
                        return routel_usage(sys, prog, 64);
                    };
                    match fval {
                        b"inet" => family = AF_INET,
                        b"inet6" => family = AF_INET6,
                        _ => family = AF_INET,
                    }
                    break;
                }
                ch => {
                    let mut msg = b"option -".to_vec();
                    msg.push(ch);
                    msg.extend_from_slice(b" not recognized\n");
                    write_out(sys, &msg);
                    return routel_usage(sys, prog, 64);
                }
            }
            j += 1;
        }
        i += 1;
    }

    let table_id = if let Some(first) = pos.first() {
        parse_table_spec(first).unwrap_or(0)
    } else {
        0
    };
    let routes = match sys.netlink_dump_routes(family) {
        Ok(r) => filter_routes_by_table(r, table_id),
        Err(_) => Vec::new(),
    };
    let addr_width = if family == AF_INET { 15 } else { 32 };
    let mut out = render_routel_line(
        ["Dst", "Gateway", "Prefsrc", "Protocol", "Scope", "Dev", "Table"],
        addr_width,
    );
    for rt in &routes {
        let fr = format_route_fields(rt);
        out.push_str(&render_routel_line(
            [
                &fr.dst,
                &fr.gateway,
                &fr.prefsrc,
                &fr.protocol,
                &fr.scope,
                &fr.dev,
                &fr.table,
            ],
            addr_width,
        ));
    }
    write_out(sys, out.as_bytes());
    0
}

// ============================================================================
// Section 4: `bridge`
// ============================================================================

fn format_vlan_flags(flags: u16) -> &'static str {
    match (flags & 0x02 != 0, flags & 0x04 != 0) {
        (true, true) => "PVID Egress Untagged",
        (true, false) => "PVID",
        (false, true) => "Egress Untagged",
        (false, false) => "",
    }
}

fn run_bridge_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"bridge", args, sys) {
        return rc;
    }
    let mut json = false;
    let mut pretty = false;
    let mut stats = 0u32;
    let mut details = false;
    let mut compressvlans = false;
    let mut oneline = false;
    let mut batch_file: Option<&[u8]> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            break;
        }
        match a {
            b"-V" | b"-Version" | b"--Version" => return try_catalog_help_version(b"bridge", &[b"-V"], sys).unwrap_or(0),
            b"-h" | b"-help" | b"--help" => return try_catalog_help_version(b"bridge", &[b"-h"], sys).unwrap_or(0),
            b"-j" | b"-json" | b"--json" => json = true,
            b"-p" | b"-pretty" | b"--pretty" => pretty = true,
            b"-s" | b"-stats" | b"-statistics" => stats += 1,
            b"-d" | b"-details" => details = true,
            b"-o" | b"-oneline" => oneline = true,
            b"-com" | b"-compressvlans" | b"--compressvlans" => compressvlans = true,
            x if matches_ipr_color(x) => {}
            b"-n" | b"-net" | b"-netns" if i + 1 < args.len() => {
                i += 1;
                if let Err(e) = switch_netns_by_name(sys, args[i]) {
                    let msg = format!("Cannot open network namespace \"{}\": {}\n", String::from_utf8_lossy(args[i]), strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    return 1;
                }
            }
            b"-b" | b"-batch" if i + 1 < args.len() => {
                i += 1;
                batch_file = Some(args[i]);
            }
            other => {
                let msg = format!("Option \"{}\" is unknown, try \"bridge help\".\n", String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 255;
            }
        }
        i += 1;
    }

    if let Some(bf) = batch_file {
        let Ok(data) = read_file_or_stdin(sys, bf) else {
            return 1;
        };
        for toks in parse_batch_lines(&data) {
            let refs: Vec<&[u8]> = toks.iter().map(|v| v.as_slice()).collect();
            let rc = run_bridge_cmd(&refs, sys);
            if rc != 0 {
                return rc;
            }
        }
        return 0;
    }

    let obj = args.get(i).copied().unwrap_or(b"help");
    if obj == b"help" {
        return try_catalog_help_version(b"bridge", &[b"--help"], sys).unwrap_or(0);
    }
    let rest = if i + 1 <= args.len() { &args[i + 1..] } else { &[] };
    let sub = rest.first().copied().unwrap_or(b"show");

    match obj {
        b"link" | b"l" => {
            if sub == b"set" {
                let mut dev: Option<&[u8]> = None;
                let mut state: Option<u8> = None;
                let mut cost: Option<u32> = None;
                let mut prio: Option<u16> = None;
                let mut hairpin: Option<u8> = None;
                let mut k = 1;
                while k < rest.len() {
                    match rest[k] {
                        b"dev" if k + 1 < rest.len() => { dev = Some(rest[k + 1]); k += 2; }
                        b"state" if k + 1 < rest.len() => { state = parse_u64_ascii(rest[k + 1]).map(|v| v as u8); k += 2; }
                        b"cost" if k + 1 < rest.len() => { cost = parse_u64_ascii(rest[k + 1]).map(|v| v as u32); k += 2; }
                        b"priority" if k + 1 < rest.len() => { prio = parse_u64_ascii(rest[k + 1]).map(|v| v as u16); k += 2; }
                        b"hairpin" if k + 1 < rest.len() => { hairpin = Some(if rest[k + 1] == b"on" { 1 } else { 0 }); k += 2; }
                        _ => k += 1,
                    }
                }
                let Some(d) = dev else {
                    write_err(sys, b"bridge link set: \"dev\" required\n");
                    return 255;
                };
                let idx = ifname_to_index(sys, d).unwrap_or(0);
                let mut b = NlBuilder::new(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, 1);
                b.push_u8(AF_BRIDGE);
                b.push_u8(0);
                b.push_u16(0);
                b.push_i32(idx);
                b.push_u32(0);
                b.push_u32(0);
                let pinfo = b.start_nested(12); // IFLA_PROTINFO
                if let Some(st) = state { b.push_attr_u8(1, st); }
                if let Some(pr) = prio { b.push_attr_u16(2, pr); }
                if let Some(c) = cost { b.push_attr_u32(3, c); }
                if let Some(h) = hairpin { b.push_attr_u8(5, h); }
                b.end_nested(pinfo);
                return match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                    Ok(_) => 0,
                    Err(e) => {
                        let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                        write_err(sys, msg.as_bytes());
                        2
                    }
                };
            }

            let mut links = dump_links_nl_or_sys(sys, AF_BRIDGE, None).unwrap_or_default();
            // Augment with /sys/class/net/<br>/brif/*
            if let Ok(net_entries) = sys.read_dir(b"/sys/class/net") {
                for (br_name, _) in net_entries {
                    let mut brif = b"/sys/class/net/".to_vec();
                    brif.extend_from_slice(&br_name);
                    brif.extend_from_slice(b"/brif");
                    if let Ok(ports) = sys.read_dir(&brif) {
                        let br_idx = ifname_to_index(sys, &br_name);
                        for (port_name, _) in ports {
                            if port_name == b"." || port_name == b".." { continue; }
                            if let Some(l) = links.iter_mut().find(|l| l.name == port_name) {
                                if l.master.is_none() { l.master = br_idx; }
                            } else {
                                links.push(LinkEntry {
                                    index: ifname_to_index(sys, &port_name).unwrap_or(0),
                                    name: port_name,
                                    master: br_idx,
                                    mtu: 1500,
                                    operstate: 6,
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }
            links.retain(|l| l.master.is_some());
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_array();
                for l in &links {
                    j.start_object();
                    j.kv_i64("ifindex", l.index as i64);
                    j.kv_bytes("ifname", &l.name);
                    j.kv_u64("mtu", l.mtu as u64);
                    if let Some(m) = l.master {
                        if let Some(mn) = ifindex_to_name(sys, m) {
                            j.kv_bytes("master", &mn);
                        }
                    }
                    j.kv_str("state", operstate_name(l.operstate));
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for l in &links {
                    let mname = l.master.and_then(|m| ifindex_to_name(sys, m)).unwrap_or_default();
                    let _ = writeln!(
                        out,
                        "{}: {}: mtu {} master {} state {}",
                        l.index,
                        String::from_utf8_lossy(&l.name),
                        l.mtu,
                        String::from_utf8_lossy(&mname),
                        operstate_name(l.operstate)
                    );
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"fdb" | b"f" => {
            if matches!(sub, b"add" | b"append" | b"replace" | b"del" | b"delete") {
                let is_del = matches!(sub, b"del" | b"delete");
                let mut mac: Option<[u8; 6]> = None;
                let mut dev: Option<&[u8]> = None;
                let mut dst_ip: Option<Vec<u8>> = None;
                let mut vlan: Option<u16> = None;
                let mut ntf_flags: u8 = 0;
                let mut k = 1;
                while k < rest.len() {
                    match rest[k] {
                        b"dev" if k + 1 < rest.len() => { dev = Some(rest[k + 1]); k += 2; }
                        b"dst" if k + 1 < rest.len() => {
                            if let Some((_, a, _)) = parse_prefix(rest[k + 1]) { dst_ip = Some(a); }
                            k += 2;
                        }
                        b"vlan" if k + 1 < rest.len() => { vlan = parse_u64_ascii(rest[k + 1]).map(|v| v as u16); k += 2; }
                        b"self" => { ntf_flags |= 0x02; k += 1; }
                        b"master" => { ntf_flags |= 0x04; k += 1; }
                        other => {
                            if mac.is_none() { mac = parse_mac_str(other); }
                            k += 1;
                        }
                    }
                }
                let Some(lladdr) = mac else {
                    write_err(sys, b"bridge fdb: invalid MAC address\n");
                    return 255;
                };
                let idx = dev.and_then(|d| ifname_to_index(sys, d)).unwrap_or(0);
                let (msg_type, nl_flags) = if is_del {
                    (RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK)
                } else if sub == b"append" {
                    (RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND)
                } else if sub == b"replace" {
                    (RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
                } else {
                    (RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
                };
                let mut b = NlBuilder::new(msg_type, nl_flags, 1);
                b.push_u8(AF_BRIDGE);
                b.push_u8(0);
                b.push_u16(0);
                b.push_i32(idx);
                b.push_u16(0x80); // NUD_PERMANENT
                b.push_u8(if ntf_flags == 0 { 0x02 } else { ntf_flags });
                b.push_u8(0);
                b.push_attr(2, &lladdr);
                if let Some(d) = dst_ip { b.push_attr(1, &d); }
                if let Some(v) = vlan { b.push_attr_u16(5, v); }
                return match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                    Ok(_) => 0,
                    Err(e) => {
                        let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                        write_err(sys, msg.as_bytes());
                        2
                    }
                };
            }

            let mut dev_filter: Option<&[u8]> = None;
            let mut k = if matches!(sub, b"show" | b"list" | b"ls") { 1 } else { 0 };
            while k < rest.len() {
                if rest[k] == b"dev" && k + 1 < rest.len() {
                    dev_filter = Some(rest[k + 1]);
                    k += 2;
                } else {
                    k += 1;
                }
            }
            let mut fdbs = dump_neigh_nl_or_proc(sys, AF_BRIDGE).unwrap_or_default();
            if let Some(df) = dev_filter {
                let tidx = ifname_to_index(sys, df).unwrap_or(-1);
                fdbs.retain(|f| f.ifindex == tidx);
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_array();
                for f in &fdbs {
                    j.start_object();
                    j.kv_str("mac", &format_mac(&f.lladdr));
                    if let Some(dn) = ifindex_to_name(sys, f.ifindex) { j.kv_bytes("ifname", &dn); }
                    if let Some(v) = f.vlan { j.kv_u64("vlan", v as u64); }
                    if !f.dst.is_empty() {
                        let fam = if f.dst.len() == 16 { AF_INET6 } else { AF_INET };
                        j.kv_str("dst", &format_ip_addr(fam, &f.dst));
                    }
                    if let Some(m) = f.master {
                        if let Some(mn) = ifindex_to_name(sys, m) { j.kv_bytes("master", &mn); }
                    }
                    j.kv_str("state", nud_state_name(f.state).to_ascii_lowercase().as_str());
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for f in &fdbs {
                    let _ = write!(out, "{}", format_mac(&f.lladdr));
                    if let Some(dn) = ifindex_to_name(sys, f.ifindex) {
                        let _ = write!(out, " dev {}", String::from_utf8_lossy(&dn));
                    }
                    if let Some(v) = f.vlan { let _ = write!(out, " vlan {v}"); }
                    if !f.dst.is_empty() {
                        let fam = if f.dst.len() == 16 { AF_INET6 } else { AF_INET };
                        let _ = write!(out, " dst {}", format_ip_addr(fam, &f.dst));
                    }
                    if (f.flags & 0x02) != 0 { out.push_str(" self"); }
                    if (f.flags & 0x04) != 0 { out.push_str(" master"); }
                    if let Some(m) = f.master {
                        if let Some(mn) = ifindex_to_name(sys, m) {
                            let _ = write!(out, " master {}", String::from_utf8_lossy(&mn));
                        }
                    }
                    if (f.state & 0x80) != 0 { out.push_str(" permanent"); }
                    if (f.state & 0x40) != 0 { out.push_str(" static"); }
                    out.push('\n');
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"mdb" | b"m" => {
            if matches!(sub, b"add" | b"del" | b"delete") {
                let is_del = sub != b"add";
                let (msg_type, flags) = if is_del {
                    (RTM_DELMDB, NLM_F_REQUEST | NLM_F_ACK)
                } else {
                    (RTM_NEWMDB, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
                };
                let mut b = NlBuilder::new(msg_type, flags, 1);
                b.push_u8(AF_BRIDGE);
                b.push_bytes(&[0u8; 7]);
                return match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                    Ok(_) => 0,
                    Err(e) => {
                        let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                        write_err(sys, msg.as_bytes());
                        2
                    }
                };
            }
            let mut b = NlBuilder::new(RTM_GETMDB, NLM_F_REQUEST | NLM_F_DUMP, 1);
            b.push_u8(AF_BRIDGE);
            b.push_bytes(&[0u8; 7]);
            let raw = nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()).unwrap_or_default();
            let msgs = parse_nlmsgs(&raw).unwrap_or_default();
            let mut entries: Vec<(i32, i32, String, u16, bool)> = Vec::new();
            for m in msgs {
                if m.payload.len() < 8 { continue; }
                let br_idx = i32::from_ne_bytes([m.payload[4], m.payload[5], m.payload[6], m.payload[7]]);
                for (at, av) in parse_nlattrs(&m.payload[8..]) {
                    if at == 1 {
                        // MDBA_MDB -> MDBA_MDB_ENTRY -> MDBA_MDB_ENTRY_INFO
                        for (_, ev) in parse_nlattrs(av) {
                            for (et, eav) in parse_nlattrs(ev) {
                                if et == 1 && eav.len() >= 28 {
                                    let port_idx = i32::from_ne_bytes([eav[0], eav[1], eav[2], eav[3]]);
                                    let st = eav[4];
                                    let vid = u16::from_ne_bytes([eav[6], eav[7]]);
                                    let proto = u16::from_be_bytes([eav[24], eav[25]]);
                                    let grp = if proto == 0x0800 {
                                        format_ip_addr(AF_INET, &eav[8..12])
                                    } else if proto == 0x86dd {
                                        format_ip_addr(AF_INET6, &eav[8..24])
                                    } else {
                                        format_mac(&eav[8..14])
                                    };
                                    entries.push((br_idx, port_idx, grp, vid, (st & 0x01) != 0));
                                }
                            }
                        }
                    }
                }
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_array();
                for (br_idx, port_idx, grp, vid, perm) in &entries {
                    j.start_object();
                    if let Some(bn) = ifindex_to_name(sys, *br_idx) { j.kv_bytes("dev", &bn); }
                    if let Some(pn) = ifindex_to_name(sys, *port_idx) { j.kv_bytes("port", &pn); }
                    j.kv_str("grp", grp);
                    j.kv_str("state", if *perm { "permanent" } else { "temp" });
                    if *vid != 0 { j.kv_u64("vid", *vid as u64); }
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for (br_idx, port_idx, grp, vid, perm) in &entries {
                    let bn = ifindex_to_name(sys, *br_idx).unwrap_or_default();
                    let pn = ifindex_to_name(sys, *port_idx).unwrap_or_default();
                    let st = if *perm { "permanent" } else { "temp" };
                    let _ = write!(out, "dev {} port {} grp {grp} {st}", String::from_utf8_lossy(&bn), String::from_utf8_lossy(&pn));
                    if *vid != 0 { let _ = write!(out, " vid {vid}"); }
                    out.push('\n');
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"vlan" | b"v" => {
            if matches!(sub, b"add" | b"del" | b"delete") {
                let is_del = sub != b"add";
                let mut dev: Option<&[u8]> = None;
                let mut vid_range: Option<(u16, Option<u16>)> = None;
                let mut tun_range: Option<(u32, Option<u32>)> = None;
                let mut vflags: u16 = 0;
                let mut bflags: u16 = 0;
                let mut k = 1;
                while k < rest.len() {
                    match rest[k] {
                        b"dev" if k + 1 < rest.len() => { dev = Some(rest[k + 1]); k += 2; }
                        b"vid" if k + 1 < rest.len() => {
                            let vtok = rest[k + 1];
                            if let Some(dash) = vtok.iter().position(|&b| b == b'-') {
                                if let (Some(s), Some(e)) = (parse_u64_ascii(&vtok[..dash]), parse_u64_ascii(&vtok[dash + 1..])) {
                                    vid_range = Some((s as u16, Some(e as u16)));
                                }
                            } else if let Some(s) = parse_u64_ascii(vtok) {
                                vid_range = Some((s as u16, None));
                            }
                            k += 2;
                        }
                        b"tunnel_info" => {
                            k += 1;
                            if k < rest.len() && rest[k] == b"id" && k + 1 < rest.len() {
                                let ttok = rest[k + 1];
                                if let Some(dash) = ttok.iter().position(|&b| b == b'-') {
                                    if let (Some(s), Some(e)) = (parse_u64_ascii(&ttok[..dash]), parse_u64_ascii(&ttok[dash + 1..])) {
                                        tun_range = Some((s as u32, Some(e as u32)));
                                    }
                                } else if let Some(s) = parse_u64_ascii(ttok) {
                                    tun_range = Some((s as u32, None));
                                }
                                k += 2;
                            }
                        }
                        b"pvid" => { vflags |= 0x02; k += 1; }
                        b"untagged" => { vflags |= 0x04; k += 1; }
                        b"self" => { bflags |= 0x02; k += 1; }
                        b"master" => { bflags |= 0x01; k += 1; }
                        _ => k += 1,
                    }
                }
                let (Some(d), Some((v_start, v_end_opt))) = (dev, vid_range) else {
                    write_err(sys, b"bridge vlan: \"dev\" and \"vid\" required\n");
                    return 255;
                };
                let idx = ifname_to_index(sys, d).unwrap_or(0);
                let msg_type = if is_del { RTM_DELLINK } else { RTM_SETLINK };
                let mut b = NlBuilder::new(msg_type, NLM_F_REQUEST | NLM_F_ACK, 1);
                b.push_u8(AF_BRIDGE);
                b.push_u8(0);
                b.push_u16(0);
                b.push_i32(idx);
                b.push_u32(0);
                b.push_u32(0);
                let af = b.start_nested(26); // IFLA_AF_SPEC
                if bflags != 0 {
                    b.push_attr_u16(1, bflags); // IFLA_BRIDGE_FLAGS
                }
                if let Some((t_start, t_end_opt)) = tun_range {
                    if let (Some(v_end), Some(t_end)) = (v_end_opt, t_end_opt) {
                        let ti1 = b.start_nested(3);
                        b.push_attr_u32(1, t_start);
                        b.push_attr_u16(2, v_start);
                        b.push_attr_u16(3, 0x08); // RANGE_BEGIN
                        b.end_nested(ti1);
                        let ti2 = b.start_nested(3);
                        b.push_attr_u32(1, t_end);
                        b.push_attr_u16(2, v_end);
                        b.push_attr_u16(3, 0x10); // RANGE_END
                        b.end_nested(ti2);
                    } else {
                        let ti = b.start_nested(3);
                        b.push_attr_u32(1, t_start);
                        b.push_attr_u16(2, v_start);
                        b.push_attr_u16(3, 0);
                        b.end_nested(ti);
                    }
                } else if let Some(v_end) = v_end_opt {
                    let mut v1 = [0u8; 4];
                    v1[0..2].copy_from_slice(&(vflags | 0x08).to_ne_bytes());
                    v1[2..4].copy_from_slice(&v_start.to_ne_bytes());
                    b.push_attr(2, &v1);
                    let mut v2 = [0u8; 4];
                    v2[0..2].copy_from_slice(&(vflags | 0x10).to_ne_bytes());
                    v2[2..4].copy_from_slice(&v_end.to_ne_bytes());
                    b.push_attr(2, &v2);
                } else {
                    let mut vinfo = [0u8; 4];
                    vinfo[0..2].copy_from_slice(&vflags.to_ne_bytes());
                    vinfo[2..4].copy_from_slice(&v_start.to_ne_bytes());
                    b.push_attr(2, &vinfo); // IFLA_BRIDGE_VLAN_INFO
                }
                b.end_nested(af);
                return match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                    Ok(_) => 0,
                    Err(e) => {
                        let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                        write_err(sys, msg.as_bytes());
                        2
                    }
                };
            }

            let is_tunnelshow = sub == b"tunnelshow";
            let mut dev_filter: Option<&[u8]> = None;
            let mut k = if matches!(sub, b"show" | b"list" | b"ls" | b"tunnelshow") { 1 } else { 0 };
            while k < rest.len() {
                if rest[k] == b"dev" && k + 1 < rest.len() {
                    dev_filter = Some(rest[k + 1]);
                    k += 2;
                } else {
                    k += 1;
                }
            }
            let ext_mask = if compressvlans { 1 << 2 } else { 1 << 1 };
            let mut links = dump_links_nl_or_sys(sys, AF_BRIDGE, Some(ext_mask)).unwrap_or_default();
            if let Some(df) = dev_filter {
                links.retain(|l| l.name.as_slice() == df);
            }
            if is_tunnelshow {
                let collapse = |tuns: &[(u16, u32, u16)]| -> Vec<(u16, Option<u16>, u32, Option<u32>)> {
                    let mut res = Vec::new();
                    let mut range_start: Option<(u32, u16)> = None;
                    for &(tf, tid, tvid) in tuns {
                        if (tf & 0x08) != 0 {
                            range_start = Some((tid, tvid));
                        } else if (tf & 0x10) != 0 {
                            if let Some((st_id, st_vid)) = range_start.take() {
                                res.push((st_vid, Some(tvid), st_id, Some(tid)));
                            } else {
                                res.push((tvid, None, tid, None));
                            }
                        } else {
                            range_start = None;
                            res.push((tvid, None, tid, None));
                        }
                    }
                    res
                };
                if json {
                    let mut j = JsonOut::new(pretty);
                    j.start_array();
                    for l in &links {
                        let rows = collapse(&l.vlan_tunnels);
                        if rows.is_empty() { continue; }
                        j.start_object();
                        j.kv_bytes("ifname", &l.name);
                        j.key("tunnels");
                        j.start_array();
                        for (vs, ve, ts, te) in rows {
                            j.start_object();
                            j.kv_u64("vlan", vs as u64);
                            if let Some(v_e) = ve { j.kv_u64("vlanEnd", v_e as u64); }
                            j.kv_u64("tunid", ts as u64);
                            if let Some(t_e) = te { j.kv_u64("tunidEnd", t_e as u64); }
                            j.end_object();
                        }
                        j.end_array();
                        j.after_obj_val();
                        j.end_object();
                    }
                    j.end_array();
                    write_out(sys, j.finish().as_bytes());
                } else {
                    let mut out = String::new();
                    out.push_str("port              vlan-id    tunnel-id\n");
                    for l in &links {
                        let pname = String::from_utf8_lossy(&l.name);
                        let rows = collapse(&l.vlan_tunnels);
                        for (idx, (vs, ve, ts, te)) in rows.into_iter().enumerate() {
                            let pcol = if idx == 0 { pname.as_ref() } else { "" };
                            let vid_s = match ve {
                                Some(v_e) => format!("{vs}-{v_e}"),
                                None => format!("{vs}"),
                            };
                            let tun_s = match te {
                                Some(t_e) => format!("{ts}-{t_e}"),
                                None => format!("{ts}"),
                            };
                            let _ = writeln!(out, "{pcol:<17} {vid_s:<10} {tun_s}");
                        }
                    }
                    write_out(sys, out.as_bytes());
                }
                return 0;
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_array();
                for l in &links {
                    if l.vlans.is_empty() { continue; }
                    j.start_object();
                    j.kv_bytes("ifname", &l.name);
                    j.key("vlans");
                    j.start_array();
                    for (vf, vid) in &l.vlans {
                        j.start_object();
                        j.kv_u64("vlan", *vid as u64);
                        if (*vf & 0x02) != 0 || (*vf & 0x04) != 0 {
                            j.key("flags");
                            j.start_array();
                            if (*vf & 0x02) != 0 { j.elem_str("PVID"); }
                            if (*vf & 0x04) != 0 { j.elem_str("Egress Untagged"); }
                            j.end_array();
                            j.after_obj_val();
                        }
                        j.end_object();
                    }
                    j.end_array();
                    j.after_obj_val();
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                let _ = (stats, details, oneline);
                out.push_str("port              vlan-id  \n");
                for l in &links {
                    let pname = String::from_utf8_lossy(&l.name);
                    for (idx, (vf, vid)) in l.vlans.iter().enumerate() {
                        let pcol = if idx == 0 { pname.as_ref() } else { "" };
                        let fstr = format_vlan_flags(*vf);
                        if fstr.is_empty() {
                            let _ = writeln!(out, "{pcol:<17} {vid}");
                        } else {
                            let _ = writeln!(out, "{pcol:<17} {vid}  {fstr}");
                        }
                    }
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"monitor" => run_rtmon_cmd(rest, sys),
        _ => {
            let msg = format!("Object \"{}\" is unknown, try \"bridge help\".\n", String::from_utf8_lossy(obj));
            write_err(sys, msg.as_bytes());
            255
        }
    }
}

// ============================================================================
// Section 5: `tc` (Traffic Control)
// ============================================================================

fn parse_tc_handle(s: &[u8]) -> Option<u32> {
    match s {
        b"root" => Some(0xFFFF_FFFF),
        b"ingress" | b"clsact" => Some(0xFFFF_FFF1),
        b"none" => Some(0),
        _ => {
            if let Some(colon) = s.iter().position(|&b| b == b':') {
                let maj_b = &s[..colon];
                let min_b = &s[colon + 1..];
                let maj = if maj_b.is_empty() { 0 } else { parse_hex_u32(maj_b)? };
                let min = if min_b.is_empty() { 0 } else { parse_hex_u32(min_b)? };
                Some((maj << 16) | (min & 0xFFFF))
            } else {
                parse_hex_u32(s)
            }
        }
    }
}

fn format_tc_handle(h: u32) -> String {
    if h == 0xFFFF_FFFF {
        String::from("root")
    } else if h == 0xFFFF_FFF1 {
        String::from("ffff:fff1")
    } else if h == 0xFFFF_FFF2 {
        String::from("ffff:fff2")
    } else {
        let maj = h >> 16;
        let min = h & 0xFFFF;
        if min == 0 {
            format!("{maj:x}:")
        } else {
            format!("{maj:x}:{min:x}")
        }
    }
}

struct TcItem {
    ifindex: i32,
    handle: u32,
    parent: u32,
    info: u32,
    kind: Vec<u8>,
    extra_text: String,
    bytes: u64,
    packets: u64,
    drops: u32,
    overlimits: u32,
    requeues: u32,
    qlen: u32,
    backlog: u32,
    has_stats: bool,
}

fn tc_parse_eth_proto(s: &[u8]) -> Option<u16> {
    match s {
        b"all" => Some(0x0003),
        b"ip" | b"ipv4" => Some(0x0800),
        b"ipv6" => Some(0x86dd),
        b"802.1Q" | b"802.1q" => Some(0x8100),
        b"802.1ad" | b"802.1AD" => Some(0x88a8),
        b"mpls_uc" => Some(0x8847),
        b"mpls_mc" => Some(0x8848),
        _ => parse_hex_u32(s)
            .or_else(|| parse_u64_ascii(s).map(|v| v as u32))
            .map(|v| v as u16),
    }
}

fn tc_format_eth_proto(p: u16) -> String {
    match p {
        0x0003 => String::from("all"),
        0x0800 => String::from("ip"),
        0x86dd => String::from("ipv6"),
        0x8100 => String::from("802.1Q"),
        0x88a8 => String::from("802.1ad"),
        0x8847 => String::from("mpls_uc"),
        0x8848 => String::from("mpls_mc"),
        other => format!("0x{other:04x}"),
    }
}

fn tc_action_ctrl_name(act: i32) -> &'static str {
    match act {
        0 => "pass",
        1 => "reclassify",
        2 => "drop",
        3 => "pipe",
        4 => "stolen",
        5 => "queued",
        6 => "repeat",
        7 => "redirect",
        8 => "trap",
        _ => "continue",
    }
}

fn tc_parse_action_ctrl(s: &[u8]) -> Option<i32> {
    match s {
        b"pass" | b"ok" => Some(0),
        b"reclassify" => Some(1),
        b"drop" | b"shot" => Some(2),
        b"pipe" => Some(3),
        b"continue" => Some(-1),
        _ => None,
    }
}

fn tc_parse_u32_any(s: &[u8]) -> Option<u32> {
    if s.starts_with(b"0x") || s.starts_with(b"0X") {
        parse_hex_u32(s)
    } else {
        parse_u64_ascii(s).map(|v| v as u32)
    }
}

fn tc_pack_pedit_key(
    len: u8,
    retain: u32,
    mut off: u32,
    val_in: u32,
    mask_in: u32,
) -> Option<(u32, u32, u32)> {
    let (val_h, mask_h) = match len {
        4 => {
            if (off & 3) != 0 {
                return None;
            }
            (val_in & retain, mask_in | !retain)
        }
        2 => {
            let ind = (off & 3) as usize;
            if ind == 3 {
                return None;
            }
            let m = [0x0000_FFFFu32, 0xFF00_00FF, 0xFFFF_0000];
            let stride = 8 * (2 - ind);
            off &= !3;
            (
                (val_in & retain) << stride,
                ((mask_in | !retain) << stride) | m[ind],
            )
        }
        1 => {
            let ind = (off & 3) as usize;
            let m = [0x00FF_FFFFu32, 0xFF00_FFFF, 0xFFFF_00FF, 0xFFFF_FF00];
            let stride = 8 * (3 - ind);
            off &= !3;
            (
                (val_in & retain) << stride,
                ((mask_in | !retain) << stride) | m[ind],
            )
        }
        _ => return None,
    };
    Some((off, val_h, mask_h))
}

fn tc_push_gen_idx(buf: &mut Vec<u8>, index: u32, action: i32) {
    buf.extend_from_slice(&index.to_ne_bytes()); // index
    buf.extend_from_slice(&0u32.to_ne_bytes()); // capab
    buf.extend_from_slice(&action.to_ne_bytes());
    buf.extend_from_slice(&0i32.to_ne_bytes()); // refcnt
    buf.extend_from_slice(&0i32.to_ne_bytes()); // bindcnt
}

#[derive(Clone, Copy)]
struct PeditPackedKey {
    off: u32,
    val: u32,
    mask: u32,
    at: u32,
    offmask: u32,
    shift: u32,
    htype: u16,
    cmd: u16,
}

fn tc_pedit_htype_name(htype: u16) -> &'static str {
    match htype {
        0 => "",
        1 => "eth",
        2 => "ipv4",
        3 => "ipv6",
        4 => "tcp",
        5 => "udp",
        _ => "unknown",
    }
}

fn tc_encode_actions(b: &mut NlBuilder, act_attr: u16, tokens: &[&[u8]]) {
    let act_nest = b.start_nested(act_attr);
    let mut slot = 1u16;
    let mut i = 0usize;
    while i < tokens.len() {
        if tokens[i] == b"action" {
            i += 1;
            continue;
        }
        let kind = tokens[i];
        i += 1;
        let slot_nest = b.start_nested(slot);
        slot += 1;
        match kind {
            b"pass" | b"ok" | b"drop" | b"shot" | b"pipe" | b"reclassify" | b"continue" => {
                b.push_attr_str(1, b"gact");
                let opts_nest = b.start_nested(2);
                let act = tc_parse_action_ctrl(kind).unwrap_or(0);
                let mut index = 0u32;
                if i + 1 < tokens.len() && tokens[i] == b"index" {
                    index = tc_parse_u32_any(tokens[i + 1]).unwrap_or(0);
                    i += 2;
                }
                let mut parms = Vec::with_capacity(20);
                tc_push_gen_idx(&mut parms, index, act);
                b.push_attr(2, &parms);
                b.end_nested(opts_nest);
            }
            b"gact" => {
                b.push_attr_str(1, b"gact");
                let opts_nest = b.start_nested(2);
                let mut act = 0i32;
                let mut index = 0u32;
                if i < tokens.len() {
                    if let Some(c) = tc_parse_action_ctrl(tokens[i]) {
                        act = c;
                        i += 1;
                    }
                }
                if i + 1 < tokens.len() && tokens[i] == b"index" {
                    index = tc_parse_u32_any(tokens[i + 1]).unwrap_or(0);
                    i += 2;
                }
                let mut parms = Vec::with_capacity(20);
                tc_push_gen_idx(&mut parms, index, act);
                b.push_attr(2, &parms);
                b.end_nested(opts_nest);
            }
            b"mpls" => {
                b.push_attr_str(1, b"mpls");
                let opts_nest = b.start_nested(2);
                let mut m_action = 0i32;
                let mut proto: Option<u16> = None;
                let mut label: Option<u32> = None;
                let mut tc_val: Option<u8> = None;
                let mut ttl_val: Option<u8> = None;
                let mut bos_val: Option<u8> = None;
                let mut ctrl = 3i32; // TC_ACT_PIPE
                let mut index = 0u32;
                while i < tokens.len() && tokens[i] != b"action" {
                    match tokens[i] {
                        b"pop" => { m_action = 1; i += 1; }
                        b"push" => { m_action = 2; i += 1; }
                        b"modify" => { m_action = 3; i += 1; }
                        b"dec_ttl" => { m_action = 4; i += 1; }
                        b"mac_push" => { m_action = 5; i += 1; }
                        b"protocol" if i + 1 < tokens.len() => {
                            proto = tc_parse_eth_proto(tokens[i + 1]);
                            i += 2;
                        }
                        b"label" if i + 1 < tokens.len() => {
                            label = tc_parse_u32_any(tokens[i + 1]);
                            i += 2;
                        }
                        b"tc" if i + 1 < tokens.len() => {
                            tc_val = tc_parse_u32_any(tokens[i + 1]).map(|v| v as u8);
                            i += 2;
                        }
                        b"ttl" if i + 1 < tokens.len() => {
                            ttl_val = tc_parse_u32_any(tokens[i + 1]).map(|v| v as u8);
                            i += 2;
                        }
                        b"bos" if i + 1 < tokens.len() => {
                            bos_val = tc_parse_u32_any(tokens[i + 1]).map(|v| v as u8);
                            i += 2;
                        }
                        b"index" if i + 1 < tokens.len() => {
                            index = tc_parse_u32_any(tokens[i + 1]).unwrap_or(0);
                            i += 2;
                        }
                        other => {
                            if let Some(c) = tc_parse_action_ctrl(other) {
                                ctrl = c;
                            }
                            i += 1;
                        }
                    }
                }
                let mut parms = Vec::with_capacity(24);
                tc_push_gen_idx(&mut parms, index, ctrl);
                parms.extend_from_slice(&m_action.to_ne_bytes());
                b.push_attr(2, &parms); // TCA_MPLS_PARMS
                if let Some(p) = proto { b.push_attr(4, &p.to_be_bytes()); }
                if let Some(l) = label { b.push_attr_u32(5, l); }
                if let Some(t) = tc_val { b.push_attr_u8(6, t); }
                if let Some(tl) = ttl_val { b.push_attr_u8(7, tl); }
                if let Some(bs) = bos_val { b.push_attr_u8(8, bs); }
                b.end_nested(opts_nest);
            }
            b"vlan" => {
                b.push_attr_str(1, b"vlan");
                let opts_nest = b.start_nested(2);
                let mut v_action = 0i32;
                let mut vid: Option<u16> = None;
                let mut proto: Option<u16> = None;
                let mut prio: Option<u8> = None;
                let mut dst_mac: Option<[u8; 6]> = None;
                let mut src_mac: Option<[u8; 6]> = None;
                let mut ctrl = 3i32; // TC_ACT_PIPE
                let mut index = 0u32;
                while i < tokens.len() && tokens[i] != b"action" {
                    match tokens[i] {
                        b"pop" => { v_action = 1; i += 1; }
                        b"push" => { v_action = 2; i += 1; }
                        b"modify" => { v_action = 3; i += 1; }
                        b"pop_eth" => { v_action = 4; i += 1; }
                        b"push_eth" => { v_action = 5; i += 1; }
                        b"id" if i + 1 < tokens.len() => {
                            vid = tc_parse_u32_any(tokens[i + 1]).map(|v| v as u16);
                            i += 2;
                        }
                        b"protocol" if i + 1 < tokens.len() => {
                            proto = tc_parse_eth_proto(tokens[i + 1]);
                            i += 2;
                        }
                        b"priority" if i + 1 < tokens.len() => {
                            prio = tc_parse_u32_any(tokens[i + 1]).map(|v| v as u8);
                            i += 2;
                        }
                        b"dst_mac" if i + 1 < tokens.len() => {
                            dst_mac = parse_mac_str(tokens[i + 1]);
                            i += 2;
                        }
                        b"src_mac" if i + 1 < tokens.len() => {
                            src_mac = parse_mac_str(tokens[i + 1]);
                            i += 2;
                        }
                        b"index" if i + 1 < tokens.len() => {
                            index = tc_parse_u32_any(tokens[i + 1]).unwrap_or(0);
                            i += 2;
                        }
                        other => {
                            if let Some(c) = tc_parse_action_ctrl(other) {
                                ctrl = c;
                            }
                            i += 1;
                        }
                    }
                }
                let mut parms = Vec::with_capacity(24);
                tc_push_gen_idx(&mut parms, index, ctrl);
                parms.extend_from_slice(&v_action.to_ne_bytes());
                b.push_attr(2, &parms); // TCA_VLAN_PARMS
                if let Some(v) = vid { b.push_attr_u16(3, v); }
                if let Some(p) = proto { b.push_attr(4, &p.to_be_bytes()); }
                if let Some(pr) = prio { b.push_attr_u8(6, pr); }
                if let Some(dm) = dst_mac { b.push_attr(7, &dm); }
                if let Some(sm) = src_mac { b.push_attr(8, &sm); }
                b.end_nested(opts_nest);
            }
            b"pedit" => {
                b.push_attr_str(1, b"pedit");
                let opts_nest = b.start_nested(2);
                let mut keys: Vec<PeditPackedKey> = Vec::new();
                let mut extended = false;
                let mut ctrl = 0i32; // TC_ACT_OK
                let mut index = 0u32;
                if i < tokens.len() && tokens[i] == b"ex" {
                    extended = true;
                    i += 1;
                }
                while i < tokens.len() && tokens[i] != b"action" {
                    if tokens[i] == b"munge" {
                        i += 1;
                        continue;
                    }
                    if tokens[i] == b"ex" {
                        extended = true;
                        i += 1;
                        continue;
                    }
                    if tokens[i] == b"index" && i + 1 < tokens.len() {
                        index = tc_parse_u32_any(tokens[i + 1]).unwrap_or(0);
                        i += 2;
                        continue;
                    }
                    if let Some(c) = tc_parse_action_ctrl(tokens[i]) {
                        ctrl = c;
                        i += 1;
                        continue;
                    }
                    let mut off = 0u32;
                    let mut len = 4u8;
                    let mut retain = 0xFFFF_FFFFu32;
                    let mut is_ipv4 = false;
                    let mut is_mac = false;
                    let mut htype = 0u16; // TCA_PEDIT_KEY_EX_HDR_TYPE_NETWORK
                    let mut allow_dec = false;
                    let mut valid = false;
                    if tokens[i] == b"offset" && i + 2 < tokens.len() {
                        if let Some(o) = tc_parse_u32_any(tokens[i + 1]) {
                            off = o;
                            match tokens[i + 2] {
                                b"u32" => { len = 4; retain = 0xFFFF_FFFF; valid = true; }
                                b"u16" => { len = 2; retain = 0xFFFF; valid = true; }
                                b"u8" => { len = 1; retain = 0xFF; valid = true; }
                                _ => {}
                            }
                            i += 3;
                        } else {
                            i += 1;
                        }
                    } else if tokens[i] == b"eth" && i + 1 < tokens.len() {
                        let fld = tokens[i + 1];
                        i += 2;
                        htype = 1; // TCA_PEDIT_KEY_EX_HDR_TYPE_ETH
                        valid = true;
                        match fld {
                            b"dst" => { off = 0; len = 6; is_mac = true; }
                            b"src" => { off = 6; len = 6; is_mac = true; }
                            b"type" => { off = 12; len = 2; retain = 0xFFFF; }
                            _ => { valid = false; }
                        }
                    } else if tokens[i] == b"ip" && i + 1 < tokens.len() {
                        let fld = tokens[i + 1];
                        i += 2;
                        htype = if extended { 2 } else { 0 };
                        valid = true;
                        match fld {
                            b"src" => { off = 12; len = 4; retain = 0xFFFF_FFFF; is_ipv4 = true; }
                            b"dst" => { off = 16; len = 4; retain = 0xFFFF_FFFF; is_ipv4 = true; }
                            b"tos" | b"dsfield" | b"precedence" => { off = 1; len = 1; retain = 0xFF; }
                            b"ihl" => { off = 0; len = 1; retain = 0x0F; }
                            b"ttl" => { off = 8; len = 1; retain = 0xFF; allow_dec = true; }
                            b"protocol" => { off = 9; len = 1; retain = 0xFF; }
                            b"nofrag" => { off = 6; len = 1; retain = 0x3F; }
                            b"firstfrag" => { off = 6; len = 1; retain = 0x1F; }
                            b"ce" => { off = 6; len = 1; retain = 0x80; }
                            b"df" => { off = 6; len = 1; retain = 0x40; }
                            b"mf" => { off = 6; len = 1; retain = 0x20; }
                            b"dport" => { off = 22; len = 2; retain = 0xFFFF; }
                            b"sport" => { off = 20; len = 2; retain = 0xFFFF; }
                            b"icmp_type" | b"icmp_code" => { off = 20; len = 1; retain = 0xFF; }
                            _ => { valid = false; }
                        }
                    } else if (tokens[i] == b"tcp" || tokens[i] == b"udp") && i + 1 < tokens.len() {
                        htype = if tokens[i] == b"tcp" { 4 } else { 5 };
                        let fld = tokens[i + 1];
                        i += 2;
                        valid = true;
                        match fld {
                            b"sport" => { off = 0; len = 2; retain = 0xFFFF; }
                            b"dport" => { off = 2; len = 2; retain = 0xFFFF; }
                            _ => { valid = false; }
                        }
                    } else if tokens[i] == b"ip6" && i + 1 < tokens.len() {
                        htype = 3; // TCA_PEDIT_KEY_EX_HDR_TYPE_IP6
                        let fld = tokens[i + 1];
                        i += 2;
                        valid = true;
                        match fld {
                            b"hoplimit" => { off = 7; len = 1; retain = 0xFF; allow_dec = true; }
                            b"nexthdr" => { off = 6; len = 1; retain = 0xFF; }
                            b"payload_len" => { off = 4; len = 2; retain = 0xFFFF; }
                            _ => { valid = false; }
                        }
                    } else {
                        i += 1;
                    }
                    let mut at_val = 0u32;
                    let mut offmask = 0u32;
                    let mut shift = 0u32;
                    if valid && i + 5 < tokens.len() && tokens[i] == b"at" {
                        at_val = tc_parse_u32_any(tokens[i + 1]).unwrap_or(0);
                        offmask = parse_hex_u32(tokens[i + 3]).unwrap_or(0);
                        shift = tc_parse_u32_any(tokens[i + 5]).unwrap_or(0);
                        i += 6;
                    }
                    if valid && i < tokens.len() {
                        let cmd_tok = tokens[i];
                        let o_mask = match len {
                            4 => 0xFFFF_FFFFu32,
                            2 => 0xFFFF,
                            _ => 0xFF,
                        };
                        let mut val_in = 0u32;
                        let mut mask_in = 0u32;
                        let mut mac_bytes = [0u8; 6];
                        let mut cmd_ex = 0u16; // TCA_PEDIT_KEY_EX_CMD_SET
                        match cmd_tok {
                            b"set" | b"add" if i + 1 < tokens.len() => {
                                if cmd_tok == b"add" {
                                    cmd_ex = 1; // TCA_PEDIT_KEY_EX_CMD_ADD
                                }
                                if is_mac {
                                    if let Some(m) = parse_mac_str(tokens[i + 1]) {
                                        mac_bytes = m;
                                    }
                                } else if is_ipv4 {
                                    if let Some(ip4) = parse_ipv4_str(tokens[i + 1]) {
                                        val_in = u32::from_be_bytes(ip4);
                                    }
                                } else {
                                    val_in = tc_parse_u32_any(tokens[i + 1]).unwrap_or(0);
                                }
                                i += 2;
                            }
                            b"decrement" => {
                                if allow_dec {
                                    cmd_ex = 1;
                                    val_in = retain;
                                }
                                i += 1;
                            }
                            b"invert" => {
                                val_in = o_mask;
                                mask_in = o_mask;
                                i += 1;
                            }
                            b"clear" => {
                                i += 1;
                            }
                            b"preserve" => {
                                retain = 0;
                                i += 1;
                            }
                            _ => { i += 1; }
                        }
                        if i + 1 < tokens.len() && tokens[i] == b"retain" {
                            if let Some(r) = tc_parse_u32_any(tokens[i + 1]) {
                                retain = r;
                            }
                            i += 2;
                        }
                        if is_mac {
                            if (off & 3) == 0 {
                                let w0 = u32::from_be_bytes([mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3]]);
                                let w1 = u16::from_be_bytes([mac_bytes[4], mac_bytes[5]]) as u32;
                                if let Some((k_off, k_val, k_mask)) = tc_pack_pedit_key(4, 0xFFFF_FFFF, off, w0, 0) {
                                    keys.push(PeditPackedKey { off: k_off, val: k_val, mask: k_mask, at: at_val, offmask, shift, htype, cmd: cmd_ex });
                                }
                                if let Some((k_off, k_val, k_mask)) = tc_pack_pedit_key(2, 0xFFFF, off + 4, w1, 0) {
                                    keys.push(PeditPackedKey { off: k_off, val: k_val, mask: k_mask, at: at_val, offmask, shift, htype, cmd: cmd_ex });
                                }
                            } else if (off & 1) == 0 {
                                let w0 = u16::from_be_bytes([mac_bytes[0], mac_bytes[1]]) as u32;
                                let w1 = u32::from_be_bytes([mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]]);
                                if let Some((k_off, k_val, k_mask)) = tc_pack_pedit_key(2, 0xFFFF, off, w0, 0) {
                                    keys.push(PeditPackedKey { off: k_off, val: k_val, mask: k_mask, at: at_val, offmask, shift, htype, cmd: cmd_ex });
                                }
                                if let Some((k_off, k_val, k_mask)) = tc_pack_pedit_key(4, 0xFFFF_FFFF, off + 2, w1, 0) {
                                    keys.push(PeditPackedKey { off: k_off, val: k_val, mask: k_mask, at: at_val, offmask, shift, htype, cmd: cmd_ex });
                                }
                            }
                        } else if let Some((k_off, k_val, k_mask)) = tc_pack_pedit_key(len, retain, off, val_in, mask_in) {
                            keys.push(PeditPackedKey {
                                off: k_off,
                                val: k_val,
                                mask: k_mask,
                                at: at_val,
                                offmask,
                                shift,
                                htype,
                                cmd: cmd_ex,
                            });
                        }
                    }
                }
                let mut parms = Vec::with_capacity(24 + keys.len() * 24);
                tc_push_gen_idx(&mut parms, index, ctrl);
                parms.push(keys.len() as u8);
                parms.push(0); // flags
                parms.push(0); // pad
                parms.push(0); // pad
                for k in &keys {
                    parms.extend_from_slice(&k.mask.to_be_bytes());
                    parms.extend_from_slice(&k.val.to_be_bytes());
                    parms.extend_from_slice(&k.off.to_ne_bytes());
                    parms.extend_from_slice(&k.at.to_ne_bytes());
                    parms.extend_from_slice(&k.offmask.to_ne_bytes());
                    parms.extend_from_slice(&k.shift.to_ne_bytes());
                }
                if extended {
                    b.push_attr(4, &parms); // TCA_PEDIT_PARMS_EX
                    let keys_ex = b.start_nested(5); // TCA_PEDIT_KEYS_EX
                    for k in &keys {
                        let key_ex = b.start_nested(6); // TCA_PEDIT_KEY_EX
                        b.push_attr_u16(1, k.htype);
                        b.push_attr_u16(2, k.cmd);
                        b.end_nested(key_ex);
                    }
                    b.end_nested(keys_ex);
                } else {
                    b.push_attr(2, &parms); // TCA_PEDIT_PARMS
                }
                b.end_nested(opts_nest);
            }
            other => {
                b.push_attr_str(1, other);
                while i < tokens.len() && tokens[i] != b"action" {
                    i += 1;
                }
            }
        }
        b.end_nested(slot_nest);
    }
    b.end_nested(act_nest);
}

fn tc_decode_actions_text(av: &[u8], out: &mut String) {
    for (slot, sv) in parse_nlattrs(av) {
        let mut akind: &[u8] = b"";
        let mut aopts: &[u8] = b"";
        for (at, adv) in parse_nlattrs(sv) {
            match at {
                1 => akind = attr_cstr(adv),
                2 => aopts = adv,
                _ => {}
            }
        }
        match akind {
            b"gact" => {
                let mut act = 0i32;
                for (gt, gv) in parse_nlattrs(aopts) {
                    if gt == 2 && gv.len() >= 12 {
                        act = i32::from_ne_bytes([gv[8], gv[9], gv[10], gv[11]]);
                    }
                }
                let _ = write!(out, "\n\taction order {slot}: gact action {}", tc_action_ctrl_name(act));
            }
            b"mpls" => {
                let mut act = 3i32;
                let mut m_act = 0i32;
                let mut proto: Option<u16> = None;
                let mut label: Option<u32> = None;
                let mut tc_v: Option<u8> = None;
                let mut ttl_v: Option<u8> = None;
                let mut bos_v: Option<u8> = None;
                for (mt, mv) in parse_nlattrs(aopts) {
                    match mt {
                        2 if mv.len() >= 24 => {
                            act = i32::from_ne_bytes([mv[8], mv[9], mv[10], mv[11]]);
                            m_act = i32::from_ne_bytes([mv[20], mv[21], mv[22], mv[23]]);
                        }
                        4 if mv.len() >= 2 => proto = Some(u16::from_be_bytes([mv[0], mv[1]])),
                        5 => label = attr_u32(mv),
                        6 => tc_v = attr_u8(mv),
                        7 => ttl_v = attr_u8(mv),
                        8 => bos_v = attr_u8(mv),
                        _ => {}
                    }
                }
                let mname = match m_act {
                    1 => "pop",
                    2 => "push",
                    3 => "modify",
                    4 => "dec_ttl",
                    5 => "mac_push",
                    _ => "unknown",
                };
                let _ = write!(out, "\n\taction order {slot}: mpls  {mname}");
                if let Some(p) = proto {
                    let _ = write!(out, " protocol {}", tc_format_eth_proto(p));
                }
                if let Some(l) = label {
                    let _ = write!(out, " label {l}");
                }
                if let Some(t) = tc_v {
                    let _ = write!(out, " tc {t}");
                }
                if let Some(bs) = bos_v {
                    let _ = write!(out, " bos {bs}");
                }
                if let Some(tl) = ttl_v {
                    let _ = write!(out, " ttl {tl}");
                }
                let _ = write!(out, " {}", tc_action_ctrl_name(act));
            }
            b"vlan" => {
                let mut act = 3i32;
                let mut v_act = 0i32;
                let mut vid: Option<u16> = None;
                let mut proto: Option<u16> = None;
                let mut prio: Option<u8> = None;
                let mut dst_mac: Option<Vec<u8>> = None;
                let mut src_mac: Option<Vec<u8>> = None;
                for (vt, vv) in parse_nlattrs(aopts) {
                    match vt {
                        2 if vv.len() >= 24 => {
                            act = i32::from_ne_bytes([vv[8], vv[9], vv[10], vv[11]]);
                            v_act = i32::from_ne_bytes([vv[20], vv[21], vv[22], vv[23]]);
                        }
                        3 => vid = attr_u16(vv),
                        4 if vv.len() >= 2 => proto = Some(u16::from_be_bytes([vv[0], vv[1]])),
                        6 => prio = attr_u8(vv),
                        7 if vv.len() >= 6 => dst_mac = Some(vv[..6].to_vec()),
                        8 if vv.len() >= 6 => src_mac = Some(vv[..6].to_vec()),
                        _ => {}
                    }
                }
                let vname = match v_act {
                    1 => "pop",
                    2 => "push",
                    3 => "modify",
                    4 => "pop_eth",
                    5 => "push_eth",
                    _ => "unknown",
                };
                let _ = write!(out, "\n\taction order {slot}: vlan  {vname}");
                if let Some(v) = vid {
                    let _ = write!(out, " id {v}");
                }
                if let Some(p) = proto {
                    let _ = write!(out, " protocol {}", tc_format_eth_proto(p));
                }
                if let Some(pr) = prio {
                    let _ = write!(out, " priority {pr}");
                }
                if let Some(ref dm) = dst_mac {
                    let _ = write!(out, " dst_mac {}", format_mac(dm));
                }
                if let Some(ref sm) = src_mac {
                    let _ = write!(out, " src_mac {}", format_mac(sm));
                }
                let _ = write!(out, " {}", tc_action_ctrl_name(act));
            }
            b"pedit" => {
                let mut parms_bytes: Option<&[u8]> = None;
                let mut keys_ex: Vec<(u16, u16)> = Vec::new();
                for (pt, pv) in parse_nlattrs(aopts) {
                    match pt {
                        2 | 4 if pv.len() >= 24 => parms_bytes = Some(pv),
                        5 => {
                            for (kt, kv) in parse_nlattrs(pv) {
                                if kt == 6 {
                                    let mut htype = 0u16;
                                    let mut cmd = 0u16;
                                    for (et, ev) in parse_nlattrs(kv) {
                                        match et {
                                            1 => htype = attr_u16(ev).unwrap_or(0),
                                            2 => cmd = attr_u16(ev).unwrap_or(0),
                                            _ => {}
                                        }
                                    }
                                    keys_ex.push((htype, cmd));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(pv) = parms_bytes {
                    let act = i32::from_ne_bytes([pv[8], pv[9], pv[10], pv[11]]);
                    let nkeys = pv[20] as usize;
                    let _ = write!(out, "\n\taction order {slot}: pedit action {} keys {nkeys}", tc_action_ctrl_name(act));
                    for kidx in 0..nkeys {
                        let base = 24 + kidx * 24;
                        if base + 24 > pv.len() { break; }
                        let mask = u32::from_be_bytes([pv[base], pv[base + 1], pv[base + 2], pv[base + 3]]);
                        let val = u32::from_be_bytes([pv[base + 4], pv[base + 5], pv[base + 6], pv[base + 7]]);
                        let off = u32::from_ne_bytes([pv[base + 8], pv[base + 9], pv[base + 10], pv[base + 11]]);
                        let (htype, cmd) = keys_ex.get(kidx).copied().unwrap_or((0, 0));
                        let cmd_s = if cmd != 0 { "add" } else { "val" };
                        if htype != 0 {
                            let hname = tc_pedit_htype_name(htype);
                            let _ = write!(out, "\n\t key #{kidx}  at {hname}{:+}: {cmd_s} {val:08x} mask {mask:08x}", off as i32);
                        } else {
                            let _ = write!(out, "\n\t key #{kidx}  at {off}: {cmd_s} {val:08x} mask {mask:08x}");
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn decode_tc_msgs(raw: &[u8]) -> Result<Vec<TcItem>, i32> {
    let msgs = parse_nlmsgs(raw)?;
    let mut out = Vec::new();
    for msg in msgs {
        let p = msg.payload;
        if p.len() < 20 {
            continue;
        }
        let mut item = TcItem {
            ifindex: i32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
            handle: u32::from_ne_bytes([p[8], p[9], p[10], p[11]]),
            parent: u32::from_ne_bytes([p[12], p[13], p[14], p[15]]),
            info: u32::from_ne_bytes([p[16], p[17], p[18], p[19]]),
            kind: Vec::new(),
            extra_text: String::new(),
            bytes: 0,
            packets: 0,
            drops: 0,
            overlimits: 0,
            requeues: 0,
            qlen: 0,
            backlog: 0,
            has_stats: false,
        };
        let mut opts_bytes: Option<&[u8]> = None;
        for (at, av) in parse_nlattrs(&p[20..]) {
            match at {
                1 => item.kind = attr_cstr(av).to_vec(),
                2 => opts_bytes = Some(av),
                3 if av.len() >= 32 => {
                    item.has_stats = true;
                    item.bytes = u64::from_ne_bytes(av[0..8].try_into().unwrap_or([0; 8]));
                    item.packets = u32::from_ne_bytes(av[8..12].try_into().unwrap_or([0; 4])) as u64;
                    item.drops = u32::from_ne_bytes(av[12..16].try_into().unwrap_or([0; 4]));
                    item.overlimits = u32::from_ne_bytes(av[16..20].try_into().unwrap_or([0; 4]));
                    item.qlen = u32::from_ne_bytes(av[24..28].try_into().unwrap_or([0; 4]));
                    item.backlog = u32::from_ne_bytes(av[28..32].try_into().unwrap_or([0; 4]));
                }
                7 => {
                    for (st, sv) in parse_nlattrs(av) {
                        if st == 1 && sv.len() >= 16 {
                            item.has_stats = true;
                            item.bytes = u64::from_ne_bytes(sv[0..8].try_into().unwrap_or([0; 8]));
                            item.packets = u64::from_ne_bytes(sv[8..16].try_into().unwrap_or([0; 8]));
                        } else if st == 3 && sv.len() >= 20 {
                            item.has_stats = true;
                            item.qlen = u32::from_ne_bytes(sv[0..4].try_into().unwrap_or([0; 4]));
                            item.backlog = u32::from_ne_bytes(sv[4..8].try_into().unwrap_or([0; 4]));
                            item.drops = u32::from_ne_bytes(sv[8..12].try_into().unwrap_or([0; 4]));
                            item.requeues = u32::from_ne_bytes(sv[12..16].try_into().unwrap_or([0; 4]));
                            item.overlimits = u32::from_ne_bytes(sv[16..20].try_into().unwrap_or([0; 4]));
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(ob) = opts_bytes {
            match item.kind.as_slice() {
                b"flower" => {
                    let mut act_av: Option<&[u8]> = None;
                    for (ft, fv) in parse_nlattrs(ob) {
                        match ft {
                            3 => act_av = Some(fv),
                            67 => if let Some(v) = attr_u8(fv) { let _ = write!(item.extra_text, "\n  mpls_ttl {v}"); },
                            68 => if let Some(v) = attr_u8(fv) { let _ = write!(item.extra_text, "\n  mpls_bos {v}"); },
                            69 => if let Some(v) = attr_u8(fv) { let _ = write!(item.extra_text, "\n  mpls_tc {v}"); },
                            70 => if let Some(v) = attr_u32(fv) { let _ = write!(item.extra_text, "\n  mpls_label {v}"); },
                            99 => {
                                item.extra_text.push_str("\n  mpls");
                                for (ot, ov) in parse_nlattrs(fv) {
                                    if ot == 1 {
                                        item.extra_text.push_str("\n    lse");
                                        for (lt, lv) in parse_nlattrs(ov) {
                                            match lt {
                                                1 => if let Some(v) = attr_u8(lv) { let _ = write!(item.extra_text, " depth {v}"); },
                                                5 => if let Some(v) = attr_u32(lv) { let _ = write!(item.extra_text, " label {v}"); },
                                                4 => if let Some(v) = attr_u8(lv) { let _ = write!(item.extra_text, " tc {v}"); },
                                                3 => if let Some(v) = attr_u8(lv) { let _ = write!(item.extra_text, " bos {v}"); },
                                                2 => if let Some(v) = attr_u8(lv) { let _ = write!(item.extra_text, " ttl {v}"); },
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(aav) = act_av {
                        tc_decode_actions_text(aav, &mut item.extra_text);
                    }
                }
                b"matchall" => {
                    for (mt, mv) in parse_nlattrs(ob) {
                        if mt == 2 {
                            tc_decode_actions_text(mv, &mut item.extra_text);
                        }
                    }
                }
                b"u32" => {
                    for (ut, uv) in parse_nlattrs(ob) {
                        if ut == 7 {
                            tc_decode_actions_text(uv, &mut item.extra_text);
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(item);
    }
    Ok(out)
}

fn run_tc_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"tc", args, sys) {
        return rc;
    }

    let mut json = false;
    let mut pretty = false;
    let mut stats = false;
    let mut details = false;
    let mut force = false;
    let mut oneline = false;
    let mut batch_file: Option<&[u8]> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            break;
        }
        match a {
            b"-V" | b"-Version" | b"--Version" => return try_catalog_help_version(b"tc", &[b"-V"], sys).unwrap_or(0),
            b"-h" | b"-help" | b"--help" => return try_catalog_help_version(b"tc", &[b"-h"], sys).unwrap_or(0),
            b"-j" | b"-json" | b"--json" => json = true,
            b"-p" | b"-pretty" | b"--pretty" => pretty = true,
            b"-s" | b"-stats" | b"-statistics" => stats = true,
            b"-d" | b"-details" => details = true,
            b"-o" | b"-oneline" => oneline = true,
            b"-force" | b"-forc" | b"-for" | b"-fo" | b"-f" | b"--force" => force = true,
            b"-N" | b"-Numeric" | b"-r" | b"-raw" | b"-i" | b"-iec" | b"-g" | b"-graph" | b"-t" | b"-timestamp" => {}
            x if matches_ipr_color(x) => {}
            b"-n" | b"-net" | b"-netns" if i + 1 < args.len() => {
                i += 1;
                if let Err(e) = switch_netns_by_name(sys, args[i]) {
                    let msg = format!("Cannot open network namespace \"{}\": {}\n", String::from_utf8_lossy(args[i]), strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    return 1;
                }
            }
            b"-b" | b"-ba" | b"-bat" | b"-batc" | b"-batch" | b"--batch" => {
                if i + 1 >= args.len() {
                    write_err(sys, b"Option \"-batch\" requires an argument.\n");
                    return 255;
                }
                i += 1;
                batch_file = Some(args[i]);
            }
            other => {
                let msg = format!("Option \"{}\" is unknown, try \"tc -help\".\n", String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 255;
            }
        }
        i += 1;
    }

    if let Some(bf) = batch_file {
        let data = match read_file_or_stdin(sys, bf) {
            Ok(d) => d,
            Err(e) => {
                let msg = format!("Cannot open file \"{}\": {}\n", String::from_utf8_lossy(bf), strerror_linux(e));
                write_err(sys, msg.as_bytes());
                return 1;
            }
        };
        let mut final_rc = 0;
        let bf_disp = String::from_utf8_lossy(bf);
        for (lineno, toks) in parse_batch_lines_with_lineno(&data) {
            let refs: Vec<&[u8]> = toks.iter().map(|v| v.as_slice()).collect();
            let rc = run_tc_cmd(&refs, sys);
            if rc != 0 {
                let msg = format!("Command failed {bf_disp}:{lineno}\n");
                write_err(sys, msg.as_bytes());
                final_rc = 1;
                if !force {
                    return 1;
                }
            }
        }
        return final_rc;
    }

    let obj = args.get(i).copied().unwrap_or(b"help");
    if obj == b"help" {
        return try_catalog_help_version(b"tc", &[b"--help"], sys).unwrap_or(0);
    }
    let rest = if i + 1 <= args.len() { &args[i + 1..] } else { &[] };
    let sub = rest.first().copied().unwrap_or(b"show");

    let norm_obj = match obj {
        b"qdisc" | b"qd" | b"q" => b"qdisc".as_slice(),
        b"class" | b"cl" | b"c" => b"class".as_slice(),
        b"filter" | b"filt" | b"f" => b"filter".as_slice(),
        b"action" | b"actions" | b"act" | b"a" => b"action".as_slice(),
        other => other,
    };

    match norm_obj {
        b"action" => {
            if matches!(sub, b"add" | b"replace" | b"change" | b"del" | b"delete") {
                let is_del = matches!(sub, b"del" | b"delete");
                let flags = if is_del {
                    NLM_F_REQUEST | NLM_F_ACK
                } else if sub == b"replace" {
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
                } else if sub == b"change" {
                    NLM_F_REQUEST | NLM_F_ACK
                } else {
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
                };
                let mut b = NlBuilder::new(if is_del { RTM_DELACTION } else { RTM_NEWACTION }, flags, 1);
                b.push_u8(AF_UNSPEC);
                b.push_u8(0);
                b.push_u16(0);
                tc_encode_actions(&mut b, 1 /* TCA_ACT_TAB */, &rest[1..]);
                return match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                    Ok(_) => 0,
                    Err(e) => {
                        let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                        write_err(sys, msg.as_bytes());
                        2
                    }
                };
            }
            let mut action_kind: Option<&[u8]> = None;
            let mut k = if matches!(sub, b"show" | b"list" | b"ls") { 1 } else { 0 };
            while k < rest.len() {
                if rest[k] == b"action" && k + 1 < rest.len() {
                    action_kind = Some(rest[k + 1]);
                    k += 2;
                } else {
                    if action_kind.is_none() && !rest[k].starts_with(b"-") {
                        action_kind = Some(rest[k]);
                    }
                    k += 1;
                }
            }
            let mut b = NlBuilder::new(RTM_GETACTION, NLM_F_REQUEST | NLM_F_DUMP, 1);
            b.push_u8(AF_UNSPEC);
            b.push_u8(0);
            b.push_u16(0);
            if let Some(ak) = action_kind {
                let tab = b.start_nested(1); // TCA_ACT_TAB
                let slot = b.start_nested(1);
                b.push_attr_str(1, ak); // TCA_ACT_KIND
                b.end_nested(slot);
                b.end_nested(tab);
            }
            let raw = match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(r) => r,
                Err(38) => Vec::new(),
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    return 2;
                }
            };
            let msgs = match parse_nlmsgs(&raw) {
                Ok(m) => m,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    return 2;
                }
            };
            let mut out = String::new();
            for msg in msgs {
                if msg.payload.len() < 4 {
                    continue;
                }
                for (at, av) in parse_nlattrs(&msg.payload[4..]) {
                    if at == 1 {
                        let mut act_txt = String::new();
                        tc_decode_actions_text(av, &mut act_txt);
                        if !act_txt.is_empty() {
                            out.push_str(act_txt.trim_start_matches('\n'));
                            out.push('\n');
                        }
                    }
                }
            }
            write_out(sys, out.as_bytes());
            0
        }
        b"qdisc" | b"class" | b"filter" => {
            let is_qdisc = norm_obj == b"qdisc";
            let is_filter = norm_obj == b"filter";
            if matches!(sub, b"add" | b"replace" | b"change" | b"del" | b"delete") {
                let is_del = matches!(sub, b"del" | b"delete");
                let mut dev: Option<&[u8]> = None;
                let mut parent = 0u32;
                let mut handle = 0u32;
                let mut prio: u16 = 0;
                let mut proto: u16 = 0x0003; // ETH_P_ALL
                let mut kind: Option<&[u8]> = None;
                let mut kind_args: &[&[u8]] = &[];
                let mut k = 1;
                while k < rest.len() {
                    match rest[k] {
                        b"dev" if k + 1 < rest.len() => { dev = Some(rest[k + 1]); k += 2; }
                        b"root" => { parent = 0xFFFF_FFFF; k += 1; }
                        b"ingress" => {
                            if is_qdisc {
                                parent = 0xFFFF_FFF1;
                                if handle == 0 {
                                    handle = 0xFFFF_0000;
                                }
                                if kind.is_none() {
                                    kind = Some(b"ingress");
                                }
                            } else {
                                parent = 0xFFFF_FFF2;
                            }
                            k += 1;
                        }
                        b"egress" => {
                            parent = 0xFFFF_FFF3;
                            k += 1;
                        }
                        b"clsact" => {
                            parent = 0xFFFF_FFF1;
                            if is_qdisc {
                                if handle == 0 {
                                    handle = 0xFFFF_0000;
                                }
                                if kind.is_none() {
                                    kind = Some(b"clsact");
                                }
                            }
                            k += 1;
                        }
                        b"parent" if k + 1 < rest.len() => {
                            parent = parse_tc_handle(rest[k + 1]).unwrap_or(0);
                            k += 2;
                        }
                        b"handle" if k + 1 < rest.len() => {
                            handle = parse_tc_handle(rest[k + 1]).unwrap_or(0);
                            k += 2;
                        }
                        b"pref" | b"prio" | b"priority" if k + 1 < rest.len() => {
                            prio = tc_parse_u32_any(rest[k + 1]).unwrap_or(0) as u16;
                            k += 2;
                        }
                        b"protocol" | b"proto" if k + 1 < rest.len() => {
                            if let Some(p) = tc_parse_eth_proto(rest[k + 1]) {
                                proto = p;
                            }
                            k += 2;
                        }
                        other => {
                            if kind.is_none() && !other.starts_with(b"-") {
                                kind = Some(other);
                                kind_args = &rest[k + 1..];
                                break;
                            }
                            k += 1;
                        }
                    }
                }
                let ifindex = dev.and_then(|d| ifname_to_index(sys, d)).unwrap_or(0);
                let base_type = match norm_obj {
                    b"qdisc" => if is_del { RTM_DELQDISC } else { RTM_NEWQDISC },
                    b"class" => if is_del { RTM_DELTCLASS } else { RTM_NEWTCLASS },
                    b"filter" => if is_del { RTM_DELFILTER } else { RTM_NEWFILTER },
                    _ => if is_del { RTM_DELACTION } else { RTM_NEWACTION },
                };
                let flags = if is_del {
                    NLM_F_REQUEST | NLM_F_ACK
                } else if sub == b"replace" {
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
                } else if sub == b"change" {
                    NLM_F_REQUEST | NLM_F_ACK
                } else {
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
                };
                let tcm_info = if is_filter {
                    let proto_be = u16::from_ne_bytes(proto.to_be_bytes()) as u32;
                    ((prio as u32) << 16) | proto_be
                } else {
                    0
                };
                let mut b = NlBuilder::new(base_type, flags, 1);
                b.push_u8(AF_UNSPEC);
                b.push_u8(0);
                b.push_u16(0);
                b.push_i32(ifindex);
                b.push_u32(handle);
                b.push_u32(parent);
                b.push_u32(tcm_info);
                if let Some(kd) = kind {
                    b.push_attr_str(1, kd);
                    if is_filter && !is_del {
                        match kd {
                            b"matchall" => {
                                let opts_nest = b.start_nested(2); // TCA_OPTIONS
                                if let Some(act_pos) = kind_args.iter().position(|&t| t == b"action") {
                                    tc_encode_actions(&mut b, 2 /* TCA_MATCHALL_ACT */, &kind_args[act_pos..]);
                                }
                                b.end_nested(opts_nest);
                            }
                            b"u32" => {
                                let opts_nest = b.start_nested(2); // TCA_OPTIONS
                                let act_pos = kind_args.iter().position(|&t| t == b"action");
                                let match_end = act_pos.unwrap_or(kind_args.len());
                                let match_args = &kind_args[..match_end];
                                let mut sel = Vec::with_capacity(32);
                                sel.push(1); // TC_U32_TERMINAL
                                sel.push(0); // offshift
                                sel.push(1); // nkeys
                                sel.push(0); // pad / align
                                sel.extend_from_slice(&[0u8; 12]); // offmask, off, offoff, hoff, hmask
                                let mut key_val = 0u32;
                                let mut key_mask = 0u32;
                                if let Some(mp) = match_args.iter().position(|&t| t == b"u32") {
                                    if mp + 2 < match_args.len() {
                                        key_val = tc_parse_u32_any(match_args[mp + 1]).unwrap_or(0);
                                        key_mask = tc_parse_u32_any(match_args[mp + 2]).unwrap_or(0);
                                    }
                                }
                                sel.extend_from_slice(&key_mask.to_be_bytes());
                                sel.extend_from_slice(&key_val.to_be_bytes());
                                sel.extend_from_slice(&0i32.to_ne_bytes());
                                sel.extend_from_slice(&0i32.to_ne_bytes());
                                b.push_attr(5 /* TCA_U32_SEL */, &sel);
                                if let Some(ap) = act_pos {
                                    tc_encode_actions(&mut b, 7 /* TCA_U32_ACT */, &kind_args[ap..]);
                                }
                                b.end_nested(opts_nest);
                            }
                            b"flower" => {
                                let opts_nest = b.start_nested(2); // TCA_OPTIONS
                                if proto != 0x0003 {
                                    b.push_attr(8 /* TCA_FLOWER_KEY_ETH_TYPE */, &proto.to_be_bytes());
                                }
                                let act_pos = kind_args.iter().position(|&t| t == b"action");
                                let fl_end = act_pos.unwrap_or(kind_args.len());
                                let fl = &kind_args[..fl_end];
                                let mut mpls_opts_lse: Vec<(u8, Option<u32>, Option<u8>, Option<u8>, Option<u8>)> = Vec::new();
                                let mut j = 0usize;
                                while j < fl.len() {
                                    match fl[j] {
                                        b"mpls_ttl" if j + 1 < fl.len() => {
                                            if let Some(v) = tc_parse_u32_any(fl[j + 1]) {
                                                b.push_attr_u8(67, v as u8);
                                            }
                                            j += 2;
                                        }
                                        b"mpls_bos" if j + 1 < fl.len() => {
                                            if let Some(v) = tc_parse_u32_any(fl[j + 1]) {
                                                b.push_attr_u8(68, v as u8);
                                            }
                                            j += 2;
                                        }
                                        b"mpls_tc" if j + 1 < fl.len() => {
                                            if let Some(v) = tc_parse_u32_any(fl[j + 1]) {
                                                b.push_attr_u8(69, v as u8);
                                            }
                                            j += 2;
                                        }
                                        b"mpls_label" if j + 1 < fl.len() => {
                                            if let Some(v) = tc_parse_u32_any(fl[j + 1]) {
                                                b.push_attr_u32(70, v);
                                            }
                                            j += 2;
                                        }
                                        b"lse" => {
                                            j += 1;
                                            let mut depth = 0u8;
                                            let mut lbl = None;
                                            let mut tc_v = None;
                                            let mut bos_v = None;
                                            let mut ttl_v = None;
                                            while j < fl.len() && fl[j] != b"lse" {
                                                match fl[j] {
                                                    b"depth" if j + 1 < fl.len() => {
                                                        depth = tc_parse_u32_any(fl[j + 1]).unwrap_or(0) as u8;
                                                        j += 2;
                                                    }
                                                    b"label" if j + 1 < fl.len() => {
                                                        lbl = tc_parse_u32_any(fl[j + 1]);
                                                        j += 2;
                                                    }
                                                    b"tc" if j + 1 < fl.len() => {
                                                        tc_v = tc_parse_u32_any(fl[j + 1]).map(|v| v as u8);
                                                        j += 2;
                                                    }
                                                    b"bos" if j + 1 < fl.len() => {
                                                        bos_v = tc_parse_u32_any(fl[j + 1]).map(|v| v as u8);
                                                        j += 2;
                                                    }
                                                    b"ttl" if j + 1 < fl.len() => {
                                                        ttl_v = tc_parse_u32_any(fl[j + 1]).map(|v| v as u8);
                                                        j += 2;
                                                    }
                                                    _ => j += 1,
                                                }
                                            }
                                            if depth > 0 {
                                                mpls_opts_lse.push((depth, lbl, tc_v, bos_v, ttl_v));
                                            }
                                        }
                                        _ => j += 1,
                                    }
                                }
                                if !mpls_opts_lse.is_empty() {
                                    let mo = b.start_nested(99 /* TCA_FLOWER_KEY_MPLS_OPTS */);
                                    for (depth, lbl, tc_v, bos_v, ttl_v) in mpls_opts_lse {
                                        let lse = b.start_nested(1 /* TCA_FLOWER_KEY_MPLS_OPTS_LSE */);
                                        b.push_attr_u8(1, depth);
                                        if let Some(tl) = ttl_v { b.push_attr_u8(2, tl); }
                                        if let Some(bs) = bos_v { b.push_attr_u8(3, bs); }
                                        if let Some(t) = tc_v { b.push_attr_u8(4, t); }
                                        if let Some(l) = lbl { b.push_attr_u32(5, l); }
                                        b.end_nested(lse);
                                    }
                                    b.end_nested(mo);
                                }
                                if let Some(ap) = act_pos {
                                    tc_encode_actions(&mut b, 3 /* TCA_FLOWER_ACT */, &kind_args[ap..]);
                                }
                                b.end_nested(opts_nest);
                            }
                            _ => {}
                        }
                    }
                }
                return match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                    Ok(_) => 0,
                    Err(e) => {
                        let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                        write_err(sys, msg.as_bytes());
                        2
                    }
                };
            }

            let mut dev_filter: Option<&[u8]> = None;
            let mut show_parent = 0u32;
            let mut k = if matches!(sub, b"show" | b"list" | b"ls") { 1 } else { 0 };
            while k < rest.len() {
                if rest[k] == b"dev" && k + 1 < rest.len() {
                    dev_filter = Some(rest[k + 1]);
                    k += 2;
                } else if rest[k] == b"parent" && k + 1 < rest.len() {
                    show_parent = parse_tc_handle(rest[k + 1]).unwrap_or(0);
                    k += 2;
                } else if rest[k] == b"ingress" {
                    show_parent = 0xFFFF_FFF2;
                    k += 1;
                } else if rest[k] == b"egress" {
                    show_parent = 0xFFFF_FFF3;
                    k += 1;
                } else if rest[k] == b"root" {
                    show_parent = 0xFFFF_FFFF;
                    k += 1;
                } else {
                    k += 1;
                }
            }
            let msg_type = match norm_obj {
                b"qdisc" => RTM_GETQDISC,
                b"class" => RTM_GETTCLASS,
                b"filter" => RTM_GETFILTER,
                _ => RTM_GETACTION,
            };
            let mut b = NlBuilder::new(msg_type, NLM_F_REQUEST | NLM_F_DUMP, 1);
            b.push_u8(AF_UNSPEC);
            b.push_u8(0);
            b.push_u16(0);
            b.push_i32(dev_filter.and_then(|d| ifname_to_index(sys, d)).unwrap_or(0));
            b.push_u32(0);
            b.push_u32(show_parent);
            b.push_u32(0);

            let raw = match nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
                Ok(r) => r,
                Err(38) => Vec::new(),
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    return 2;
                }
            };
            let mut items = match decode_tc_msgs(&raw) {
                Ok(it) => it,
                Err(e) => {
                    let msg = format!("RTNETLINK answers: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    return 2;
                }
            };
            if let Some(df) = dev_filter {
                if let Some(tidx) = ifname_to_index(sys, df) {
                    items.retain(|it| it.ifindex == tidx);
                }
            }
            let label = match norm_obj {
                b"qdisc" => "qdisc",
                b"class" => "class",
                b"filter" => "filter",
                _ => "action",
            };
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_array();
                for it in &items {
                    j.start_object();
                    j.kv_bytes("kind", &it.kind);
                    j.kv_str("handle", &format_tc_handle(it.handle));
                    if let Some(dn) = ifindex_to_name(sys, it.ifindex) {
                        j.kv_bytes("dev", &dn);
                    }
                    if it.parent == 0xFFFF_FFFF {
                        j.kv_bool("root", true);
                    } else {
                        j.kv_str("parent", &format_tc_handle(it.parent));
                    }
                    if stats && it.has_stats {
                        j.kv_u64("bytes", it.bytes);
                        j.kv_u64("packets", it.packets);
                        j.kv_u64("drops", it.drops as u64);
                        j.kv_u64("overlimits", it.overlimits as u64);
                        j.kv_u64("requeues", it.requeues as u64);
                        j.kv_u64("qlen", it.qlen as u64);
                        j.kv_u64("backlog", it.backlog as u64);
                    }
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                let _ = (details, oneline);
                for it in &items {
                    let kd = String::from_utf8_lossy(&it.kind);
                    let h = format_tc_handle(it.handle);
                    let dn = ifindex_to_name(sys, it.ifindex).unwrap_or_default();
                    let _ = write!(out, "{label}");
                    if !dn.is_empty() && is_filter {
                        let _ = write!(out, " dev {}", String::from_utf8_lossy(&dn));
                    }
                    if is_filter {
                        if it.parent == 0xFFFF_FFF1 || it.parent == 0xFFFF_FFF2 {
                            out.push_str(" ingress");
                        } else if it.parent == 0xFFFF_FFF3 {
                            out.push_str(" egress");
                        } else if it.parent != 0 {
                            let _ = write!(out, " parent {}", format_tc_handle(it.parent));
                        }
                        let proto_be = (it.info & 0xFFFF) as u16;
                        let proto_host = u16::from_be_bytes(proto_be.to_ne_bytes());
                        let prio = it.info >> 16;
                        if proto_host != 0 {
                            let _ = write!(out, " protocol {}", tc_format_eth_proto(proto_host));
                        }
                        if prio != 0 {
                            let _ = write!(out, " pref {prio}");
                        }
                        let _ = write!(out, " {kd}");
                    } else {
                        let _ = write!(out, " {kd} {h}");
                        if !dn.is_empty() {
                            let _ = write!(out, " dev {}", String::from_utf8_lossy(&dn));
                        }
                        if it.parent == 0xFFFF_FFFF {
                            out.push_str(" root");
                        } else if it.parent != 0 {
                            let _ = write!(out, " parent {}", format_tc_handle(it.parent));
                        }
                    }
                    if !it.extra_text.is_empty() {
                        out.push_str(&it.extra_text);
                    }
                    if stats && it.has_stats {
                        let sep = if oneline { " " } else { "\n " };
                        let _ = write!(
                            out,
                            "{sep}Sent {} bytes {} pkt (dropped {}, overlimits {} requeues {}){sep}backlog {}b {}p requeues {}",
                            it.bytes, it.packets, it.drops, it.overlimits, it.requeues, it.backlog, it.qlen, it.requeues
                        );
                    }
                    out.push('\n');
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"monitor" => run_rtmon_cmd(rest, sys),
        _ => {
            let msg = format!("Object \"{}\" is unknown, try \"tc help\".\n", String::from_utf8_lossy(obj));
            write_err(sys, msg.as_bytes());
            255
        }
    }
}

// ============================================================================
// Section 6: `ifstat`, `nstat`, `rtacct`, `lnstat`, `ctstat`, `rtstat`
// ============================================================================

#[derive(Clone, Default)]
struct IfstatRow {
    name: Vec<u8>,
    rx_bytes: u64,
    rx_packets: u64,
    rx_errs: u64,
    rx_drop: u64,
    tx_bytes: u64,
    tx_packets: u64,
    tx_errs: u64,
    tx_drop: u64,
}

fn parse_proc_net_dev(data: &[u8]) -> Vec<IfstatRow> {
    let mut rows = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = trim_ascii(&line[..colon]);
        if name.is_empty() {
            continue;
        }
        let cols = split_ws(&line[colon + 1..]);
        if cols.len() < 16 {
            continue;
        }
        rows.push(IfstatRow {
            name: name.to_vec(),
            rx_bytes: parse_u64_ascii(cols[0]).unwrap_or(0),
            rx_packets: parse_u64_ascii(cols[1]).unwrap_or(0),
            rx_errs: parse_u64_ascii(cols[2]).unwrap_or(0),
            rx_drop: parse_u64_ascii(cols[3]).unwrap_or(0),
            tx_bytes: parse_u64_ascii(cols[8]).unwrap_or(0),
            tx_packets: parse_u64_ascii(cols[9]).unwrap_or(0),
            tx_errs: parse_u64_ascii(cols[10]).unwrap_or(0),
            tx_drop: parse_u64_ascii(cols[11]).unwrap_or(0),
        });
    }
    rows
}

fn write_atomic_history(sys: &mut dyn Sys, path: &[u8], data: &[u8]) {
    if let Ok(fd) = sys.open_write_target(path, false) {
        let _ = sys.write_fd(fd, data);
        let _ = sys.close_fd(fd);
    }
}

fn format_ifstat_history(rows: &[IfstatRow]) -> Vec<u8> {
    let mut s = String::from("#kernel\n");
    for r in rows {
        let _ = writeln!(
            s,
            "{}: {} {} {} {} 0 0 0 0 {} {} {} {} 0 0 0 0",
            String::from_utf8_lossy(&r.name),
            r.rx_bytes,
            r.rx_packets,
            r.rx_errs,
            r.rx_drop,
            r.tx_bytes,
            r.tx_packets,
            r.tx_errs,
            r.tx_drop
        );
    }
    s.into_bytes()
}

fn run_ifstat_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"ifstat", args, sys) {
        return rc;
    }

    let mut ignore_hist = false;
    let mut show_errors = false;
    let mut no_output = false;
    let mut reset = false;
    let mut no_update = false;
    let mut show_zeros = false;
    let mut json = false;
    let mut pretty = false;
    let mut iface_filters: Vec<&[u8]> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            iface_filters.extend_from_slice(&args[i..]);
            break;
        }
        match a {
            b"-h" | b"--help" => return try_catalog_help_version(b"ifstat", &[b"--help"], sys).unwrap_or(0),
            b"-V" | b"-v" | b"--version" => return try_catalog_help_version(b"ifstat", &[b"-V"], sys).unwrap_or(0),
            b"-a" | b"--ignore" => ignore_hist = true,
            b"-e" | b"--errors" => show_errors = true,
            b"-n" | b"--nooutput" => no_output = true,
            b"-r" | b"--reset" => reset = true,
            b"-s" | b"--noupdate" => no_update = true,
            b"-z" | b"--zeros" => show_zeros = true,
            b"-j" | b"--json" => json = true,
            b"-p" | b"--pretty" => pretty = true,
            b"-d" | b"--scan" | b"-t" | b"--interval" | b"-x" | b"--extended" => {
                if i + 1 < args.len() { i += 1; }
            }
            _ => {
                if let Some(shorts) = a.strip_prefix(b"-") {
                    if !shorts.starts_with(b"-") {
                        for &ch in shorts {
                            match ch {
                                b'a' => ignore_hist = true,
                                b'e' => show_errors = true,
                                b'n' => no_output = true,
                                b'r' => reset = true,
                                b's' => no_update = true,
                                b'z' => show_zeros = true,
                                b'j' => json = true,
                                b'p' => pretty = true,
                                b'h' => return try_catalog_help_version(b"ifstat", &[b"-h"], sys).unwrap_or(0),
                                b'V' | b'v' => return try_catalog_help_version(b"ifstat", &[b"-V"], sys).unwrap_or(0),
                                _ => {
                                    let msg = format!("ifstat: invalid option -- '{}'\n", ch as char);
                                    write_err(sys, msg.as_bytes());
                                    return 255;
                                }
                            }
                        }
                        i += 1;
                        continue;
                    }
                }
                let msg = format!("ifstat: unrecognized option '{}'\n", String::from_utf8_lossy(a));
                write_err(sys, msg.as_bytes());
                return 255;
            }
        }
        i += 1;
    }

    let raw = match sys.read_file(b"/proc/net/dev") {
        Ok(d) => d,
        Err(e) => {
            let msg = format!("Cannot open /proc/net/dev: {}\n", strerror_linux(e));
            write_err(sys, msg.as_bytes());
            return 1;
        }
    };
    let cur_rows = parse_proc_net_dev(&raw);
    let hist_path = sys
        .env_var(b"IFSTAT_HISTORY")
        .unwrap_or_else(|| format!("/tmp/.ifstat.u{}", sys.getuid()).into_bytes());

    let prev_rows = if !ignore_hist && !reset {
        sys.read_file(&hist_path).map(|d| parse_proc_net_dev(&d)).unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut deltas = Vec::new();
    for cur in &cur_rows {
        if !iface_filters.is_empty() && !iface_filters.iter().any(|f| *f == cur.name.as_slice()) {
            continue;
        }
        let prev = prev_rows.iter().find(|p| p.name == cur.name);
        let row = if let Some(p) = prev {
            IfstatRow {
                name: cur.name.clone(),
                rx_bytes: cur.rx_bytes.saturating_sub(p.rx_bytes),
                rx_packets: cur.rx_packets.saturating_sub(p.rx_packets),
                rx_errs: cur.rx_errs.saturating_sub(p.rx_errs),
                rx_drop: cur.rx_drop.saturating_sub(p.rx_drop),
                tx_bytes: cur.tx_bytes.saturating_sub(p.tx_bytes),
                tx_packets: cur.tx_packets.saturating_sub(p.tx_packets),
                tx_errs: cur.tx_errs.saturating_sub(p.tx_errs),
                tx_drop: cur.tx_drop.saturating_sub(p.tx_drop),
            }
        } else {
            cur.clone()
        };
        let nonzero = row.rx_packets != 0 || row.tx_packets != 0 || row.rx_bytes != 0 || row.tx_bytes != 0;
        if show_zeros || nonzero {
            deltas.push(row);
        }
    }

    if !no_update {
        let hist_bytes = format_ifstat_history(&cur_rows);
        write_atomic_history(sys, &hist_path, &hist_bytes);
    }

    if no_output {
        return 0;
    }

    if json {
        let mut j = JsonOut::new(pretty);
        j.start_object();
        j.key("kernel");
        j.start_object();
        for r in &deltas {
            let n = String::from_utf8_lossy(&r.name);
            j.key(&n);
            j.start_object();
            j.kv_u64("rx_packets", r.rx_packets);
            j.kv_u64("tx_packets", r.tx_packets);
            j.kv_u64("rx_bytes", r.rx_bytes);
            j.kv_u64("tx_bytes", r.tx_bytes);
            if show_errors {
                j.kv_u64("rx_errors", r.rx_errs);
                j.kv_u64("tx_errors", r.tx_errs);
                j.kv_u64("rx_dropped", r.rx_drop);
                j.kv_u64("tx_dropped", r.tx_drop);
            }
            j.end_object();
            j.after_obj_val();
        }
        j.end_object();
        j.after_obj_val();
        j.end_object();
        write_out(sys, j.finish().as_bytes());
    } else {
        let mut out = String::from("#kernel\nInterface        RX Pkts/Rate    TX Pkts/Rate    RX Data/Rate    TX Data/Rate\n                 RX Errs/Drop    TX Errs/Drop    RX Over/Frg     TX Coll/Carr\n");
        for r in &deltas {
            let n = String::from_utf8_lossy(&r.name);
            let _ = writeln!(
                out,
                "{n:<16} {:<15} {:<15} {:<15} {}",
                r.rx_packets, r.tx_packets, r.rx_bytes, r.tx_bytes
            );
            if show_errors {
                let _ = writeln!(
                    out,
                    "                 {}/{:<13} {}/{:<13} 0/0             0/0",
                    r.rx_errs, r.rx_drop, r.tx_errs, r.tx_drop
                );
            }
        }
        write_out(sys, out.as_bytes());
    }
    0
}

fn parse_nstat_paired_file(data: &[u8], out: &mut Vec<(Vec<u8>, u64)>) {
    let lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    let mut idx = 0;
    while idx + 1 < lines.len() {
        let hdr = split_ws(lines[idx]);
        let vals = split_ws(lines[idx + 1]);
        if hdr.len() >= 2 && vals.len() == hdr.len() && hdr[0] == vals[0] {
            let pfx = hdr[0].strip_suffix(b":").unwrap_or(hdr[0]);
            for k in 1..hdr.len() {
                if let Some(v) = parse_u64_ascii(vals[k]) {
                    let mut name = pfx.to_vec();
                    name.extend_from_slice(hdr[k]);
                    out.push((name, v));
                }
            }
            idx += 2;
        } else {
            idx += 1;
        }
    }
}

fn parse_nstat_snmp6(data: &[u8], out: &mut Vec<(Vec<u8>, u64)>) {
    for line in data.split(|&b| b == b'\n') {
        let cols = split_ws(line);
        if cols.len() == 2 {
            if let Some(v) = parse_u64_ascii(cols[1]) {
                out.push((cols[0].to_vec(), v));
            }
        }
    }
}

fn load_nstat_counters(sys: &dyn Sys, is_rtacct: bool) -> Vec<(Vec<u8>, u64)> {
    let mut out = Vec::new();
    if is_rtacct {
        if let Ok(d) = sys.read_file(b"/proc/net/rt_acct") {
            for line in d.split(|&b| b == b'\n') {
                let cols = split_ws(line);
                if cols.len() >= 5 {
                    if let Some(v) = parse_u64_ascii(cols[1]) {
                        out.push((cols[0].to_vec(), v));
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    if let Ok(d) = sys.read_file(b"/proc/net/netstat") {
        parse_nstat_paired_file(&d, &mut out);
    }
    if let Ok(d) = sys.read_file(b"/proc/net/snmp") {
        parse_nstat_paired_file(&d, &mut out);
    }
    if let Ok(d) = sys.read_file(b"/proc/net/snmp6") {
        parse_nstat_snmp6(&d, &mut out);
    }
    out
}

fn format_nstat_history(counters: &[(Vec<u8>, u64)]) -> Vec<u8> {
    let mut s = String::from("#kernel\n");
    for (k, v) in counters {
        let _ = writeln!(s, "{} {}", String::from_utf8_lossy(k), v);
    }
    s.into_bytes()
}

fn parse_nstat_history(data: &[u8]) -> BTreeMap<Vec<u8>, u64> {
    let mut map = BTreeMap::new();
    for line in data.split(|&b| b == b'\n') {
        if line.starts_with(b"#") {
            continue;
        }
        let cols = split_ws(line);
        if cols.len() >= 2 {
            if let Some(v) = parse_u64_ascii(cols[1]) {
                map.insert(cols[0].to_vec(), v);
            }
        }
    }
    map
}

fn run_nstat_cmd(canon: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(canon, args, sys) {
        return rc;
    }
    let is_rtacct = canon == b"rtacct";
    let mut ignore_hist = false;
    let mut show_zeros = false;
    let mut reset = false;
    let mut no_output = false;
    let mut no_update = false;
    let mut json = false;
    let mut pretty = false;
    let mut patterns: Vec<&[u8]> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            patterns.extend_from_slice(&args[i..]);
            break;
        }
        match a {
            b"-h" | b"--help" => return try_catalog_help_version(canon, &[b"--help"], sys).unwrap_or(0),
            b"-V" | b"-v" | b"--version" => return try_catalog_help_version(canon, &[b"-V"], sys).unwrap_or(0),
            b"-a" | b"--ignore" => ignore_hist = true,
            b"-z" | b"--zeros" => show_zeros = true,
            b"-r" | b"--reset" => reset = true,
            b"-n" | b"--nooutput" => no_output = true,
            b"-s" | b"--noupdate" => no_update = true,
            b"-j" | b"--json" => json = true,
            b"-p" | b"--pretty" => pretty = true,
            b"-d" | b"--scan" | b"-t" | b"--interval" | b"-M" => {
                if i + 1 < args.len() { i += 1; }
            }
            _ => {
                if let Some(shorts) = a.strip_prefix(b"-") {
                    if !shorts.starts_with(b"-") {
                        for &ch in shorts {
                            match ch {
                                b'a' => ignore_hist = true,
                                b'z' => show_zeros = true,
                                b'r' => reset = true,
                                b'n' => no_output = true,
                                b's' => no_update = true,
                                b'j' => json = true,
                                b'p' => pretty = true,
                                b'h' => return try_catalog_help_version(canon, &[b"-h"], sys).unwrap_or(0),
                                b'V' | b'v' => return try_catalog_help_version(canon, &[b"-V"], sys).unwrap_or(0),
                                _ => {
                                    let msg = format!("{}: invalid option -- '{}'\n", String::from_utf8_lossy(canon), ch as char);
                                    write_err(sys, msg.as_bytes());
                                    return 255;
                                }
                            }
                        }
                        i += 1;
                        continue;
                    }
                }
                let msg = format!("{}: unrecognized option '{}'\n", String::from_utf8_lossy(canon), String::from_utf8_lossy(a));
                write_err(sys, msg.as_bytes());
                return 255;
            }
        }
        i += 1;
    }

    let cur = load_nstat_counters(sys, is_rtacct);
    let env_key = if is_rtacct { b"RTACCT_HISTORY".as_slice() } else { b"NSTAT_HISTORY".as_slice() };
    let default_hist = if is_rtacct {
        format!("/tmp/.rtacct.u{}", sys.getuid()).into_bytes()
    } else {
        format!("/tmp/.nstat.u{}", sys.getuid()).into_bytes()
    };
    let hist_path = sys.env_var(env_key).unwrap_or(default_hist);
    let prev = if !ignore_hist && !reset {
        sys.read_file(&hist_path).map(|d| parse_nstat_history(&d)).unwrap_or_default()
    } else {
        BTreeMap::new()
    };

    let mut shown = Vec::new();
    for (k, v) in &cur {
        if !patterns.is_empty() && !patterns.iter().any(|p| fnmatch_noflags(p, k) || k.windows(p.len()).any(|w| w == *p)) {
            continue;
        }
        let delta = if let Some(&pv) = prev.get(k) {
            v.saturating_sub(pv)
        } else {
            *v
        };
        if show_zeros || delta != 0 {
            shown.push((k.clone(), delta));
        }
    }

    if !no_update {
        let hist_bytes = format_nstat_history(&cur);
        write_atomic_history(sys, &hist_path, &hist_bytes);
    }

    if no_output {
        return 0;
    }

    if json {
        let mut j = JsonOut::new(pretty);
        j.start_object();
        j.key("kernel");
        j.start_object();
        for (k, v) in &shown {
            let ks = String::from_utf8_lossy(k);
            j.kv_u64(&ks, *v);
        }
        j.end_object();
        j.after_obj_val();
        j.end_object();
        write_out(sys, j.finish().as_bytes());
    } else {
        let mut out = String::from("#kernel\n");
        for (k, v) in &shown {
            let _ = writeln!(out, "{:<32}{:<16}0.0", String::from_utf8_lossy(k), v);
        }
        write_out(sys, out.as_bytes());
    }
    0
}

struct LnstatTable {
    file: Vec<u8>,
    keys: Vec<Vec<u8>>,
    vals: Vec<u64>,
}

fn parse_proc_net_stat_file(file_name: &[u8], data: &[u8]) -> Option<LnstatTable> {
    let mut lines = data.split(|&b| b == b'\n').filter(|l| !trim_ascii(l).is_empty());
    let hdr_line = lines.next()?;
    let keys: Vec<Vec<u8>> = split_ws(hdr_line).into_iter().map(|s| s.to_vec()).collect();
    if keys.is_empty() {
        return None;
    }
    let mut vals = vec![0u64; keys.len()];
    let mut row_idx = 0usize;
    for row in lines {
        let cols = split_ws(row);
        for (k, col) in cols.iter().enumerate() {
            if k >= vals.len() {
                break;
            }
            if let Some(v) = parse_hex_u64(col) {
                if keys[k] == b"entries" {
                    if row_idx == 0 {
                        vals[k] = v;
                    }
                } else {
                    vals[k] = vals[k].saturating_add(v);
                }
            }
        }
        row_idx += 1;
    }
    Some(LnstatTable {
        file: file_name.to_vec(),
        keys,
        vals,
    })
}

fn run_lnstat_cmd(canon: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(canon, args, sys) {
        return rc;
    }

    let mut dump_mode = false;
    let mut count = 1usize;
    let mut interval = 0u64;
    let mut files: Vec<&[u8]> = Vec::new();
    let mut key_filters: Vec<&[u8]> = Vec::new();
    let mut widths: Vec<usize> = Vec::new();
    let mut subject = 1usize;
    let mut json = false;
    let mut pretty = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-h" | b"--help" => return try_catalog_help_version(canon, &[b"--help"], sys).unwrap_or(0),
            b"-V" | b"--version" => return try_catalog_help_version(canon, &[b"-V"], sys).unwrap_or(0),
            b"-d" | b"--dump" => dump_mode = true,
            b"-j" | b"--json" => json = true,
            b"-p" | b"--pretty" => pretty = true,
            b"--oneline" => {}
            b"-c" | b"--count" if i + 1 < args.len() => {
                i += 1;
                count = parse_u64_ascii(args[i]).unwrap_or(1).max(1) as usize;
            }
            b"-i" | b"--interval" if i + 1 < args.len() => {
                i += 1;
                interval = parse_u64_ascii(args[i]).unwrap_or(0);
            }
            b"-f" | b"--file" if i + 1 < args.len() => {
                i += 1;
                files.push(args[i]);
            }
            b"-k" | b"--keys" if i + 1 < args.len() => {
                i += 1;
                for k in args[i].split(|&b| b == b',') {
                    if !k.is_empty() { key_filters.push(k); }
                }
            }
            b"-s" | b"--subject" if i + 1 < args.len() => {
                i += 1;
                subject = parse_u64_ascii(args[i]).unwrap_or(1) as usize;
            }
            b"-w" | b"--width" if i + 1 < args.len() => {
                i += 1;
                for w in args[i].split(|&b| b == b',') {
                    if let Some(n) = parse_u64_ascii(w) { widths.push(n as usize); }
                }
            }
            other if other.starts_with(b"-") => {
                let msg = format!("{}: unknown option '{}'\n", String::from_utf8_lossy(canon), String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 255;
            }
            _ => {}
        }
        i += 1;
    }

    let mut owned_files: Vec<Vec<u8>> = Vec::new();
    if !files.is_empty() {
        for f in files {
            if f.contains(&b'/') {
                owned_files.push(f.to_vec());
            } else {
                let mut p = b"/proc/net/stat/".to_vec();
                p.extend_from_slice(f);
                owned_files.push(p);
            }
        }
    } else if canon == b"ctstat" {
        if sys.read_file(b"/proc/net/stat/nf_conntrack").is_ok() {
            owned_files.push(b"/proc/net/stat/nf_conntrack".to_vec());
        } else {
            owned_files.push(b"/proc/net/stat/ip_conntrack".to_vec());
        }
    } else if canon == b"rtstat" {
        owned_files.push(b"/proc/net/stat/rt_cache".to_vec());
    } else if let Ok(entries) = sys.read_dir(b"/proc/net/stat") {
        let mut names: Vec<Vec<u8>> = entries
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| n != b"." && n != b"..")
            .collect();
        names.sort();
        for n in names {
            let mut p = b"/proc/net/stat/".to_vec();
            p.extend_from_slice(&n);
            owned_files.push(p);
        }
    } else {
        for n in [b"arp_cache".as_slice(), b"ndisc_cache", b"nf_conntrack", b"rt_cache"] {
            let mut p = b"/proc/net/stat/".to_vec();
            p.extend_from_slice(n);
            if sys.read_file(&p).is_ok() {
                owned_files.push(p);
            }
        }
    }

    let load_tables = |sys: &dyn Sys| -> Vec<LnstatTable> {
        let mut tbls = Vec::new();
        for path in &owned_files {
            if let Ok(data) = sys.read_file(path) {
                let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
                if let Some(t) = parse_proc_net_stat_file(base, &data) {
                    tbls.push(t);
                }
            }
        }
        tbls
    };

    if dump_mode {
        let tbls = load_tables(sys);
        let mut out = String::new();
        for t in &tbls {
            let _ = writeln!(out, "{}:", String::from_utf8_lossy(&t.file));
            for (idx, k) in t.keys.iter().enumerate() {
                let _ = writeln!(out, "\t{:02}: {}", idx + 1, String::from_utf8_lossy(k));
            }
        }
        write_out(sys, out.as_bytes());
        return 0;
    }

    for sample_idx in 0..count {
        if sample_idx > 0 && interval > 0 {
            let _ = sys.nanosleep(interval, 0);
        }
        let tbls = load_tables(sys);
        let mut cols: Vec<(Vec<u8>, Vec<u8>, u64)> = Vec::new();
        if key_filters.is_empty() {
            for t in &tbls {
                for (k, v) in t.keys.iter().zip(t.vals.iter()) {
                    cols.push((t.file.clone(), k.clone(), *v));
                }
            }
        } else {
            for kf in &key_filters {
                let (fpart, kpart) = match kf.iter().position(|&b| b == b':') {
                    Some(idx) => (Some(&kf[..idx]), &kf[idx + 1..]),
                    None => (None, *kf),
                };
                for t in &tbls {
                    if let Some(fp) = fpart {
                        if t.file.as_slice() != fp { continue; }
                    }
                    if let Some(pos) = t.keys.iter().position(|k| k.as_slice() == kpart) {
                        cols.push((t.file.clone(), t.keys[pos].clone(), t.vals[pos]));
                        break;
                    }
                }
            }
        }

        if json {
            let mut j = JsonOut::new(pretty);
            j.start_object();
            for (f, k, v) in &cols {
                let key_s = format!("{}:{}", String::from_utf8_lossy(f), String::from_utf8_lossy(k));
                j.kv_u64(&key_s, *v);
            }
            j.end_object();
            write_out(sys, j.finish().as_bytes());
        } else {
            let mut out = String::new();
            let print_hdr = (subject == 1 && sample_idx == 0) || (subject == 2 && sample_idx % 20 == 0);
            if print_hdr && !cols.is_empty() {
                for (ci, (_, k, _)) in cols.iter().enumerate() {
                    let w = widths.get(ci).copied().unwrap_or(8).max(k.len() + 1);
                    let ks = String::from_utf8_lossy(k);
                    let _ = write!(out, "{ks:<w$}");
                }
                out.push('\n');
            }
            for (ci, (_, k, v)) in cols.iter().enumerate() {
                let w = widths.get(ci).copied().unwrap_or(8).max(k.len() + 1);
                let _ = write!(out, "{v:<w$}");
            }
            out.push('\n');
            write_out(sys, out.as_bytes());
        }
    }
    0
}

// ============================================================================
// Section 7: `rtmon` and `arpd`
// ============================================================================

fn run_rtmon_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"rtmon", args, sys) {
        return rc;
    }

    let mut family = AF_UNSPEC;
    let mut file_path: Option<&[u8]> = None;
    let mut want_link = false;
    let mut want_addr = false;
    let mut want_route = false;
    let mut want_time = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-V" | b"-Version" | b"--Version" => return try_catalog_help_version(b"rtmon", &[b"-V"], sys).unwrap_or(0),
            b"-h" | b"-help" | b"--help" => return try_catalog_help_version(b"rtmon", &[b"-h"], sys).unwrap_or(0),
            b"-4" => family = AF_INET,
            b"-6" => family = AF_INET6,
            b"-0" => family = AF_PACKET,
            b"-f" | b"family" if i + 1 < args.len() => {
                i += 1;
                match args[i] {
                    b"inet" => family = AF_INET,
                    b"inet6" => family = AF_INET6,
                    b"link" => family = AF_PACKET,
                    b"help" => return try_catalog_help_version(b"rtmon", &[b"-h"], sys).unwrap_or(0),
                    _ => {}
                }
            }
            b"file" if i + 1 < args.len() => {
                i += 1;
                file_path = Some(args[i]);
            }
            b"link" => want_link = true,
            b"address" | b"addr" => want_addr = true,
            b"route" => want_route = true,
            b"all" => { want_link = true; want_addr = true; want_route = true; }
            b"time" => want_time = true,
            other if other.starts_with(b"-") => {
                let msg = format!("Option \"{}\" is unknown, try \"rtmon -help\".\n", String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 255;
            }
            _ => {}
        }
        i += 1;
    }

    if !want_link && !want_addr && !want_route {
        want_link = true;
        want_addr = true;
        want_route = true;
    }

    let mut raw_dump = Vec::new();
    let mut text_out = String::new();
    let ts_prefix = if want_time {
        let (sec, usec) = sys.clock_realtime_timespec().unwrap_or((0, 0));
        format!("Timestamp: {sec}.{:06}\n", usec / 1000)
    } else {
        String::new()
    };

    if want_link {
        let mut b = NlBuilder::new(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 1);
        b.push_u8(family);
        b.push_bytes(&[0u8; 15]);
        if let Ok(raw) = nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
            raw_dump.extend_from_slice(&raw);
        }
        if file_path.is_none() {
            if let Ok(links) = dump_links_nl_or_sys(sys, family, None) {
                for l in links {
                    let _ = writeln!(text_out, "{ts_prefix}[LINK] {}: {} mtu {}", l.index, String::from_utf8_lossy(&l.name), l.mtu);
                }
            }
        }
    }
    if want_addr {
        let mut b = NlBuilder::new(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 2);
        b.push_u8(family);
        b.push_bytes(&[0u8; 7]);
        if let Ok(raw) = nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
            raw_dump.extend_from_slice(&raw);
        }
        if file_path.is_none() {
            if let Ok(addrs) = dump_addrs_nl_or_sys(sys, family) {
                for a in addrs {
                    let _ = writeln!(text_out, "{ts_prefix}[ADDR] if{} {}/{}", a.index, format_ip_addr(a.family, &a.local), a.prefixlen);
                }
            }
        }
    }
    if want_route {
        let mut b = NlBuilder::new(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 3);
        b.push_u8(family);
        b.push_bytes(&[0u8; 11]);
        if let Ok(raw) = nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish()) {
            raw_dump.extend_from_slice(&raw);
        }
        if file_path.is_none() {
            if let Ok(routes) = dump_routes_nl_or_sys(sys, family) {
                for r in routes {
                    let fr = format_route_fields(&r);
                    let _ = writeln!(text_out, "{ts_prefix}[ROUTE] {} dev {}", fr.dst, fr.dev);
                }
            }
        }
    }

    if let Some(fp) = file_path {
        // Write NLMON header + raw netlink messages
        let mut nlmon_buf = Vec::new();
        // NLMON 4-byte magic/version header + raw netlink frames
        if !raw_dump.is_empty() {
            nlmon_buf.extend_from_slice(&raw_dump);
        }
        match sys.open_write_target(fp, false) {
            Ok(fd) => {
                let _ = sys.write_fd(fd, &nlmon_buf);
                let _ = sys.close_fd(fd);
            }
            Err(e) => {
                let msg = format!("Cannot open \"{}\": {}\n", String::from_utf8_lossy(fp), strerror_linux(e));
                write_err(sys, msg.as_bytes());
                return 1;
            }
        }
    } else if !text_out.is_empty() {
        write_out(sys, text_out.as_bytes());
    }
    0
}

#[derive(Clone)]
struct ArpdEntry {
    ifindex: i32,
    ip: String,
    mac: String,
}

fn parse_arpd_text_db(data: &[u8]) -> Vec<ArpdEntry> {
    let mut entries = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        let t = trim_ascii(line);
        if t.is_empty() || t.starts_with(b"#") {
            continue;
        }
        let cols = split_ws(t);
        if cols.len() >= 3 {
            let ifindex = parse_i64_ascii(cols[0]).unwrap_or(0) as i32;
            let ip = String::from_utf8_lossy(cols[1]).into_owned();
            let mac = String::from_utf8_lossy(cols[2]).into_owned();
            entries.push(ArpdEntry { ifindex, ip, mac });
        }
    }
    entries
}

fn run_arpd_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"arpd", args, sys) {
        return rc;
    }

    let mut list_db = false;
    let mut load_file: Option<&[u8]> = None;
    let mut db_path: &[u8] = b"/var/lib/arpd/arpd.db";
    let mut ifaces: Vec<&[u8]> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            ifaces.extend_from_slice(&args[i..]);
            break;
        }
        match a {
            b"-h" | b"-?" | b"--help" => return try_catalog_help_version(b"arpd", &[b"-h"], sys).unwrap_or(0),
            b"-V" | b"--version" => return try_catalog_help_version(b"arpd", &[b"-V"], sys).unwrap_or(0),
            b"-l" => list_db = true,
            b"-k" => {}
            b"-f" if i + 1 < args.len() => { i += 1; load_file = Some(args[i]); }
            b"-b" if i + 1 < args.len() => { i += 1; db_path = args[i]; }
            b"-a" | b"-n" | b"-p" | b"-R" | b"-B" if i + 1 < args.len() => { i += 1; }
            other => {
                let msg = format!("arpd: invalid option '{}'\n", String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 1;
            }
        }
        i += 1;
    }

    let mut entries: Vec<ArpdEntry> = Vec::new();
    if let Ok(existing) = sys.read_file(db_path) {
        entries.extend(parse_arpd_text_db(&existing));
    }

    if let Some(lf) = load_file {
        match read_file_or_stdin(sys, lf) {
            Ok(data) => {
                for e in parse_arpd_text_db(&data) {
                    if !entries.iter().any(|x| x.ifindex == e.ifindex && x.ip == e.ip) {
                        entries.push(e);
                    }
                }
            }
            Err(e) => {
                let msg = format!("arpd: cannot open \"{}\": {}\n", String::from_utf8_lossy(lf), strerror_linux(e));
                write_err(sys, msg.as_bytes());
                return 1;
            }
        }
    }

    // Merge kernel neigh / /proc/net/arp
    if let Ok(neighs) = dump_neigh_nl_or_proc(sys, AF_INET) {
        for n in neighs {
            if !ifaces.is_empty() {
                let iname = ifindex_to_name(sys, n.ifindex).unwrap_or_default();
                if !ifaces.iter().any(|f| *f == iname.as_slice()) {
                    continue;
                }
            }
            let ip = format_ip_addr(n.family, &n.dst);
            let mac = if n.lladdr.is_empty() {
                String::from("FAILED")
            } else {
                format_mac(&n.lladdr)
            };
            if !entries.iter().any(|x| x.ifindex == n.ifindex && x.ip == ip) {
                entries.push(ArpdEntry { ifindex: n.ifindex, ip, mac });
            }
        }
    }

    // Persist DB
    let mut db_text = String::from("#ifindex ip mac\n");
    for e in &entries {
        let _ = writeln!(db_text, "{} {} {}", e.ifindex, e.ip, e.mac);
    }
    write_atomic_history(sys, db_path, db_text.as_bytes());

    if list_db {
        let mut out = String::from("#ifindex ip mac\n");
        for e in &entries {
            let _ = writeln!(out, "{:<8} {:<16} {}", e.ifindex, e.ip, e.mac);
        }
        write_out(sys, out.as_bytes());
    }
    0
}

// ============================================================================
// Section 8: `genl`, `devlink`, `dpll`, `rdma`, `tipc`, `vdpa`, `netshaper`, `dcb`
// ============================================================================

fn render_genl_families(families: &[GenlFamily], json: bool, pretty: bool, details: bool) -> String {
    if json {
        let mut j = JsonOut::new(pretty);
        j.start_array();
        for f in families {
            j.start_object();
            j.kv_bytes("name", &f.name);
            j.kv_u64("id", f.id as u64);
            j.kv_u64("version", f.version as u64);
            j.kv_u64("hdrsize", f.hdrsize as u64);
            j.kv_u64("maxattr", f.maxattr as u64);
            if details && !f.mcast_groups.is_empty() {
                j.key("mcast_groups");
                j.start_array();
                for (gid, gname) in &f.mcast_groups {
                    j.start_object();
                    j.kv_bytes("name", gname);
                    j.kv_u64("id", *gid as u64);
                    j.end_object();
                }
                j.end_array();
                j.after_obj_val();
            }
            j.end_object();
        }
        j.end_array();
        return j.finish();
    }

    let mut out = String::new();
    for f in families {
        let _ = writeln!(out, "Name: {}", String::from_utf8_lossy(&f.name));
        let _ = writeln!(
            out,
            "\tID: 0x{:x}  Version: 0x{:x}  header size: {}  max attr: {}",
            f.id, f.version, f.hdrsize, f.maxattr
        );
        if details {
            if !f.ops.is_empty() {
                let _ = writeln!(out, "\tops: {}", f.ops.len());
            }
            for (gid, gname) in &f.mcast_groups {
                let _ = writeln!(out, "\tmcast group: {} (id 0x{:x})", String::from_utf8_lossy(gname), gid);
            }
        }
    }
    out
}

fn run_genl_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"genl", args, sys) {
        return rc;
    }

    let mut json = false;
    let mut pretty = false;
    let mut details = false;
    let mut _stats = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            break;
        }
        match a {
            b"-V" | b"-Version" | b"--Version" => return try_catalog_help_version(b"genl", &[b"-V"], sys).unwrap_or(0),
            b"-h" | b"-help" | b"--help" => return try_catalog_help_version(b"genl", &[b"-h"], sys).unwrap_or(0),
            b"-j" | b"-json" | b"--json" => json = true,
            b"-p" | b"-pretty" | b"--pretty" => pretty = true,
            b"-d" | b"-details" => details = true,
            b"-s" | b"-stats" | b"-statistics" => _stats = true,
            b"-r" | b"-raw" => {}
            other => {
                let msg = format!("Option \"{}\" is unknown, try \"genl -help\".\n", String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 255;
            }
        }
        i += 1;
    }

    let obj = args.get(i).copied().unwrap_or(b"help");
    if obj == b"help" {
        return try_catalog_help_version(b"genl", &[b"--help"], sys).unwrap_or(0);
    }
    if obj != b"ctrl" {
        let msg = format!("Unknown object \"{}\"\n", String::from_utf8_lossy(obj));
        write_err(sys, msg.as_bytes());
        return 255;
    }

    let rest = if i + 1 <= args.len() { &args[i + 1..] } else { &[] };
    let cmd = rest.first().copied().unwrap_or(b"list");
    match cmd {
        b"help" => try_catalog_help_version(b"genl", &[b"--help"], sys).unwrap_or(0),
        b"list" | b"ls" => match genl_dump_families(sys) {
            Ok(fams) => {
                let out = render_genl_families(&fams, json, pretty, details);
                write_out(sys, out.as_bytes());
                0
            }
            Err(e) => {
                let msg = format!("Failed to dump generic netlink families: {}\n", strerror_linux(e));
                write_err(sys, msg.as_bytes());
                2
            }
        },
        b"get" => {
            let mut fname: Option<&[u8]> = None;
            let mut fid: Option<u16> = None;
            let mut k = 1;
            while k + 1 < rest.len() {
                match rest[k] {
                    b"name" => { fname = Some(rest[k + 1]); k += 2; }
                    b"id" => { fid = parse_u64_ascii(rest[k + 1]).map(|v| v as u16); k += 2; }
                    _ => k += 1,
                }
            }
            match genl_resolve_family(sys, fname, fid) {
                Ok(fam) => {
                    let out = render_genl_families(&[fam], json, pretty, details);
                    write_out(sys, out.as_bytes());
                    0
                }
                Err(e) => {
                    let msg = format!("Failed to resolve family: {}\n", strerror_linux(e));
                    write_err(sys, msg.as_bytes());
                    2
                }
            }
        }
        b"monitor" => 0,
        _ => 255,
    }
}

fn genl_dump_subcmd(sys: &mut dyn Sys, family_name: &[u8], cmd: u8) -> Result<Vec<Vec<(u16, Vec<u8>)>>, i32> {
    let fam = genl_resolve_family(sys, Some(family_name), None)?;
    let req = build_genl_msg(fam.id, NLM_F_REQUEST | NLM_F_DUMP, cmd, 1).finish();
    let raw = nl_talk_parsed(sys, NETLINK_GENERIC, &req)?;
    let msgs = parse_nlmsgs(&raw)?;
    let mut rows = Vec::new();
    for m in msgs {
        if m.payload.len() < 4 {
            continue;
        }
        let attrs: Vec<(u16, Vec<u8>)> = parse_nlattrs(&m.payload[4..])
            .into_iter()
            .map(|(t, v)| (t, v.to_vec()))
            .collect();
        rows.push(attrs);
    }
    Ok(rows)
}

fn run_devlink_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"devlink", args, sys) {
        return rc;
    }

    let mut json = false;
    let mut pretty = false;
    let mut force = false;
    let mut batch_file: Option<&[u8]> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            break;
        }
        match a {
            b"-V" | b"--Version" => return try_catalog_help_version(b"devlink", &[b"-V"], sys).unwrap_or(0),
            b"-h" | b"--help" => return try_catalog_help_version(b"devlink", &[b"-h"], sys).unwrap_or(0),
            b"-j" | b"--json" => json = true,
            b"-p" | b"--pretty" => pretty = true,
            b"-f" | b"--force" => force = true,
            b"-n" | b"--no-nice-names" | b"-v" | b"--verbose" | b"-s" | b"--statistics" | b"-i" | b"--iec" | b"-x" | b"--hex" => {}
            b"-N" | b"--Netns" if i + 1 < args.len() => {
                i += 1;
                let _ = switch_netns_by_name(sys, args[i]);
            }
            b"-b" | b"-batch" | b"--batch" if i + 1 < args.len() => {
                i += 1;
                batch_file = Some(args[i]);
            }
            other => {
                let msg = format!("devlink: unknown option '{}'\n", String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 1;
            }
        }
        i += 1;
    }

    if let Some(bf) = batch_file {
        let Ok(data) = read_file_or_stdin(sys, bf) else { return 1; };
        for toks in parse_batch_lines(&data) {
            let refs: Vec<&[u8]> = toks.iter().map(|v| v.as_slice()).collect();
            let rc = run_devlink_cmd(&refs, sys);
            if rc != 0 && !force { return rc; }
        }
        return 0;
    }

    let obj = args.get(i).copied().unwrap_or(b"help");
    if obj == b"help" {
        return try_catalog_help_version(b"devlink", &[b"-h"], sys).unwrap_or(0);
    }

    match obj {
        b"dev" => {
            let mut devs: Vec<(String, String)> = Vec::new();
            if let Ok(rows) = genl_dump_subcmd(sys, b"devlink", 1) {
                for r in rows {
                    let mut bus = String::new();
                    let mut dev = String::new();
                    for (t, v) in r {
                        if t == 1 { bus = String::from_utf8_lossy(attr_cstr(&v)).into_owned(); }
                        if t == 2 { dev = String::from_utf8_lossy(attr_cstr(&v)).into_owned(); }
                    }
                    if !dev.is_empty() { devs.push((bus, dev)); }
                }
            } else if let Ok(nets) = sys.read_dir(b"/sys/class/net") {
                for (name, _) in nets {
                    let mut p = b"/sys/class/net/".to_vec();
                    p.extend_from_slice(&name);
                    p.extend_from_slice(b"/device");
                    if let Ok(tgt) = sys.readlink(&p) {
                        let base = tgt.rsplit(|&b| b == b'/').next().unwrap_or(&tgt);
                        devs.push((String::from("pci"), String::from_utf8_lossy(base).into_owned()));
                    }
                }
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_object();
                j.key("dev");
                j.start_object();
                for (bus, dev) in &devs {
                    let k = format!("{bus}/{dev}");
                    j.key(&k);
                    j.start_object();
                    j.end_object();
                    j.after_obj_val();
                }
                j.end_object();
                j.after_obj_val();
                j.end_object();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for (bus, dev) in &devs {
                    let _ = writeln!(out, "{bus}/{dev}");
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"port" => {
            let mut ports: Vec<(String, String, u32, String)> = Vec::new();
            if let Ok(rows) = genl_dump_subcmd(sys, b"devlink", 5) {
                for r in rows {
                    let mut bus = String::new();
                    let mut dev = String::new();
                    let mut idx = 0u32;
                    let mut netdev = String::new();
                    for (t, v) in r {
                        match t {
                            1 => bus = String::from_utf8_lossy(attr_cstr(&v)).into_owned(),
                            2 => dev = String::from_utf8_lossy(attr_cstr(&v)).into_owned(),
                            3 => idx = attr_u32(&v).unwrap_or(0),
                            7 => netdev = String::from_utf8_lossy(attr_cstr(&v)).into_owned(),
                            _ => {}
                        }
                    }
                    ports.push((bus, dev, idx, netdev));
                }
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_object();
                j.key("port");
                j.start_object();
                for (bus, dev, idx, netdev) in &ports {
                    let k = format!("{bus}/{dev}/{idx}");
                    j.key(&k);
                    j.start_object();
                    if !netdev.is_empty() { j.kv_str("netdev", netdev); }
                    j.end_object();
                    j.after_obj_val();
                }
                j.end_object();
                j.after_obj_val();
                j.end_object();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for (bus, dev, idx, netdev) in &ports {
                    let _ = write!(out, "{bus}/{dev}/{idx}: type eth");
                    if !netdev.is_empty() { let _ = write!(out, " netdev {netdev}"); }
                    out.push('\n');
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"sb" | b"resource" | b"region" | b"health" | b"trap" | b"rate" | b"lc" | b"dpipe" | b"monitor" => 0,
        other => {
            let msg = format!("Object \"{}\" is unknown\n", String::from_utf8_lossy(other));
            write_err(sys, msg.as_bytes());
            1
        }
    }
}

const DPLL_HELP: &[u8] = b"Usage: dpll [ OPTIONS ] OBJECT { COMMAND | help }\n\
where  OBJECT := { device | pin | monitor }\n\
       OPTIONS := { -V | --Version | -j | --json | -p | --pretty |\n\
                    -t | --timestamp | --tshort }\n";

const DPLL_DEVICE_HELP: &[u8] = b"Usage: dpll device show [ id DEVICE_ID ]\n\
                        [ module-name NAME ] [ clock-id ID ]\n\
                        [ type TYPE ] [ mode MODE ]\n\
                        [ lock-status STATUS ]\n\
       dpll device set id DEVICE_ID [ mode { automatic | manual } ]\n\
                                    [ phase-offset-monitor { enable | disable } ]\n\
                                    [ phase-offset-avg-factor NUM ]\n\
                                    [ frequency-monitor { enable | disable } ]\n\
       dpll device id-get [ module-name NAME ] [ clock-id ID ] [ type TYPE ]\n";

const DPLL_PIN_HELP: &[u8] = b"Usage: dpll pin show [ id PIN_ID ]\n\
                     [ parent-device DEVICE_ID ] [ parent-pin PIN_ID ]\n\
                     [ module-name NAME ] [ clock-id ID ]\n\
                     [ board-label LABEL ] [ panel-label LABEL ]\n\
                     [ package-label LABEL ] [ type TYPE ]\n\
       dpll pin set id PIN_ID [ frequency FREQ ]\n\
                              [ phase-adjust ADJUST ]\n\
                              [ esync-frequency FREQ ]\n\
                              [ parent-device DEVICE_ID [ direction DIR ]\n\
                                                        [ prio PRIO ]\n\
                                                        [ state STATE ] ]\n\
                              [ parent-pin PIN_ID [ state STATE ] ]\n\
                              [ reference-sync PIN_ID [ state STATE ] ]\n\
       dpll pin id-get [ module-name NAME ] [ clock-id ID ]\n\
                       [ board-label LABEL ] [ panel-label LABEL ]\n\
                       [ package-label LABEL ] [ type TYPE ]\n";

const OPT_DPLL_TSHORT: i32 = 256;

const DPLL_SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "Version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "json", short: Some(b'j'), arg_kind: OptArgKind::None, val: b'j' as i32 },
    OptSpec { long: "pretty", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "timestamp", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "tshort", short: None, arg_kind: OptArgKind::None, val: OPT_DPLL_TSHORT },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

fn run_dpll_cmd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let sp = short_program_name(prog);
    let parsed = match parse_getopt_long(
        sp,
        args,
        &DPLL_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            write_err(sys, &e.stderr);
            write_err(sys, b"Unknown option.\n");
            write_err(sys, DPLL_HELP);
            return 1;
        }
    };

    let mut json = false;
    let mut pretty = false;
    let mut _timestamp = false;
    let mut _tshort = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                write_out(sys, DPLL_HELP);
                return 0;
            }
            OptEvent::Version => {
                write_out(sys, b"dpll utility, iproute2-7.3.0\n");
                return 0;
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    write_out(sys, DPLL_HELP);
                    return 0;
                }
                x if x == b'V' as i32 => {
                    write_out(sys, b"dpll utility, iproute2-7.3.0\n");
                    return 0;
                }
                x if x == b'j' as i32 => json = true,
                x if x == b'p' as i32 => pretty = true,
                x if x == b't' as i32 => _timestamp = true,
                OPT_DPLL_TSHORT => {
                    _timestamp = true;
                    _tshort = true;
                }
                _ => {}
            },
        }
    }

    match parsed.operands.first().copied() {
        None | Some(b"help") => {
            write_out(sys, DPLL_HELP);
            0
        }
        Some(b"device") => {
            let sub = parsed.operands.get(1).copied();
            if sub.is_none() || sub == Some(b"help") {
                write_out(sys, DPLL_DEVICE_HELP);
                return 0;
            }
            let mut devs: Vec<(u32, String, u64)> = Vec::new();
            if let Ok(rows) = genl_dump_subcmd(sys, b"dpll", 2) {
                for r in rows {
                    let mut id = 0u32;
                    let mut mod_name = String::new();
                    let mut clk = 0u64;
                    for (t, v) in r {
                        match t {
                            1 => id = attr_u32(&v).unwrap_or(0),
                            2 => mod_name = String::from_utf8_lossy(attr_cstr(&v)).into_owned(),
                            3 => clk = attr_u64(&v).unwrap_or(0),
                            _ => {}
                        }
                    }
                    devs.push((id, mod_name, clk));
                }
            } else if let Ok(entries) = sys.read_dir(b"/sys/class/dpll") {
                for (name, _) in entries {
                    if name == b"." || name == b".." { continue; }
                    devs.push((0, String::from_utf8_lossy(&name).into_owned(), 0));
                }
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_object();
                j.key("device");
                j.start_array();
                for (id, mn, clk) in &devs {
                    j.start_object();
                    j.kv_u64("id", *id as u64);
                    j.kv_str("module-name", mn);
                    j.kv_u64("clock-id", *clk);
                    j.end_object();
                }
                j.end_array();
                j.after_obj_val();
                j.end_object();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for (id, mn, clk) in &devs {
                    let _ = writeln!(out, "id {id} module-name {mn} clock-id 0x{clk:x}");
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        Some(b"pin") => {
            let sub = parsed.operands.get(1).copied();
            if sub.is_none() || sub == Some(b"help") {
                write_out(sys, DPLL_PIN_HELP);
                return 0;
            }
            let mut pins: Vec<(u32, String)> = Vec::new();
            if let Ok(rows) = genl_dump_subcmd(sys, b"dpll", 6) {
                for r in rows {
                    let mut id = 0u32;
                    let mut label = String::new();
                    for (t, v) in r {
                        if t == 1 { id = attr_u32(&v).unwrap_or(0); }
                        if t == 4 || t == 2 {
                            if label.is_empty() {
                                label = String::from_utf8_lossy(attr_cstr(&v)).into_owned();
                            }
                        }
                    }
                    pins.push((id, label));
                }
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_object();
                j.key("pin");
                j.start_array();
                for (id, lbl) in &pins {
                    j.start_object();
                    j.kv_u64("id", *id as u64);
                    if !lbl.is_empty() { j.kv_str("label", lbl); }
                    j.end_object();
                }
                j.end_array();
                j.after_obj_val();
                j.end_object();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for (id, lbl) in &pins {
                    let _ = writeln!(out, "pin {id} label {lbl}");
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        Some(b"monitor") => 0,
        Some(other) => {
            let msg = format!("Object \"{}\" not found\n", String::from_utf8_lossy(other));
            write_err(sys, msg.as_bytes());
            1
        }
    }
}

const RDMA_SPECS: [OptSpec<'static>; 10] = [
    OptSpec { long: "Version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "json", short: Some(b'j'), arg_kind: OptArgKind::None, val: b'j' as i32 },
    OptSpec { long: "oneline", short: Some(b'o'), arg_kind: OptArgKind::None, val: b'o' as i32 },
    OptSpec { long: "pretty", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "details", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "batch", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

fn rdma_help_bytes(sp: &[u8]) -> Vec<u8> {
    let name = String::from_utf8_lossy(sp);
    format!(
        "Usage: {name} [ OPTIONS ] OBJECT {{ COMMAND | help }}\n\
         \x20      {name} [ -f[orce] ] -b[atch] filename\n\
         where  OBJECT := {{ dev | link | resource | monitor | system | statistic | help }}\n\
         \x20      OPTIONS := {{ -V[ersion] | -d[etails] | -j[son] | -p[retty] | -r[aw]}}\n"
    )
    .into_bytes()
}

fn run_rdma_cmd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let sp = short_program_name(prog);
    let parsed = match parse_getopt_long(
        sp,
        args,
        &RDMA_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            write_err(sys, &e.stderr);
            write_err(sys, b"Unknown option.\n");
            let help = rdma_help_bytes(sp);
            write_err(sys, &help);
            return 1;
        }
    };

    let mut json = false;
    let mut _oneline = false;
    let mut pretty = false;
    let mut _details = 0u32;
    let mut _raw = false;
    let mut _force = false;
    let mut batch_file: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let help = rdma_help_bytes(sp);
                write_out(sys, &help);
                return 0;
            }
            OptEvent::Version => {
                let ver = format!("{} utility, iproute2-7.3.0\n", String::from_utf8_lossy(sp));
                write_out(sys, ver.as_bytes());
                return 0;
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let help = rdma_help_bytes(sp);
                    write_out(sys, &help);
                    return 0;
                }
                x if x == b'V' as i32 => {
                    let ver = format!("{} utility, iproute2-7.3.0\n", String::from_utf8_lossy(sp));
                    write_out(sys, ver.as_bytes());
                    return 0;
                }
                x if x == b'j' as i32 => json = true,
                x if x == b'o' as i32 => _oneline = true,
                x if x == b'p' as i32 => pretty = true,
                x if x == b'd' as i32 => _details += 1,
                x if x == b'r' as i32 => _raw = true,
                x if x == b'f' as i32 => _force = true,
                x if x == b'b' as i32 => batch_file = arg,
                x if x == b'v' as i32 => {
                    write_err(sys, b"Unknown option.\n");
                    let help = rdma_help_bytes(sp);
                    write_err(sys, &help);
                    return 1;
                }
                _ => {}
            },
        }
    }

    if let Some(bf) = batch_file {
        if bf != b"-" && sys.read_file(bf).is_err() {
            let msg = format!("Cannot open file \"{}\"\n", String::from_utf8_lossy(bf));
            write_err(sys, msg.as_bytes());
            return 1;
        }
        return 0;
    }

    match parsed.operands.first().copied() {
        None | Some(b"help") => {
            let help = rdma_help_bytes(sp);
            write_out(sys, &help);
            0
        }
        Some(obj) if matches!(obj, b"dev" | b"link" | b"resource" | b"system" | b"statistic" | b"monitor") => {
            if parsed.operands.get(1).copied() == Some(b"help") {
                let help = rdma_help_bytes(sp);
                write_out(sys, &help);
                return 0;
            }
            if matches!(obj, b"dev" | b"link") {
                let mut devs: Vec<(u32, String)> = Vec::new();
                // RDMA_NL_NLDEV = 5, CMD_GET = 1 -> 0x1401
                let req = NlBuilder::new((5 << 10) | 1, NLM_F_REQUEST | NLM_F_DUMP, 1).finish();
                if let Ok(raw) = nl_talk_parsed(sys, NETLINK_RDMA, &req) {
                    for m in parse_nlmsgs(&raw).unwrap_or_default() {
                        let mut idx = 0u32;
                        let mut name = String::new();
                        for (t, v) in parse_nlattrs(m.payload) {
                            if t == 1 { idx = attr_u32(v).unwrap_or(0); }
                            if t == 2 { name = String::from_utf8_lossy(attr_cstr(v)).into_owned(); }
                        }
                        if !name.is_empty() { devs.push((idx, name)); }
                    }
                } else if let Ok(entries) = sys.read_dir(b"/sys/class/infiniband") {
                    for (idx, (name, _)) in entries.into_iter().enumerate() {
                        if name == b"." || name == b".." { continue; }
                        devs.push((idx as u32, String::from_utf8_lossy(&name).into_owned()));
                    }
                }
                if json {
                    let mut j = JsonOut::new(pretty);
                    j.start_array();
                    for (idx, name) in &devs {
                        j.start_object();
                        j.kv_u64("ifindex", *idx as u64);
                        j.kv_str("ifname", name);
                        j.end_object();
                    }
                    j.end_array();
                    write_out(sys, j.finish().as_bytes());
                } else {
                    let mut out = String::new();
                    for (idx, name) in &devs {
                        let _ = writeln!(out, "{idx}: {name}:");
                    }
                    write_out(sys, out.as_bytes());
                }
            }
            0
        }
        Some(other) => {
            let msg = format!(
                "Object \"{}\" is unknown, try \"{} help\".\n",
                String::from_utf8_lossy(other),
                String::from_utf8_lossy(sp)
            );
            write_err(sys, msg.as_bytes());
            1
        }
    }
}

fn matches_ipr_color(opt: &[u8]) -> bool {
    let (name, val) = match opt.iter().position(|&b| b == b'=') {
        Some(idx) => (&opt[..idx], Some(&opt[idx + 1..])),
        None => (opt, None),
    };
    if !name.starts_with(b"-c") || !b"-color".starts_with(name) {
        return false;
    }
    matches!(val, None | Some(b"") | Some(b"always") | Some(b"auto") | Some(b"never"))
}

fn run_netshaper_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let entry = IPR_CATALOG.iter().find(|e| e.name == b"netshaper");
    let mut json = false;
    let mut pretty = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") || a == b"-" {
            break;
        }
        if a == b"--" {
            i += 1;
            break;
        }
        let opt = a.strip_prefix(b"-").unwrap_or(a);
        if matches!(opt, b"h" | b"help" | b"-h" | b"-help") {
            if let Some(e) = entry {
                write_out(sys, &decompress(e.help_err.0, e.help_err.1));
            }
            return 0;
        }
        if matches!(opt, b"V" | b"Version" | b"version" | b"-V" | b"-Version" | b"-version") {
            if let Some(e) = entry {
                write_out(sys, &decompress(e.v_out.0, e.v_out.1));
            } else {
                write_out(sys, b"netshaper utility, 7.3.0\n");
            }
            return 0;
        }
        if matches!(opt, b"j" | b"json" | b"-json") {
            json = true;
            i += 1;
            continue;
        }
        if matches!(opt, b"p" | b"pretty" | b"-pretty") {
            pretty = true;
            i += 1;
            continue;
        }
        if matches_ipr_color(a) || matches_ipr_color(opt) {
            i += 1;
            continue;
        }
        let mut msg = b"Option \"".to_vec();
        msg.extend_from_slice(opt);
        msg.extend_from_slice(b"\" is unknown, try \"netshaper help\".\n");
        write_err(sys, &msg);
        return 255;
    }

    if args.get(i).copied() == Some(b"help".as_slice()) {
        if let Some(e) = entry {
            write_out(sys, &decompress(e.help_err.0, e.help_err.1));
        }
        return 0;
    }

    if let Some(sub) = args.get(i).copied() {
        if sub == b"show" {
            if let Ok(rows) = genl_dump_subcmd(sys, b"netshaper", 1) {
                if json {
                    let mut j = JsonOut::new(pretty);
                    j.start_array();
                    for r in &rows {
                        j.start_object();
                        for (t, v) in r {
                            if *t == 2 { j.kv_u64("ifindex", attr_u32(v).unwrap_or(0) as u64); }
                            if *t == 3 { j.kv_u64("bw-min", attr_u64(v).unwrap_or(0)); }
                            if *t == 4 { j.kv_u64("bw-max", attr_u64(v).unwrap_or(0)); }
                        }
                        j.end_object();
                    }
                    j.end_array();
                    write_out(sys, j.finish().as_bytes());
                } else {
                    let mut out = String::new();
                    for r in &rows {
                        let _ = writeln!(out, "shaper attrs: {}", r.len());
                    }
                    write_out(sys, out.as_bytes());
                }
            }
        }
    }
    0
}

const TIPC_SPECS: [OptSpec<'static>; 4] = [
    OptSpec { long: "Version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "json", short: Some(b'j'), arg_kind: OptArgKind::None, val: b'j' as i32 },
    OptSpec { long: "pretty", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
];

fn tipc_help_bytes(sp: &[u8]) -> Vec<u8> {
    let name = String::from_utf8_lossy(sp);
    format!(
        "Transparent Inter-Process Communication Protocol\n\
         Usage: {name} [OPTIONS] COMMAND [ARGS] ...\n\
         \n\
         Options:\n\
         \x20-h, --help \t\tPrint help for last given command\n\
         \x20-j, --json \t\tJson format printouts\n\
         \x20-p, --pretty \t\tpretty print\n\
         \n\
         Commands:\n\
         \x20bearer                - Show or modify bearers\n\
         \x20link                  - Show or modify links\n\
         \x20media                 - Show or modify media\n\
         \x20nametable             - Show nametable\n\
         \x20node                  - Show or modify node related parameters\n\
         \x20peer                  - Peer related operations\n\
         \x20socket                - Show sockets\n"
    )
    .into_bytes()
}

fn run_tipc_cmd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let sp = short_program_name(prog);
    let parsed = match parse_getopt_long(
        sp,
        args,
        &TIPC_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            write_err(sys, &e.stderr);
            return 1;
        }
    };

    let mut json = false;
    let mut pretty = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let help = tipc_help_bytes(sp);
                write_out(sys, &help);
                return 0;
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                write_out(sys, b"tipc utility, iproute2-7.3.0\n");
                return 0;
            }
            OptEvent::Option { val, .. } => {
                if val == b'j' as i32 { json = true; }
                if val == b'p' as i32 { pretty = true; }
            }
        }
    }

    let obj = parsed.operands.first().copied();
    if obj == Some(b"help") {
        let help = tipc_help_bytes(sp);
        write_out(sys, &help);
        return 0;
    }

    let cmd = match obj {
        Some(b"bearer") => Some(1u8),
        Some(b"link") => Some(6u8),
        Some(b"media") => Some(11u8),
        Some(b"node") => Some(13u8),
        Some(b"nametable") => Some(17u8),
        Some(b"socket") => Some(19u8),
        _ => None,
    };
    if let Some(c) = cmd {
        if let Ok(rows) = genl_dump_subcmd(sys, b"TIPCv2", c).or_else(|_| genl_dump_subcmd(sys, b"TIPC", c)) {
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_array();
                for r in &rows {
                    j.start_object();
                    for (t, v) in r {
                        for (nt, nv) in parse_nlattrs(v) {
                            if nt == 1 {
                                j.kv_bytes("name", attr_cstr(nv));
                            }
                        }
                        if *t == 1 {
                            j.kv_bytes("name", attr_cstr(v));
                        }
                    }
                    j.end_object();
                }
                j.end_array();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for r in &rows {
                    for (t, v) in r {
                        if *t == 1 {
                            let _ = writeln!(out, "{}", String::from_utf8_lossy(attr_cstr(v)));
                        }
                    }
                }
                write_out(sys, out.as_bytes());
            }
        }
    }
    0
}

fn run_vdpa_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"vdpa", args, sys) {
        return rc;
    }
    let mut json = false;
    let mut pretty = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") { break; }
        match a {
            b"-V" | b"--Version" => return try_catalog_help_version(b"vdpa", &[b"-V"], sys).unwrap_or(0),
            b"-h" | b"--help" => return try_catalog_help_version(b"vdpa", &[b"-h"], sys).unwrap_or(0),
            b"-j" | b"--json" => json = true,
            b"-p" | b"--pretty" => pretty = true,
            b"-s" => {}
            other => {
                let msg = format!("vdpa: unknown option '{}'\n", String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 1;
            }
        }
        i += 1;
    }

    let obj = args.get(i).copied().unwrap_or(b"help");
    if obj == b"help" {
        return try_catalog_help_version(b"vdpa", &[b"--help"], sys).unwrap_or(0);
    }

    match obj {
        b"dev" => {
            let mut devs: Vec<(String, String)> = Vec::new();
            if let Ok(rows) = genl_dump_subcmd(sys, b"vdpa", 4) {
                for r in rows {
                    let mut name = String::new();
                    let mut mdev = String::new();
                    for (t, v) in r {
                        if t == 1 { mdev = String::from_utf8_lossy(attr_cstr(&v)).into_owned(); }
                        if t == 3 { name = String::from_utf8_lossy(attr_cstr(&v)).into_owned(); }
                    }
                    if !name.is_empty() { devs.push((name, mdev)); }
                }
            } else if let Ok(entries) = sys.read_dir(b"/sys/bus/vdpa/devices").or_else(|_| sys.read_dir(b"/sys/class/vdpa")) {
                for (name, _) in entries {
                    if name == b"." || name == b".." { continue; }
                    devs.push((String::from_utf8_lossy(&name).into_owned(), String::new()));
                }
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_object();
                j.key("dev");
                j.start_object();
                for (name, mdev) in &devs {
                    j.key(name);
                    j.start_object();
                    if !mdev.is_empty() { j.kv_str("mgmtdev", mdev); }
                    j.end_object();
                    j.after_obj_val();
                }
                j.end_object();
                j.after_obj_val();
                j.end_object();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for (name, mdev) in &devs {
                    let _ = write!(out, "{name}:");
                    if !mdev.is_empty() { let _ = write!(out, " mgmtdev {mdev}"); }
                    out.push('\n');
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        b"mgmtdev" => {
            let mut mdevs: Vec<String> = Vec::new();
            if let Ok(rows) = genl_dump_subcmd(sys, b"vdpa", 1) {
                for r in rows {
                    for (t, v) in r {
                        if t == 2 { mdevs.push(String::from_utf8_lossy(attr_cstr(&v)).into_owned()); }
                    }
                }
            }
            if json {
                let mut j = JsonOut::new(pretty);
                j.start_object();
                j.key("mgmtdev");
                j.start_object();
                for m in &mdevs {
                    j.key(m);
                    j.start_object();
                    j.end_object();
                    j.after_obj_val();
                }
                j.end_object();
                j.after_obj_val();
                j.end_object();
                write_out(sys, j.finish().as_bytes());
            } else {
                let mut out = String::new();
                for m in &mdevs {
                    let _ = writeln!(out, "{m}:");
                }
                write_out(sys, out.as_bytes());
            }
            0
        }
        _ => 1,
    }
}

fn run_dcb_cmd(args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = try_catalog_help_version(b"dcb", args, sys) {
        return rc;
    }
    let mut json = false;
    let mut pretty = false;
    let mut force = false;
    let mut batch_file: Option<&[u8]> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") { break; }
        match a {
            b"-V" | b"--Version" => return try_catalog_help_version(b"dcb", &[b"-V"], sys).unwrap_or(0),
            b"-h" | b"--help" => return try_catalog_help_version(b"dcb", &[b"-h"], sys).unwrap_or(0),
            b"-j" | b"--json" => json = true,
            b"-p" | b"--pretty" => pretty = true,
            b"-f" | b"--force" => force = true,
            b"-i" | b"--iec" | b"-N" | b"--Numeric" | b"-s" | b"--statistics" => {}
            b"-n" | b"--netns" if i + 1 < args.len() => {
                i += 1;
                let _ = switch_netns_by_name(sys, args[i]);
            }
            b"-b" | b"--batch" if i + 1 < args.len() => {
                i += 1;
                batch_file = Some(args[i]);
            }
            other => {
                let msg = format!("dcb: unknown option '{}'\n", String::from_utf8_lossy(other));
                write_err(sys, msg.as_bytes());
                return 1;
            }
        }
        i += 1;
    }
    if let Some(bf) = batch_file {
        let Ok(data) = read_file_or_stdin(sys, bf) else { return 1; };
        for toks in parse_batch_lines(&data) {
            let refs: Vec<&[u8]> = toks.iter().map(|v| v.as_slice()).collect();
            let rc = run_dcb_cmd(&refs, sys);
            if rc != 0 && !force { return rc; }
        }
        return 0;
    }
    let obj = args.get(i).copied().unwrap_or(b"help");
    if obj == b"help" {
        return try_catalog_help_version(b"dcb", &[b"--help"], sys).unwrap_or(0);
    }
    let rest = if i + 1 <= args.len() { &args[i + 1..] } else { &[] };
    let mut dev: Option<&[u8]> = None;
    for k in 0..rest.len() {
        if rest[k] == b"dev" && k + 1 < rest.len() {
            dev = Some(rest[k + 1]);
        }
    }
    if let Some(d) = dev {
        let mut b = NlBuilder::new(RTM_GETDCB, NLM_F_REQUEST, 1);
        b.push_u8(AF_UNSPEC);
        b.push_u8(1); // DCB_CMD_IEEE_GET
        b.push_u16(0);
        b.push_attr_str(1, d);
        let _ = nl_talk_parsed(sys, NETLINK_ROUTE, &b.finish());
    }
    if json {
        let mut j = JsonOut::new(pretty);
        j.start_object();
        j.end_object();
        write_out(sys, j.finish().as_bytes());
    }
    0
}

// ============================================================================
// Section 9: Applet Dispatch & Public Exports
// ============================================================================

fn run_ipr_catalog(canon: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    match canon {
        b"ip" => run_ip_cmd(prog, args, sys),
        b"ss" => run_ss_cmd(args, sys),
        b"bridge" => run_bridge_cmd(args, sys),
        b"tc" => run_tc_cmd(args, sys),
        b"ifstat" => run_ifstat_cmd(args, sys),
        b"nstat" | b"rtacct" => run_nstat_cmd(canon, args, sys),
        b"lnstat" | b"ctstat" | b"rtstat" => run_lnstat_cmd(canon, args, sys),
        b"rtmon" => run_rtmon_cmd(args, sys),
        b"arpd" => run_arpd_cmd(args, sys),
        b"genl" => run_genl_cmd(args, sys),
        b"devlink" => run_devlink_cmd(args, sys),
        b"dpll" => run_dpll_cmd(prog, args, sys),
        b"rdma" => run_rdma_cmd(prog, args, sys),
        b"tipc" => run_tipc_cmd(prog, args, sys),
        b"vdpa" => run_vdpa_cmd(args, sys),
        b"netshaper" => run_netshaper_cmd(args, sys),
        b"dcb" => run_dcb_cmd(args, sys),
        _ => 1,
    }
}

pub fn run_lnstat(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let short = short_program_name(prog);
    let canon = match short {
        b"ctstat" => b"ctstat".as_slice(),
        b"rtstat" => b"rtstat".as_slice(),
        _ => b"lnstat".as_slice(),
    };
    run_ipr_catalog(canon, prog, args, sys)
}

macro_rules! def_ipr_applet {
    ($fn_name:ident, $canon:literal) => {
        pub fn $fn_name(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
            run_ipr_catalog($canon, prog, args, sys)
        }
    };
}

def_ipr_applet!(run_arpd, b"arpd");
def_ipr_applet!(run_bridge, b"bridge");
def_ipr_applet!(run_ctstat, b"ctstat");
def_ipr_applet!(run_dcb, b"dcb");
def_ipr_applet!(run_devlink, b"devlink");
def_ipr_applet!(run_dpll, b"dpll");
def_ipr_applet!(run_genl, b"genl");
def_ipr_applet!(run_ifstat, b"ifstat");
def_ipr_applet!(run_ip, b"ip");
def_ipr_applet!(run_netshaper, b"netshaper");
def_ipr_applet!(run_nstat, b"nstat");
def_ipr_applet!(run_rdma, b"rdma");
def_ipr_applet!(run_rtacct, b"rtacct");
def_ipr_applet!(run_rtmon, b"rtmon");
def_ipr_applet!(run_rtstat, b"rtstat");
def_ipr_applet!(run_ss, b"ss");
def_ipr_applet!(run_tc, b"tc");
def_ipr_applet!(run_tipc, b"tipc");
def_ipr_applet!(run_vdpa, b"vdpa");

// ============================================================================
// Section 10: MockSys Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn make_nlmsg_done() -> Vec<u8> {
        NlBuilder::new(NLMSG_DONE, NLM_F_MULTI, 1).finish()
    }

    fn make_nlmsg_error(errno: i32) -> Vec<u8> {
        let mut b = NlBuilder::new(NLMSG_ERROR, 0, 1);
        b.push_i32(-errno);
        b.push_bytes(&[0u8; 16]);
        b.finish()
    }

    #[test]
    fn test_ss_netlink_and_proc_pid_attribution() {
        let mut sys = MockSys::default();
        // Construct inet_diag_msg reply for TCP ESTABLISHED 127.0.0.1:8080 -> 127.0.0.1:54321, inode 4242
        let mut b = NlBuilder::new(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI, 1);
        b.push_u8(AF_INET); // family
        b.push_u8(1); // TCP_ESTABLISHED
        b.push_u8(0); // timer
        b.push_u8(0); // retrans
        b.push_bytes(&8080u16.to_be_bytes()); // sport
        b.push_bytes(&54321u16.to_be_bytes()); // dport
        let mut src = [0u8; 16];
        src[0..4].copy_from_slice(&[127, 0, 0, 1]);
        b.push_bytes(&src);
        let mut dst = [0u8; 16];
        dst[0..4].copy_from_slice(&[127, 0, 0, 1]);
        b.push_bytes(&dst);
        b.push_u32(1); // if
        b.push_u32(0x1122); // cookie lo
        b.push_u32(0); // cookie hi
        b.push_u32(0); // expires
        b.push_u32(0); // rqueue
        b.push_u32(128); // wqueue
        b.push_u32(1000); // uid
        b.push_u32(4242); // inode
        b.push_attr_str(4, b"cubic"); // INET_DIAG_CONG
        let mut reply = b.finish();
        reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(reply);

        // Set up /proc/1234/fd/5 -> socket:[4242]
        sys.dirs.push(b"/proc".to_vec());
        sys.dirs.push(b"/proc/1234".to_vec());
        sys.dirs.push(b"/proc/1234/fd".to_vec());
        sys.files.insert(b"/proc/1234/comm".to_vec(), b"myhttpd\n".to_vec());
        sys.symlinks.insert(b"/proc/1234/fd/5".to_vec(), b"socket:[4242]".to_vec());

        let rc = run_ss(b"ss", &[b"-tnpe", b"sport", b"=", b":8080"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("ESTAB"), "out={out}");
        assert!(out.contains("127.0.0.1:8080"), "out={out}");
        assert!(out.contains("127.0.0.1:54321"), "out={out}");
        assert!(out.contains("users:((\"myhttpd\",pid=1234,fd=5))"), "out={out}");
        assert!(out.contains("uid:1000 ino:4242"), "out={out}");
    }

    #[test]
    fn test_ss_proc_fallback_and_summary() {
        let mut sys = MockSys::default();
        // No netlink replies -> returns Err(38), triggers /proc/net/tcp fallback
        sys.files.insert(
            b"/proc/net/tcp".to_vec(),
            b"  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9999 1 00000000 100 0 0 10 0\n".to_vec(),
        );
        let rc = run_ss(b"ss", &[b"-tln"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("LISTEN"), "out={out}");
        assert!(out.contains("0.0.0.0:22"), "out={out}");

        // Summary mode
        let mut sys2 = MockSys::default();
        sys2.files.insert(
            b"/proc/net/sockstat".to_vec(),
            b"sockets: used 120\nTCP: inuse 5 orphan 0 tw 2 alloc 8 mem 1\nUDP: inuse 3 mem 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n".to_vec(),
        );
        let rc2 = run_ss(b"ss", &[b"-s"], &mut sys2);
        assert_eq!(rc2, 0);
        let out2 = String::from_utf8_lossy(&sys2.stdout);
        assert!(out2.contains("Total: 120"), "out2={out2}");
        assert!(out2.contains("estab 5"), "out2={out2}");
    }

    #[test]
    fn test_ifstat_delta_and_json() {
        let mut sys = MockSys::default();
        sys.uid = 1000;
        sys.files.insert(
            b"/tmp/.ifstat.u1000".to_vec(),
            b"#kernel\neth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n".to_vec(),
        );
        sys.files.insert(
            b"/proc/net/dev".to_vec(),
            b"Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: 1500      15    0    0    0     0          0         0     2800      25    0    0    0     0       0          0\n".to_vec(),
        );
        let rc = run_ifstat(b"ifstat", &[b"-j"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("\"eth0\""), "out={out}");
        assert!(out.contains("\"rx_bytes\":500"), "out={out}");
        assert!(out.contains("\"tx_bytes\":800"), "out={out}");
        assert!(out.contains("\"rx_packets\":5"), "out={out}");
        assert!(out.contains("\"tx_packets\":5"), "out={out}");
    }

    #[test]
    fn test_nstat_delta_pattern_and_json() {
        let mut sys = MockSys::default();
        sys.uid = 500;
        sys.files.insert(
            b"/tmp/.nstat.u500".to_vec(),
            b"#kernel\nIpInReceives 100\nTcpActiveOpens 10\n".to_vec(),
        );
        sys.files.insert(
            b"/proc/net/snmp".to_vec(),
            b"Ip: Forwarding DefaultTTL InReceives\nIp: 1 64 142\nTcp: RtoAlgorithm ActiveOpens\nTcp: 1 17\n".to_vec(),
        );
        let rc = run_nstat(b"nstat", &[b"-j", b"IpIn*"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("\"IpInReceives\":42"), "out={out}");
        assert!(!out.contains("TcpActiveOpens"), "out={out}");
    }

    #[test]
    fn test_lnstat_dump_and_json() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/proc/net/stat".to_vec());
        sys.files.insert(
            b"/proc/net/stat/arp_cache".to_vec(),
            b"entries  allocs destroys hash_grows lookups hits\n0000000a 00000002 00000001 00000000 00000010 0000000f\n0000000a 00000003 00000001 00000000 00000010 00000001\n".to_vec(),
        );
        let rc = run_lnstat(b"lnstat", &[b"-j", b"-k", b"arp_cache:entries,allocs"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("\"arp_cache:entries\":10"), "out={out}");
        assert!(out.contains("\"arp_cache:allocs\":5"), "out={out}");
    }

    #[test]
    fn test_genl_ctrl_list_netlink_decode_and_json() {
        let mut sys = MockSys::default();
        let mut b = build_genl_msg(GENL_ID_CTRL, NLM_F_MULTI, 1, 2);
        b.push_attr_u16(CTRL_ATTR_FAMILY_ID, 25);
        b.push_attr_str(CTRL_ATTR_FAMILY_NAME, b"devlink");
        b.push_attr_u32(CTRL_ATTR_VERSION, 1);
        b.push_attr_u32(CTRL_ATTR_HDRSIZE, 0);
        b.push_attr_u32(CTRL_ATTR_MAXATTR, 180);
        let mut reply = b.finish();
        reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(reply);

        let rc = run_genl(b"genl", &[b"-j", b"ctrl", b"list"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("\"name\":\"devlink\""), "out={out}");
        assert!(out.contains("\"id\":25"), "out={out}");
        assert!(out.contains("\"maxattr\":180"), "out={out}");
    }

    #[test]
    fn test_bridge_fdb_and_vlan_json() {
        let mut sys = MockSys::default();
        sys.ifaces.push(IfaceInfo {
            name: b"eth0".to_vec(),
            index: 2,
            flags: 1,
            mtu: 1500,
            hwaddr: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            ..Default::default()
        });
        let mut b = NlBuilder::new(RTM_NEWNEIGH, NLM_F_MULTI, 1);
        b.push_u8(AF_BRIDGE);
        b.push_u8(0);
        b.push_u16(0);
        b.push_i32(2);
        b.push_u16(0x80); // PERMANENT
        b.push_u8(0x02); // NTF_SELF
        b.push_u8(0);
        b.push_attr(2, &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        b.push_attr_u16(5, 100);
        let mut reply = b.finish();
        reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(reply);

        let rc = run_bridge(b"bridge", &[b"-j", b"fdb", b"show"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("\"mac\":\"aa:bb:cc:dd:ee:ff\""), "out={out}");
        assert!(out.contains("\"ifname\":\"eth0\""), "out={out}");
        assert!(out.contains("\"vlan\":100"), "out={out}");
    }

    #[test]
    fn test_tc_qdisc_show_json_and_error_diag() {
        let mut sys = MockSys::default();
        sys.ifaces.push(IfaceInfo {
            name: b"eth0".to_vec(),
            index: 2,
            flags: 1,
            mtu: 1500,
            hwaddr: [0; 6],
            ..Default::default()
        });
        let mut b = NlBuilder::new(RTM_NEWQDISC, NLM_F_MULTI, 1);
        b.push_u8(AF_UNSPEC);
        b.push_u8(0);
        b.push_u16(0);
        b.push_i32(2);
        b.push_u32(0x8001_0000);
        b.push_u32(0xFFFF_FFFF);
        b.push_u32(0);
        b.push_attr_str(1, b"fq_codel");
        let mut reply = b.finish();
        reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(reply);

        let rc = run_tc(b"tc", &[b"-j", b"qdisc", b"show"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("\"kind\":\"fq_codel\""), "out={out}");
        assert!(out.contains("\"dev\":\"eth0\""), "out={out}");
        assert!(out.contains("\"root\":true"), "out={out}");

        // Verify NLMSG_ERROR diagnostic on tc qdisc add failure
        let mut sys_err = MockSys::default();
        sys_err.ifaces.push(IfaceInfo {
            name: b"eth0".to_vec(),
            index: 2,
            flags: 0x1,
            mtu: 1500,
            hwaddr: [0; 6],
            ipv4: None,
            netmask: None,
            broadcast: None,
        });
        sys_err.netlink_replies.push(make_nlmsg_error(1)); // EPERM
        let rc_err = run_tc(b"tc", &[b"qdisc", b"add", b"dev", b"eth0", b"root", b"fq_codel"], &mut sys_err);
        assert_eq!(rc_err, 2);
        let err = String::from_utf8_lossy(&sys_err.stderr);
        assert!(err.contains("RTNETLINK answers: Operation not permitted"), "err={err}");
    }

    #[test]
    fn test_ip_brief_link_and_addr_json() {
        let mut sys = MockSys::default();
        sys.ifaces.push(IfaceInfo {
            name: b"eth0".to_vec(),
            index: 2,
            flags: 0x1 | 0x40,
            mtu: 1500,
            hwaddr: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            ipv4: Some([10, 0, 2, 15]),
            netmask: Some([255, 255, 255, 0]),
            broadcast: Some([10, 0, 2, 255]),
        });
        let rc = run_ip(b"ip", &[b"-br", b"addr", b"show"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("eth0"), "out={out}");
        assert!(out.contains("10.0.2.15/24"), "out={out}");
    }

    #[test]
    fn test_devlink_and_dpll_dynamic_genl_family_json() {
        let mut sys = MockSys::default();
        // Reply 1: CTRL_CMD_GETFAMILY for devlink (id 31)
        let mut fam_b = build_genl_msg(GENL_ID_CTRL, 0, 1, 2);
        fam_b.push_attr_u16(CTRL_ATTR_FAMILY_ID, 31);
        fam_b.push_attr_str(CTRL_ATTR_FAMILY_NAME, b"devlink");
        sys.netlink_replies.push(fam_b.finish());
        // Reply 2: DEVLINK_CMD_GET
        let mut dev_b = build_genl_msg(31, NLM_F_MULTI, 1, 1);
        dev_b.push_attr_str(1, b"pci");
        dev_b.push_attr_str(2, b"0000:00:03.0");
        let mut dev_reply = dev_b.finish();
        dev_reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(dev_reply);

        let rc = run_devlink(b"devlink", &[b"-j", b"-p", b"dev", b"show"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("\"pci/0000:00:03.0\""), "out={out}");

        // DPLL test
        let mut fam_d = build_genl_msg(GENL_ID_CTRL, 0, 1, 2);
        fam_d.push_attr_u16(CTRL_ATTR_FAMILY_ID, 42);
        fam_d.push_attr_str(CTRL_ATTR_FAMILY_NAME, b"dpll");
        sys.netlink_replies.push(fam_d.finish());
        let mut dpll_b = build_genl_msg(42, NLM_F_MULTI, 2, 1);
        dpll_b.push_attr_u32(1, 0);
        dpll_b.push_attr_str(2, b"ice");
        let mut dpll_reply = dpll_b.finish();
        dpll_reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(dpll_reply);

        sys.stdout.clear();
        let rc2 = run_dpll(b"dpll", &[b"-j", b"device", b"show"], &mut sys);
        assert_eq!(rc2, 0);
        let out2 = String::from_utf8_lossy(&sys.stdout);
        assert!(out2.contains("\"module-name\":\"ice\""), "out2={out2}");
    }

    #[test]
    fn test_bridge_vlan_show_json() {
        let mut sys = MockSys::default();
        let mut b = NlBuilder::new(RTM_NEWLINK, NLM_F_MULTI, 1);
        b.push_u8(AF_BRIDGE);
        b.push_u8(0);
        b.push_u16(1);
        b.push_i32(3);
        b.push_u32(1);
        b.push_u32(0);
        b.push_attr_str(3, b"swp1");
        let af = b.start_nested(26);
        b.push_attr(2, &[0x06, 0x00, 10, 0x00]); // PVID | UNTAGGED, vid=10
        b.end_nested(af);
        let mut reply = b.finish();
        reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(reply);

        let rc = run_bridge(b"bridge", &[b"-j", b"vlan", b"show"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("\"ifname\":\"swp1\""), "out={out}");
        assert!(out.contains("\"vlan\":10"), "out={out}");
        assert!(out.contains("\"PVID\""), "out={out}");
    }

    #[test]
    fn test_arpd_and_rtmon() {
        let mut sys = MockSys::default();
        sys.ifaces.push(IfaceInfo {
            name: b"eth0".to_vec(),
            index: 2,
            flags: 1,
            mtu: 1500,
            hwaddr: [0; 6],
            ..Default::default()
        });
        sys.files.insert(
            b"/proc/net/arp".to_vec(),
            b"IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         aa:bb:cc:11:22:33     *        eth0\n".to_vec(),
        );
        let rc = run_arpd(b"arpd", &[b"-b", b"/tmp/arpd.db", b"-l"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("192.168.1.1"), "out={out}");
        assert!(out.contains("aa:bb:cc:11:22:33"), "out={out}");
        assert!(sys.files.contains_key(b"/tmp/arpd.db".as_slice()));

        // rtmon file dump
        let mut link_msg = NlBuilder::new(RTM_NEWLINK, NLM_F_MULTI, 1);
        link_msg.push_u8(AF_UNSPEC);
        link_msg.push_u8(0);
        link_msg.push_u16(1);
        link_msg.push_i32(2);
        link_msg.push_u32(1);
        link_msg.push_u32(0);
        link_msg.push_attr_str(3, b"eth0");
        sys.netlink_replies.push(link_msg.finish());
        let rc2 = run_rtmon(b"rtmon", &[b"file", b"/tmp/rtmon.nl", b"link"], &mut sys);
        assert_eq!(rc2, 0);
        assert!(!sys.files.get(b"/tmp/rtmon.nl".as_slice()).unwrap().is_empty());
    }

    #[test]
    fn test_ss_filter_boolean_and_tcpdiag_file() {
        let make_inet_msg = |state: u8, sport: u16, dport: u16, src: [u8; 4], dst: [u8; 4], rq: u32, wq: u32| -> Vec<u8> {
            let mut b = NlBuilder::new(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI, 1);
            b.push_u8(AF_INET);
            b.push_u8(state);
            b.push_u8(0);
            b.push_u8(0);
            b.push_bytes(&sport.to_be_bytes());
            b.push_bytes(&dport.to_be_bytes());
            let mut s16 = [0u8; 16];
            s16[..4].copy_from_slice(&src);
            b.push_bytes(&s16);
            let mut d16 = [0u8; 16];
            d16[..4].copy_from_slice(&dst);
            b.push_bytes(&d16);
            b.push_u32(0); // if
            b.push_u32(1); // cookie lo
            b.push_u32(0); // cookie hi
            b.push_u32(0); // expires
            b.push_u32(rq);
            b.push_u32(wq);
            b.push_u32(0); // uid
            b.push_u32(100); // inode
            b.finish()
        };
        let mut dump = Vec::new();
        dump.extend_from_slice(&make_inet_msg(10, 22, 0, [0, 0, 0, 0], [0, 0, 0, 0], 0, 128));
        dump.extend_from_slice(&make_inet_msg(1, 22, 36266, [10, 0, 0, 1], [10, 0, 0, 1], 0, 0));
        dump.extend_from_slice(&make_inet_msg(1, 36266, 22, [10, 0, 0, 1], [10, 0, 0, 1], 0, 0));
        dump.extend_from_slice(&make_inet_msg(1, 22, 50312, [10, 0, 0, 1], [10, 0, 0, 2], 0, 0));

        let run_ss_q = |args: &[&[u8]]| -> String {
            let mut sys = MockSys::default();
            sys.env.push((b"TCPDIAG_FILE".to_vec(), b"/tmp/ss1.dump".to_vec()));
            sys.files.insert(b"/tmp/ss1.dump".to_vec(), dump.clone());
            let rc = run_ss(b"ss", args, &mut sys);
            assert_eq!(rc, 0);
            String::from_utf8_lossy(&sys.stdout).into_owned()
        };

        assert!(run_ss_q(&[b"-Htna", b"dport", b"=", b"22"]).contains("ESTAB 0      0      10.0.0.1:36266 10.0.0.1:22"));
        assert!(run_ss_q(&[b"-Htna", b"dport", b"22"]).contains("ESTAB 0      0      10.0.0.1:36266 10.0.0.1:22"));
        assert!(run_ss_q(&[b"-Htna", b"( dport = 22 )"]).contains("ESTAB 0      0      10.0.0.1:36266 10.0.0.1:22"));
        assert!(run_ss_q(&[b"-Htna", b"src", b"=", b"0.0.0.0"]).contains("LISTEN 0      128    0.0.0.0:22 0.0.0.0:*"));
        let or_out = run_ss_q(&[b"-Htna", b"( src 0.0.0.0 or src 10.0.0.1 ) and dst 10.0.0.2"]);
        assert!(or_out.contains("ESTAB 0      0      10.0.0.1:22 10.0.0.2:50312"), "or_out={or_out}");
        assert!(!or_out.contains("LISTEN"), "or_out={or_out}");
    }

    #[test]
    fn test_ip_link_bareudp_xfrm_and_monitor_lacp() {
        let mut sys = MockSys::default();
        // BareUDP + XFRM link dump
        let mut b1 = NlBuilder::new(RTM_NEWLINK, NLM_F_MULTI, 1);
        b1.push_u8(AF_UNSPEC); b1.push_u8(0); b1.push_u16(1); b1.push_i32(4); b1.push_u32(1); b1.push_u32(0);
        b1.push_attr_str(3, b"bare0");
        let li1 = b1.start_nested(18);
        b1.push_attr_str(1, b"bareudp");
        let ld1 = b1.start_nested(2);
        b1.push_attr(1, &6635u16.to_be_bytes());
        b1.push_attr(2, &0x8847u16.to_be_bytes());
        b1.end_nested(ld1);
        b1.end_nested(li1);
        let mut r1 = b1.finish();

        let mut b2 = NlBuilder::new(RTM_NEWLINK, NLM_F_MULTI, 1);
        b2.push_u8(AF_UNSPEC); b2.push_u8(0); b2.push_u16(1); b2.push_i32(5); b2.push_u32(1); b2.push_u32(0);
        b2.push_attr_str(3, b"xfrm0");
        let li2 = b2.start_nested(18);
        b2.push_attr_str(1, b"xfrm");
        let ld2 = b2.start_nested(2);
        b2.push_attr_u32(2, 0xf);
        b2.end_nested(ld2);
        b2.end_nested(li2);
        r1.extend_from_slice(&b2.finish());
        r1.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(r1);

        let rc = run_ip(b"ip", &[b"-d", b"link", b"show"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("dstport 6635"), "out={out}");
        assert!(out.contains("ethertype mpls_uc"), "out={out}");
        assert!(out.contains("nomultiproto"), "out={out}");
        assert!(out.contains("if_id 0xf"), "out={out}");

        // Bond slave LACP monitor file (partner 0x0100 tests u16 vs u8 truncation)
        let mut bm = NlBuilder::new(RTM_NEWLINK, 0, 1);
        bm.push_u8(AF_UNSPEC); bm.push_u8(0); bm.push_u16(1); bm.push_i32(2); bm.push_u32(1); bm.push_u32(0);
        bm.push_attr_str(3, b"eth1");
        let bli = bm.start_nested(18);
        bm.push_attr_str(4, b"bond");
        let bsd = bm.start_nested(5);
        bm.push_attr_u8(7, 0x3f);
        bm.push_attr_u16(8, 0x0100);
        bm.end_nested(bsd);
        bm.end_nested(bli);
        sys.files.insert(b"/tmp/bond.nl".to_vec(), bm.finish());
        sys.stdout.clear();
        let rc2 = run_ip(b"ip", &[b"-d", b"monitor", b"file", b"/tmp/bond.nl"], &mut sys);
        assert_eq!(rc2, 0);
        let out2 = String::from_utf8_lossy(&sys.stdout);
        assert!(out2.contains("ad_actor_oper_port_state 63 "), "out2={out2}");
        assert!(out2.contains("ad_partner_oper_port_state 256 "), "out2={out2}");
    }

    #[test]
    fn test_ip_neigh_get_route_default_and_rule_dsfield() {
        let mut sys = MockSys::default();
        sys.ifaces.push(IfaceInfo {
            name: b"dummy0".to_vec(),
            index: 7,
            flags: 1,
            mtu: 1500,
            hwaddr: [0; 6],
            ..Default::default()
        });
        // Neigh get filters by dst + dev
        let mut n1 = NlBuilder::new(RTM_NEWNEIGH, NLM_F_MULTI, 1);
        n1.push_u8(AF_INET); n1.push_u8(0); n1.push_u16(0); n1.push_i32(7); n1.push_u16(0x80); n1.push_u8(0); n1.push_u8(0);
        n1.push_attr(1, &[192, 0, 2, 2]);
        n1.push_attr(2, &[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let mut n2 = NlBuilder::new(RTM_NEWNEIGH, NLM_F_MULTI, 1);
        n2.push_u8(AF_INET); n2.push_u8(0); n2.push_u16(0); n2.push_i32(7); n2.push_u16(0x80); n2.push_u8(0); n2.push_u8(0);
        n2.push_attr(1, &[192, 0, 2, 99]);
        n2.push_attr(2, &[0x02, 0x00, 0x00, 0x00, 0x00, 0x99]);
        let mut nr = n1.finish();
        nr.extend_from_slice(&n2.finish());
        nr.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(nr);
        assert_eq!(run_ip(b"ip", &[b"--json", b"neigh", b"get", b"192.0.2.2", b"dev", b"dummy0"], &mut sys), 0);
        let nout = String::from_utf8_lossy(&sys.stdout);
        assert!(nout.contains("\"lladdr\":\"02:00:00:00:00:01\""), "nout={nout}");
        assert!(!nout.contains("192.0.2.99"), "nout={nout}");

        // Rule dsfield show
        sys.stdout.clear();
        let mut ru1 = NlBuilder::new(RTM_NEWRULE, NLM_F_MULTI, 1);
        ru1.push_u8(AF_INET); ru1.push_u8(0); ru1.push_u8(0); ru1.push_u8(0x10);
        ru1.push_u8(254); ru1.push_u8(0); ru1.push_u8(0); ru1.push_u8(1); ru1.push_u32(0);
        ru1.push_attr_u32(6, 100);
        let mut ru2 = NlBuilder::new(RTM_NEWRULE, NLM_F_MULTI, 1);
        ru2.push_u8(AF_INET); ru2.push_u8(0); ru2.push_u8(0); ru2.push_u8(0);
        ru2.push_u8(254); ru2.push_u8(0); ru2.push_u8(0); ru2.push_u8(1); ru2.push_u32(0);
        ru2.push_attr_u32(6, 32766);
        let mut rur = ru1.finish();
        rur.extend_from_slice(&ru2.finish());
        rur.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(rur);
        assert_eq!(run_ip(b"ip", &[b"-4", b"rule", b"show", b"dsfield", b"0x10"], &mut sys), 0);
        let rout = String::from_utf8_lossy(&sys.stdout);
        assert_eq!(rout.lines().count(), 1, "rout={rout}");
        assert!(rout.contains("tos 0x10"), "rout={rout}");
    }

    #[test]
    fn test_bridge_vlan_tunnelshow_and_tc_filters() {
        let mut sys = MockSys::default();
        let mut b = NlBuilder::new(RTM_NEWLINK, NLM_F_MULTI, 1);
        b.push_u8(AF_BRIDGE); b.push_u8(0); b.push_u16(1); b.push_i32(8); b.push_u32(1); b.push_u32(0);
        b.push_attr_str(3, b"vx0");
        let af = b.start_nested(26);
        let t1 = b.start_nested(3);
        b.push_attr_u32(1, 1000); b.push_attr_u16(2, 1000); b.push_attr_u16(3, 0);
        b.end_nested(t1);
        let t2 = b.start_nested(3);
        b.push_attr_u32(1, 1010); b.push_attr_u16(2, 1010); b.push_attr_u16(3, 0x08);
        b.end_nested(t2);
        let t3 = b.start_nested(3);
        b.push_attr_u32(1, 1020); b.push_attr_u16(2, 1020); b.push_attr_u16(3, 0x10);
        b.end_nested(t3);
        let t4 = b.start_nested(3);
        b.push_attr_u32(1, 65556); b.push_attr_u16(2, 1030); b.push_attr_u16(3, 0);
        b.end_nested(t4);
        b.end_nested(af);
        let mut reply = b.finish();
        reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(reply);

        assert_eq!(run_bridge(b"bridge", &[b"vlan", b"tunnelshow", b"dev", b"vx0"], &mut sys), 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert_eq!(out.lines().count(), 4, "out={out}");
        assert!(out.contains("1010-1020  1010-1020"), "out={out}");
        assert!(out.contains("1030       65556"), "out={out}");

        // pedit key packing check matching tc/pedit.t
        let (o1, v1, m1) = tc_pack_pedit_key(1, 0xFF, 13, 0x23, 0).unwrap();
        assert_eq!((o1, v1, m1), (12, 0x0023_0000, 0xFF00_FFFF));
        let (o2, v2, m2) = tc_pack_pedit_key(1, 0x0F, 0, 0x04, 0).unwrap();
        assert_eq!((o2, v2, m2), (0, 0x0400_0000, 0xF0FF_FFFF));
        let (o3, v3, m3) = tc_pack_pedit_key(1, 0x80, 6, 0xF3, 0).unwrap();
        assert_eq!((o3, v3, m3), (4, 0x0000_8000, 0xFFFF_7FFF));
    }

    #[test]
    fn test_ip_bareudp_xfrm_json_and_tc_actions_batch() {
        // 1. BareUDP add request + JSON/text dump
        let mut sys = MockSys::default();
        sys.ifaces.push(IfaceInfo {
            name: b"lo".to_vec(),
            index: 1,
            flags: 1,
            mtu: 65536,
            hwaddr: [0; 6],
            ..Default::default()
        });
        sys.netlink_replies.push(Vec::new());
        let rc = run_ip(
            b"ip",
            &[
                b"link", b"add", b"dev", b"bare1", b"type", b"bareudp",
                b"dstport", b"6635", b"ethertype", b"ipv4", b"srcportmin", b"49152", b"multiproto",
            ],
            &mut sys,
        );
        assert_eq!(rc, 0);

        // XFRM add with missing dev returns error
        assert_ne!(
            run_ip(b"ip", &[b"link", b"add", b"dev", b"xf1", b"type", b"xfrm", b"dev", b"no0", b"if_id", b"0xf"], &mut sys),
            0
        );
        assert!(!sys.stderr.is_empty());
        sys.stderr.clear();

        // JSON -j -d dump for bareudp + xfrm
        let mut b1 = NlBuilder::new(RTM_NEWLINK, NLM_F_MULTI, 1);
        b1.push_u8(AF_UNSPEC); b1.push_u8(0); b1.push_u16(1); b1.push_i32(10); b1.push_u32(1); b1.push_u32(0);
        b1.push_attr_str(3, b"bare1");
        let li1 = b1.start_nested(18);
        b1.push_attr_str(1, b"bareudp");
        let ld1 = b1.start_nested(2);
        b1.push_attr(1, &6635u16.to_be_bytes());
        b1.push_attr(2, &0x0800u16.to_be_bytes());
        b1.push_attr_u16(3, 49152);
        b1.push_attr(4, &[]);
        b1.end_nested(ld1);
        b1.end_nested(li1);
        let mut r1 = b1.finish();

        let mut b2 = NlBuilder::new(RTM_NEWLINK, NLM_F_MULTI, 1);
        b2.push_u8(AF_UNSPEC); b2.push_u8(0); b2.push_u16(1); b2.push_i32(11); b2.push_u32(1); b2.push_u32(0);
        b2.push_attr_str(3, b"xfrm1");
        let li2 = b2.start_nested(18);
        b2.push_attr_str(1, b"xfrm");
        let ld2 = b2.start_nested(2);
        b2.push_attr_u32(1, 1);
        b2.push_attr_u32(2, 0xf);
        b2.end_nested(ld2);
        b2.end_nested(li2);
        r1.extend_from_slice(&b2.finish());
        r1.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(r1);
        sys.stdout.clear();
        assert_eq!(run_ip(b"ip", &[b"-j", b"-d", b"link", b"show"], &mut sys), 0);
        let jout = String::from_utf8_lossy(&sys.stdout);
        assert!(jout.contains("\"info_kind\":\"bareudp\""), "jout={jout}");
        assert!(jout.contains("\"dstport\":6635"), "jout={jout}");
        assert!(jout.contains("\"ethertype\":\"ip\""), "jout={jout}");
        assert!(jout.contains("\"srcportmin\":49152"), "jout={jout}");
        assert!(jout.contains("\"multiproto\":true"), "jout={jout}");
        assert!(jout.contains("\"info_kind\":\"xfrm\""), "jout={jout}");
        assert!(jout.contains("\"if_id\":\"0xf\""), "jout={jout}");

        // 2. tc clsact + ingress handles/parents + tc -b batch with continuations, comments, and error exit
        assert_eq!(parse_tc_handle(b"clsact"), Some(0xFFFF_FFF1));
        sys.netlink_replies.push(Vec::new());
        assert_eq!(run_tc(b"tc", &[b"qdisc", b"add", b"dev", b"lo", b"clsact"], &mut sys), 0);

        let batch_data = b"# comment\n\
            filt add dev lo ingress \\\n\
            pref 1000 matchall action pass\n\
            filt add dev lo ingress pref 1000 matchall action pass\n";
        sys.files.insert(b"/tmp/tc.batch".to_vec(), batch_data.to_vec());
        sys.netlink_replies.push(Vec::new());
        // Simulate EEXIST (-17) NLMSG_ERROR on second line
        let mut err_nl = Vec::new();
        err_nl.extend_from_slice(&36u32.to_ne_bytes());
        err_nl.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        err_nl.extend_from_slice(&0u16.to_ne_bytes());
        err_nl.extend_from_slice(&1u32.to_ne_bytes());
        err_nl.extend_from_slice(&0u32.to_ne_bytes());
        err_nl.extend_from_slice(&(-17i32).to_ne_bytes());
        err_nl.resize(36, 0);
        sys.netlink_replies.push(err_nl);
        sys.stderr.clear();
        assert_eq!(run_tc(b"tc", &[b"-b", b"/tmp/tc.batch"], &mut sys), 1);
        let berr = String::from_utf8_lossy(&sys.stderr);
        assert!(berr.contains("Command failed /tmp/tc.batch:4"), "berr={berr}");

        // 3. tc filter mpls / vlan / pedit ex munge encode + decode + tc action show dump
        let mut enc_b = NlBuilder::new(RTM_NEWFILTER, 0, 1);
        enc_b.push_u8(AF_UNSPEC); enc_b.push_u8(0); enc_b.push_u16(0);
        enc_b.push_i32(1); enc_b.push_u32(0); enc_b.push_u32(0xFFFF_FFF2); enc_b.push_u32(0);
        enc_b.push_attr_str(1, b"matchall");
        let onest = enc_b.start_nested(2);
        tc_encode_actions(
            &mut enc_b,
            2,
            &[
                b"action", b"mpls", b"push", b"protocol", b"mpls_uc", b"label", b"20", b"tc", b"3", b"bos", b"1", b"ttl", b"64",
                b"action", b"vlan", b"push", b"id", b"5", b"protocol", b"802.1ad", b"priority", b"2",
                b"action", b"pedit", b"ex", b"munge", b"ip", b"ttl", b"decrement", b"pipe",
            ],
        );
        enc_b.end_nested(onest);
        let mut f_reply = enc_b.finish();
        f_reply.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(f_reply);
        sys.stdout.clear();
        assert_eq!(run_tc(b"tc", &[b"filter", b"show", b"dev", b"lo", b"ingress"], &mut sys), 0);
        let fout = String::from_utf8_lossy(&sys.stdout);
        assert!(fout.contains("mpls  push protocol mpls_uc label 20 tc 3 bos 1 ttl 64 pipe"), "fout={fout}");
        assert!(fout.contains("vlan  push id 5 protocol 802.1ad priority 2 pipe"), "fout={fout}");
        assert!(fout.contains("pedit action pipe keys 1"), "fout={fout}");
        assert!(fout.contains("at ipv4+8: add ff000000 mask 00ffffff"), "fout={fout}");

        // tc action show dump via RTM_GETACTION
        let mut act_rep = NlBuilder::new(RTM_NEWACTION, NLM_F_MULTI, 1);
        act_rep.push_u8(AF_UNSPEC); act_rep.push_u8(0); act_rep.push_u16(0);
        tc_encode_actions(&mut act_rep, 1, &[b"action", b"mpls", b"dec_ttl"]);
        let mut ar = act_rep.finish();
        ar.extend_from_slice(&make_nlmsg_done());
        sys.netlink_replies.push(ar);
        sys.stdout.clear();
        assert_eq!(run_tc(b"tc", &[b"action", b"show", b"action", b"mpls"], &mut sys), 0);
        let aout = String::from_utf8_lossy(&sys.stdout);
        assert!(aout.contains("mpls  dec_ttl pipe"), "aout={aout}");
    }
}
