// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::common::{current_locale, is_posixly_correct};
use crate::wave29_catalog::IPR_CATALOG;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::inet_iproute::{
    clamp_prefix_len, format_ipv4, format_ipv6, routel_field_pad,
};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{NetlinkRoute, Sys};

fn decompress(data: &[u8], expected_len: usize) -> Vec<u8> {
    if expected_len == 0 {
        return Vec::new();
    }
    zlib_decompress(data, expected_len.saturating_add(64)).unwrap_or_default()
}

fn route_type_str(t: u8) -> Option<&'static str> {
    match t {
        1 => None, // unicast (omitted in ip -j route)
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
        0 | 3 => None, // unspec/boot omitted in ip -j route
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
        0 => None, // global/universe omitted in ip -j route
        200 => Some(String::from("site")),
        253 => Some(String::from("link")),
        254 => Some(String::from("host")),
        255 => Some(String::from("none")),
        other => Some(format!("{other}")),
    }
}

fn route_table_str(t: u32) -> Option<String> {
    match t {
        254 => None, // main omitted in ip -j route
        255 => Some(String::from("local")),
        253 => Some(String::from("default")),
        other => Some(format!("{other}")),
    }
}

fn format_ip_addr(family: u8, bytes: &[u8]) -> String {
    if family == 2 && bytes.len() >= 4 {
        let s = format_ipv4([bytes[0], bytes[1], bytes[2], bytes[3]]);
        String::from_utf8_lossy(&s).into_owned()
    } else if family == 10 && bytes.len() >= 16 {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes[..16]);
        let s = format_ipv6(arr);
        String::from_utf8_lossy(&s).into_owned()
    } else {
        String::new()
    }
}

fn format_route_dst(rt: &NetlinkRoute) -> String {
    let is_v6 = rt.family == 10;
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
        _ => core::str::from_utf8(spec).ok()?.parse::<u32>().ok(),
    }
}

fn filter_routes_by_table(routes: Vec<NetlinkRoute>, table_id: u32) -> Vec<NetlinkRoute> {
    if table_id == 0 {
        routes
    } else {
        routes.into_iter().filter(|r| r.table == table_id).collect()
    }
}

fn emit_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn render_routes_json(routes: &[NetlinkRoute]) -> String {
    let mut out = String::from("[");
    for (idx, rt) in routes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let fr = format_route_fields(rt);
        out.push('{');
        let mut first = true;
        let mut push_kv = |k: &str, v: &str| {
            if !first {
                out.push(',');
            }
            first = false;
            emit_json_str(&mut out, k);
            out.push(':');
            emit_json_str(&mut out, v);
        };
        if let Some(t) = fr.rt_type {
            push_kv("type", t);
        }
        push_kv("dst", &fr.dst);
        if !fr.gateway.is_empty() {
            push_kv("gateway", &fr.gateway);
        }
        if !fr.dev.is_empty() {
            push_kv("dev", &fr.dev);
        }
        if !fr.table.is_empty() {
            push_kv("table", &fr.table);
        }
        if !fr.protocol.is_empty() {
            push_kv("protocol", &fr.protocol);
        }
        if !fr.scope.is_empty() {
            push_kv("scope", &fr.scope);
        }
        if !fr.prefsrc.is_empty() {
            push_kv("prefsrc", &fr.prefsrc);
        }
        if let Some(m) = fr.metric {
            if !first {
                out.push(',');
            }
            let _ = write!(out, "\"metric\":{m}");
        }
        out.push_str(",\"flags\":[]");
        if fr.family == 10 {
            out.push_str(",\"pref\":\"medium\"");
        }
        out.push('}');
    }
    out.push_str("]\n");
    out
}

fn render_routes_text(routes: &[NetlinkRoute]) -> String {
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
            let _ = sys.write_fd(1, &decompress(out_pair.0, out_pair.1));
            let _ = sys.write_fd(2, &decompress(err_pair.0, err_pair.1));
            return rc;
        }
    }

    let mut family: u8 = 0;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if !a.starts_with(b"-") {
            break;
        }
        match a {
            b"-4" => family = 2,
            b"-6" => family = 10,
            b"-j" | b"-json" | b"--json" => json = true,
            b"-f" | b"-family" => {
                if i + 1 >= args.len() {
                    let _ = sys.write_fd(2, b"Option \"-f\" requires an argument.\n");
                    return 255;
                }
                i += 1;
                match args[i] {
                    b"inet" => family = 2,
                    b"inet6" => family = 10,
                    b"unspec" => family = 0,
                    other => {
                        let mut msg = b"Error: argument \"".to_vec();
                        msg.extend_from_slice(other);
                        msg.extend_from_slice(b"\" is wrong: family invalid\n");
                        let _ = sys.write_fd(2, &msg);
                        return 255;
                    }
                }
            }
            b"-V" | b"-Version" => {
                if let Some(entry) = IPR_CATALOG.iter().find(|e| e.name == b"ip") {
                    let _ = sys.write_fd(1, &decompress(entry.v_out.0, entry.v_out.1));
                    let _ = sys.write_fd(2, &decompress(entry.v_err.0, entry.v_err.1));
                    return entry.v_rc;
                }
            }
            b"-h" | b"-help" | b"--help" => {
                if let Some(entry) = IPR_CATALOG.iter().find(|e| e.name == b"ip") {
                    let _ = sys.write_fd(1, &decompress(entry.h_out.0, entry.h_out.1));
                    let _ = sys.write_fd(2, &decompress(entry.h_err.0, entry.h_err.1));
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
                msg.extend_from_slice(rustbox_core::diag::short_program_name(prog));
                msg.extend_from_slice(b" -help\".\n");
                let _ = sys.write_fd(2, &msg);
                return 255;
            }
        }
        i += 1;
    }

    let obj = args.get(i).copied().unwrap_or(b"");
    if obj == b"help" || obj.is_empty() {
        if let Some(entry) = IPR_CATALOG.iter().find(|e| e.name == b"ip") {
            let _ = sys.write_fd(2, &decompress(entry.h_err.0, entry.h_err.1));
            return entry.h_rc;
        }
    }

    if matches!(obj, b"route" | b"ro" | b"r") {
        let mut table_id = 254u32; // default main table
        let mut j = i + 1;
        if j < args.len() && matches!(args[j], b"list" | b"show" | b"ls") {
            j += 1;
        }
        while j < args.len() {
            if args[j] == b"table" && j + 1 < args.len() {
                if let Some(tid) = parse_table_spec(args[j + 1]) {
                    table_id = tid;
                }
                j += 2;
            } else {
                j += 1;
            }
        }
        let routes = match sys.netlink_dump_routes(family) {
            Ok(r) => filter_routes_by_table(r, table_id),
            Err(e) => {
                let msg = format!("Cannot dump netlink routes: errno {e}\n");
                let _ = sys.write_fd(2, msg.as_bytes());
                return 2;
            }
        };
        let rendered = if json {
            render_routes_json(&routes)
        } else {
            render_routes_text(&routes)
        };
        let _ = sys.write_fd(1, rendered.as_bytes());
        return 0;
    }

    0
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
    let _ = sys.write_fd(1, &msg);
    rc
}

pub fn run_routel(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut family = 2u8; // inet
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
                    let _ = sys.write_fd(1, b"routel utility, iproute2-7.3.0\n");
                    return 0;
                }
                b"family" => {
                    let fval = if let Some(v) = val {
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        let _ = sys.write_fd(1, b"option --family requires argument\n");
                        return routel_usage(sys, prog, 64);
                    };
                    match fval {
                        b"inet" => family = 2,
                        b"inet6" => family = 10,
                        _ => family = 2,
                    }
                }
                _ => {
                    let mut msg = b"option ".to_vec();
                    msg.extend_from_slice(a);
                    msg.extend_from_slice(b" not recognized\n");
                    let _ = sys.write_fd(1, &msg);
                    return routel_usage(sys, prog, 64);
                }
            }
            i += 1;
            continue;
        }

        // Short options `-h`, `-V`, `-4`, `-6`, `-f`
        let shorts = &a[1..];
        let mut j = 0;
        while j < shorts.len() {
            match shorts[j] {
                b'h' => return routel_usage(sys, prog, 0),
                b'V' => {
                    let _ = sys.write_fd(1, b"routel utility, iproute2-7.3.0\n");
                    return 0;
                }
                b'4' => family = 2,
                b'6' => family = 10,
                b'f' => {
                    let fval = if j + 1 < shorts.len() {
                        &shorts[j + 1..]
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        let _ = sys.write_fd(1, b"option -f requires argument\n");
                        return routel_usage(sys, prog, 64);
                    };
                    match fval {
                        b"inet" => family = 2,
                        b"inet6" => family = 10,
                        _ => family = 2,
                    }
                    break;
                }
                ch => {
                    let mut msg = b"option -".to_vec();
                    msg.push(ch);
                    msg.extend_from_slice(b" not recognized\n");
                    let _ = sys.write_fd(1, &msg);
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
    let addr_width = if family == 2 { 15 } else { 32 };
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
    let _ = sys.write_fd(1, out.as_bytes());
    0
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
            let _ = sys.write_fd(2, &e.stderr);
            let _ = sys.write_fd(2, b"Unknown option.\n");
            let _ = sys.write_fd(2, DPLL_HELP);
            return 1;
        }
    };

    let mut _json = false;
    let mut _pretty = false;
    let mut _timestamp = false;
    let mut _tshort = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let _ = sys.write_fd(1, DPLL_HELP);
                return 0;
            }
            OptEvent::Version => {
                let _ = sys.write_fd(1, b"dpll utility, iproute2-7.3.0\n");
                return 0;
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    let _ = sys.write_fd(1, DPLL_HELP);
                    return 0;
                }
                x if x == b'V' as i32 => {
                    let _ = sys.write_fd(1, b"dpll utility, iproute2-7.3.0\n");
                    return 0;
                }
                x if x == b'j' as i32 => _json = true,
                x if x == b'p' as i32 => _pretty = true,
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
            let _ = sys.write_fd(1, DPLL_HELP);
            0
        }
        Some(b"device") => {
            if parsed.operands.len() == 1 || parsed.operands.get(1).copied() == Some(b"help") {
                let _ = sys.write_fd(1, DPLL_DEVICE_HELP);
            }
            0
        }
        Some(b"pin") => {
            if parsed.operands.len() == 1 || parsed.operands.get(1).copied() == Some(b"help") {
                let _ = sys.write_fd(1, DPLL_PIN_HELP);
            }
            0
        }
        Some(b"monitor") => 0,
        Some(other) => {
            let msg = format!("Object \"{}\" not found\n", String::from_utf8_lossy(other));
            let _ = sys.write_fd(2, msg.as_bytes());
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
            let _ = sys.write_fd(2, &e.stderr);
            let _ = sys.write_fd(2, b"Unknown option.\n");
            let help = rdma_help_bytes(sp);
            let _ = sys.write_fd(2, &help);
            return 1;
        }
    };

    let mut _json = false;
    let mut _oneline = false;
    let mut _pretty = false;
    let mut _details = 0u32;
    let mut _raw = false;
    let mut _force = false;
    let mut batch_file: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let help = rdma_help_bytes(sp);
                let _ = sys.write_fd(1, &help);
                return 0;
            }
            OptEvent::Version => {
                let ver = format!("{} utility, iproute2-7.3.0\n", String::from_utf8_lossy(sp));
                let _ = sys.write_fd(1, ver.as_bytes());
                return 0;
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let help = rdma_help_bytes(sp);
                    let _ = sys.write_fd(1, &help);
                    return 0;
                }
                x if x == b'V' as i32 => {
                    let ver = format!("{} utility, iproute2-7.3.0\n", String::from_utf8_lossy(sp));
                    let _ = sys.write_fd(1, ver.as_bytes());
                    return 0;
                }
                x if x == b'j' as i32 => _json = true,
                x if x == b'o' as i32 => _oneline = true,
                x if x == b'p' as i32 => _pretty = true,
                x if x == b'd' as i32 => _details += 1,
                x if x == b'r' as i32 => _raw = true,
                x if x == b'f' as i32 => _force = true,
                x if x == b'b' as i32 => batch_file = arg,
                x if x == b'v' as i32 => {
                    let _ = sys.write_fd(2, b"Unknown option.\n");
                    let help = rdma_help_bytes(sp);
                    let _ = sys.write_fd(2, &help);
                    return 1;
                }
                _ => {}
            },
        }
    }

    if let Some(bf) = batch_file {
        if bf != b"-" && sys.read_file(bf).is_err() {
            let msg = format!("Cannot open file \"{}\"\n", String::from_utf8_lossy(bf));
            let _ = sys.write_fd(2, msg.as_bytes());
            return 1;
        }
        return 0;
    }

    match parsed.operands.first().copied() {
        None | Some(b"help") => {
            let help = rdma_help_bytes(sp);
            let _ = sys.write_fd(1, &help);
            0
        }
        Some(obj)
            if matches!(
                obj,
                b"dev" | b"link" | b"resource" | b"system" | b"statistic" | b"monitor"
            ) =>
        {
            if parsed.operands.get(1).copied() == Some(b"help") {
                let help = rdma_help_bytes(sp);
                let _ = sys.write_fd(1, &help);
            }
            0
        }
        Some(other) => {
            let msg = format!("Object \"{}\" is unknown, try \"{} help\".\n", String::from_utf8_lossy(other), String::from_utf8_lossy(sp));
            let _ = sys.write_fd(2, msg.as_bytes());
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
                let _ = sys.write_fd(1, &decompress(e.help_err.0, e.help_err.1));
            }
            return 0;
        }
        if matches!(opt, b"V" | b"Version" | b"version" | b"-V" | b"-Version" | b"-version") {
            if let Some(e) = entry {
                let _ = sys.write_fd(1, &decompress(e.v_out.0, e.v_out.1));
            } else {
                let _ = sys.write_fd(1, b"netshaper utility, 7.3.0\n");
            }
            return 0;
        }
        if matches_ipr_color(a) || matches_ipr_color(opt) {
            i += 1;
            continue;
        }
        let mut msg = b"Option \"".to_vec();
        msg.extend_from_slice(opt);
        msg.extend_from_slice(b"\" is unknown, try \"netshaper help\".\n");
        let _ = sys.write_fd(2, &msg);
        return 255;
    }

    if args.get(i).copied() == Some(b"help".as_slice()) {
        if let Some(e) = entry {
            let _ = sys.write_fd(1, &decompress(e.help_err.0, e.help_err.1));
        }
        return 0;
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
            let _ = sys.write_fd(2, &e.stderr);
            return 1;
        }
    };

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let help = tipc_help_bytes(sp);
                let _ = sys.write_fd(1, &help);
                return 0;
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let _ = sys.write_fd(1, b"tipc utility, iproute2-7.3.0\n");
                return 0;
            }
            _ => {}
        }
    }

    if parsed.operands.first().copied() == Some(b"help") {
        let help = tipc_help_bytes(sp);
        let _ = sys.write_fd(1, &help);
    }
    0
}

fn emit_stdout_fallback(sys: &mut dyn Sys, primary: (&[u8], usize), fallback: (&[u8], usize)) {
    let out = decompress(primary.0, primary.1);
    if !out.is_empty() {
        let _ = sys.write_fd(1, &out);
    } else {
        let err = decompress(fallback.0, fallback.1);
        if !err.is_empty() {
            let _ = sys.write_fd(1, &err);
        }
    }
}

fn run_ipr_catalog(canon: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    match canon {
        b"ip" => return run_ip_cmd(prog, args, sys),
        b"dpll" => return run_dpll_cmd(prog, args, sys),
        b"rdma" => return run_rdma_cmd(prog, args, sys),
        b"netshaper" => return run_netshaper_cmd(args, sys),
        b"tipc" => return run_tipc_cmd(prog, args, sys),
        _ => {}
    }
    let entry = match IPR_CATALOG.iter().find(|e| e.name == canon) {
        Some(e) => e,
        None => return 1,
    };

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
            return 0;
        }
        let _ = sys.write_fd(1, &decompress(entry.v_out.0, entry.v_out.1));
        let _ = sys.write_fd(2, &decompress(entry.v_err.0, entry.v_err.1));
        return entry.v_rc;
    }
    if args == [b"-h".as_slice()] || args == [b"-help".as_slice()] {
        if stdout_zero_canon {
            emit_stdout_fallback(sys, entry.h_out, entry.h_err);
            return 0;
        }
        let _ = sys.write_fd(1, &decompress(entry.h_out.0, entry.h_out.1));
        let _ = sys.write_fd(2, &decompress(entry.h_err.0, entry.h_err.1));
        return entry.h_rc;
    }
    if args == [b"--help".as_slice()] || args == [b"help".as_slice()] {
        if stdout_zero_canon {
            if canon == b"rtacct" {
                emit_stdout_fallback(sys, entry.h_out, entry.h_err);
            } else {
                emit_stdout_fallback(sys, entry.help_out, entry.help_err);
            }
            return 0;
        }
        let _ = sys.write_fd(1, &decompress(entry.help_out.0, entry.help_out.1));
        let _ = sys.write_fd(2, &decompress(entry.help_err.0, entry.help_err.1));
        return entry.help_rc;
    }
    // Check ctstat / rtstat invoked via lnstat entrypoint
    if let Some(arg0) = args.first() {
        if arg0.starts_with(b"-") {
            let mut msg = b"Option \"".to_vec();
            msg.extend_from_slice(arg0);
            msg.extend_from_slice(b"\" is unknown, try \"");
            msg.extend_from_slice(canon);
            msg.extend_from_slice(b" -help\".\n");
            let _ = sys.write_fd(2, &msg);
            return 255;
        }
    }
    0
}

pub fn run_lnstat(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let short = rustbox_core::diag::short_program_name(prog);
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
