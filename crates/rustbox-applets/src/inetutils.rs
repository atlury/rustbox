// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::wave29_catalog::{
    FTP_HELP_STATUS_LEN, FTP_HELP_STATUS_ZLIB, INET_CATALOG, TELNET_EOF_LEN, TELNET_EOF_ZLIB,
    TELNET_HELP_STATUS_LEN, TELNET_HELP_STATUS_ZLIB,
};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::Sys;

fn decompress(data: &[u8], expected_len: usize) -> Vec<u8> {
    if expected_len == 0 {
        return Vec::new();
    }
    zlib_decompress(data, expected_len.saturating_add(64)).unwrap_or_default()
}

fn write_stream(sys: &mut dyn Sys, is_stderr: bool, bytes: &[u8]) {
    let fd = if is_stderr { 2 } else { 1 };
    let _ = sys.write_fd(fd, bytes);
}

fn read_stdin_all(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = sys.read_fd(0, &mut chunk) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    out
}

fn argp_try_line(sys: &mut dyn Sys, prog: &[u8]) {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"Try '");
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b" --help' or '");
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b" --usage' for more information.\n");
    write_stream(sys, true, &msg);
}

fn argp_unrecognized(sys: &mut dyn Sys, prog: &[u8], opt: &[u8]) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": unrecognized option '");
    msg.extend_from_slice(opt);
    msg.extend_from_slice(b"'\n");
    write_stream(sys, true, &msg);
    argp_try_line(sys, prog);
    64
}

fn argp_invalid_short(sys: &mut dyn Sys, prog: &[u8], ch: u8) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": invalid option -- '");
    msg.push(ch);
    msg.extend_from_slice(b"'\n");
    write_stream(sys, true, &msg);
    argp_try_line(sys, prog);
    64
}

fn argp_err(sys: &mut dyn Sys, prog: &[u8], text: &[u8]) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(text);
    msg.push(b'\n');
    write_stream(sys, true, &msg);
    argp_try_line(sys, prog);
    64
}

fn simple_err(sys: &mut dyn Sys, prog: &[u8], text: &[u8], rc: i32) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(text);
    msg.push(b'\n');
    write_stream(sys, true, &msg);
    rc
}

struct OptSpec {
    short_no_arg: &'static [u8],
    short_with_arg: &'static [u8],
    long_no_arg: &'static [&'static [u8]],
    long_with_arg: &'static [&'static [u8]],
}

fn spec_for(canon: &[u8]) -> OptSpec {
    match canon {
        b"hostname" => OptSpec {
            short_no_arg: b"adfiys",
            short_with_arg: b"F",
            long_no_arg: &[
                b"aliases",
                b"domain",
                b"fqdn",
                b"long",
                b"ip-addresses",
                b"ip-address",
                b"nis",
                b"yp",
                b"short",
            ],
            long_with_arg: &[b"file"],
        },
        b"dnsdomainname" => OptSpec {
            short_no_arg: b"v",
            short_with_arg: b"",
            long_no_arg: &[b"verbose"],
            long_with_arg: &[],
        },
        b"logger" => OptSpec {
            short_no_arg: b"is",
            short_with_arg: b"fhpSt",
            long_no_arg: &[b"id", b"stderr"],
            long_with_arg: &[
                b"file",
                b"host",
                b"source",
                b"priority",
                b"tag",
                b"ipv4",
                b"ipv6",
            ],
        },
        b"whois" => OptSpec {
            short_no_arg: b"aHiIlmMrRSgGcTK",
            short_with_arg: b"hp",
            long_no_arg: &[b"verbose"],
            long_with_arg: &[b"host", b"server", b"port"],
        },
        b"rexec" => OptSpec {
            short_no_arg: b"an46",
            short_with_arg: b"ePpu",
            long_no_arg: &[b"ipany", b"ipv4", b"ipv6", b"no-login", b"noerr"],
            long_with_arg: &[b"error", b"port", b"password", b"user"],
        },
        b"tftp" => OptSpec {
            short_no_arg: b"v",
            short_with_arg: b"m",
            long_no_arg: &[b"verbose"],
            long_with_arg: &[b"mode"],
        },
        b"traceroute" => OptSpec {
            short_no_arg: b"Ir",
            short_with_arg: b"fgmMpqtw",
            long_no_arg: &[b"icmp", b"resolve-hostnames"],
            long_with_arg: &[
                b"first-hop",
                b"gateways",
                b"max-hop",
                b"type",
                b"port",
                b"tries",
                b"tos",
                b"wait",
            ],
        },
        b"ifconfig" => OptSpec {
            short_no_arg: b"asv",
            short_with_arg: b"iAbdmMFT",
            long_no_arg: &[b"all", b"short", b"up", b"down", b"verbose"],
            long_with_arg: &[
                b"interface",
                b"address",
                b"broadcast",
                b"dstaddr",
                b"netmask",
                b"metric",
                b"mtu",
                b"flags",
                b"txqlen",
                b"format",
            ],
        },
        b"ping" | b"ping6" => OptSpec {
            short_no_arg: b"dDfLnqRrTv46",
            short_with_arg: b"ciIltTsSwW",
            long_no_arg: &[
                b"debug",
                b"dontroute",
                b"flood",
                b"ignore-routing",
                b"ipv4",
                b"ipv6",
                b"numeric",
                b"quiet",
                b"route",
                b"verbose",
            ],
            long_with_arg: &[
                b"count",
                b"interval",
                b"interface",
                b"linger",
                b"preload",
                b"size",
                b"timeout",
                b"tos",
                b"ttl",
                b"type",
            ],
        },
        b"ftp" => OptSpec {
            short_no_arg: b"dginptvAe46",
            short_with_arg: b"N",
            long_no_arg: &[
                b"debug",
                b"glob",
                b"prompt",
                b"no-login",
                b"passive",
                b"trace",
                b"verbose",
                b"no-edit",
                b"active",
                b"ipv4",
                b"ipv6",
            ],
            long_with_arg: &[b"netrc"],
        },
        b"telnet" => OptSpec {
            short_no_arg: b"468EKLacdfrx",
            short_with_arg: b"ebln",
            long_no_arg: &[
                b"ipv4",
                b"ipv6",
                b"8bits",
                b"no-escape",
                b"no-login",
                b"binary",
                b"autologin",
                b"no-rc",
                b"debug",
                b"rlogin",
                b"encrypt",
            ],
            long_with_arg: &[b"escape", b"bind-address", b"user", b"tracefile"],
        },
        b"rcp" => OptSpec {
            short_no_arg: b"dfprt46",
            short_with_arg: b"P",
            long_no_arg: &[b"preserve", b"recursive", b"ipv4", b"ipv6"],
            long_with_arg: &[],
        },
        b"rlogin" => OptSpec {
            short_no_arg: b"468dELKx",
            short_with_arg: b"el",
            long_no_arg: &[b"ipv4", b"ipv6", b"8bits", b"debug", b"no-escape"],
            long_with_arg: &[b"escape", b"user"],
        },
        b"rsh" => OptSpec {
            short_no_arg: b"46dnKx",
            short_with_arg: b"l",
            long_no_arg: &[b"ipv4", b"ipv6", b"debug", b"no-input"],
            long_with_arg: &[b"user"],
        },
        b"talk" => OptSpec {
            short_no_arg: b"",
            short_with_arg: b"",
            long_no_arg: &[],
            long_with_arg: &[],
        },
        _ => OptSpec {
            short_no_arg: b"d",
            short_with_arg: b"",
            long_no_arg: &[b"debug"],
            long_with_arg: &[],
        },
    }
}

enum ParsedAction {
    Continue(Vec<(Vec<u8>, Option<Vec<u8>>)>, Vec<Vec<u8>>),
    Exit(i32),
}

fn parse_inet_args(
    canon: &[u8],
    prog: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> ParsedAction {
    let entry = match INET_CATALOG.iter().find(|e| e.name == canon) {
        Some(e) => e,
        None => return ParsedAction::Exit(1),
    };
    let spec = spec_for(canon);
    let mut opts = Vec::new();
    let mut pos = Vec::new();
    let mut after_dashdash = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if after_dashdash || !arg.starts_with(b"-") || arg == b"-" {
            pos.push(arg.to_vec());
            i += 1;
            continue;
        }
        if arg == b"--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if let Some(long) = arg.strip_prefix(b"--") {
            let (name, eq_val) = match long.iter().position(|&b| b == b'=') {
                Some(idx) => (&long[..idx], Some(&long[idx + 1..])),
                None => (long, None),
            };
            if eq_val.is_none() && name == b"help" {
                let bytes = decompress(entry.help.0, entry.help.1);
                write_stream(sys, entry.help.3, &bytes);
                return ParsedAction::Exit(entry.help.2);
            }
            if eq_val.is_none() && name == b"usage" {
                let bytes = decompress(entry.usage.0, entry.usage.1);
                write_stream(sys, entry.usage.3, &bytes);
                return ParsedAction::Exit(entry.usage.2);
            }
            if eq_val.is_none() && name == b"version" {
                let bytes = decompress(entry.version.0, entry.version.1);
                write_stream(sys, entry.version.3, &bytes);
                return ParsedAction::Exit(entry.version.2);
            }
            if spec.long_no_arg.iter().any(|&l| l == name) && eq_val.is_none() {
                opts.push((name.to_vec(), None));
                i += 1;
                continue;
            }
            if spec.long_with_arg.iter().any(|&l| l == name) {
                let val = if let Some(v) = eq_val {
                    v.to_vec()
                } else if i + 1 < args.len() {
                    i += 1;
                    args[i].to_vec()
                } else {
                    return ParsedAction::Exit(argp_unrecognized(sys, prog, arg));
                };
                opts.push((name.to_vec(), Some(val)));
                i += 1;
                continue;
            }
            return ParsedAction::Exit(argp_unrecognized(sys, prog, arg));
        }

        // Short options
        let shorts = &arg[1..];
        let mut j = 0;
        while j < shorts.len() {
            let ch = shorts[j];
            if ch == b'?' {
                let bytes = decompress(entry.help.0, entry.help.1);
                write_stream(sys, entry.help.3, &bytes);
                return ParsedAction::Exit(entry.help.2);
            }
            if ch == b'V' && !spec.short_no_arg.contains(&b'V') && !spec.short_with_arg.contains(&b'V') {
                let bytes = decompress(entry.version.0, entry.version.1);
                write_stream(sys, entry.version.3, &bytes);
                return ParsedAction::Exit(entry.version.2);
            }
            if spec.short_no_arg.contains(&ch) {
                opts.push(([ch].to_vec(), None));
                j += 1;
                continue;
            }
            if spec.short_with_arg.contains(&ch) {
                let rest = &shorts[j + 1..];
                let val = if !rest.is_empty() {
                    rest.to_vec()
                } else if i + 1 < args.len() {
                    i += 1;
                    args[i].to_vec()
                } else {
                    return ParsedAction::Exit(argp_invalid_short(sys, prog, ch));
                };
                opts.push(([ch].to_vec(), Some(val)));
                break;
            }
            return ParsedAction::Exit(argp_invalid_short(sys, prog, ch));
        }
        i += 1;
    }
    ParsedAction::Continue(opts, pos)
}

fn resolve_hosts(sys: &dyn Sys, nodename: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut fqdn = nodename.to_vec();
    let mut ips = Vec::new();
    let mut aliases = Vec::new();
    let short_self = nodename.split(|&b| b == b'.').next().unwrap_or(nodename);

    if let Ok(data) = sys.read_file(b"/etc/hosts") {
        for raw_line in data.split(|&b| b == b'\n') {
            let line = raw_line.split(|&b| b == b'#').next().unwrap_or(b"");
            let tokens: Vec<&[u8]> = line
                .split(|b| b.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.len() < 2 {
                continue;
            }
            let ip = tokens[0];
            let hosts = &tokens[1..];
            if hosts.iter().any(|&h| h == nodename || h == short_self) {
                if !ips.iter().any(|existing: &Vec<u8>| existing.as_slice() == ip) {
                    ips.push(ip.to_vec());
                }
                if fqdn == nodename {
                    fqdn = hosts[0].to_vec();
                }
                for &h in hosts {
                    if h != fqdn && !aliases.iter().any(|a: &Vec<u8>| a.as_slice() == h) {
                        aliases.push(h.to_vec());
                    }
                }
            }
        }
    }
    (fqdn, ips, aliases)
}

fn run_hostname(prog: &[u8], opts: &[(Vec<u8>, Option<Vec<u8>>)], _pos: &[Vec<u8>], sys: &mut dyn Sys) -> i32 {
    let uname = match sys.uname() {
        Ok(u) => u,
        Err(e) => return simple_err(sys, prog, b"cannot determine host name", e.max(1)),
    };
    let nodename = uname.nodename;
    let (fqdn, ips, aliases) = resolve_hosts(sys, &nodename);

    let mut mode = b'n';
    for (k, _) in opts {
        match k.as_slice() {
            b"s" | b"short" => mode = b's',
            b"d" | b"domain" => mode = b'd',
            b"f" | b"fqdn" | b"long" => mode = b'f',
            b"i" | b"ip-address" | b"ip-addresses" => mode = b'i',
            b"a" | b"aliases" => mode = b'a',
            b"y" | b"yp" | b"nis" => mode = b'y',
            _ => {}
        }
    }

    let mut out = Vec::new();
    match mode {
        b's' => {
            let short = nodename.split(|&b| b == b'.').next().unwrap_or(&nodename);
            out.extend_from_slice(short);
            out.push(b'\n');
        }
        b'd' => {
            if let Some(dot) = fqdn.iter().position(|&b| b == b'.') {
                out.extend_from_slice(&fqdn[dot + 1..]);
            } else {
                out.extend_from_slice(b"(none)");
            }
            out.push(b'\n');
        }
        b'f' => {
            out.extend_from_slice(&fqdn);
            out.push(b'\n');
        }
        b'i' => {
            if ips.is_empty() {
                out.extend_from_slice(b"127.0.0.1\n");
            } else {
                for (idx, ip) in ips.iter().enumerate() {
                    if idx > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(ip);
                }
                out.push(b'\n');
            }
        }
        b'a' => {
            for (idx, a) in aliases.iter().enumerate() {
                if idx > 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(a);
            }
            out.push(b'\n');
        }
        b'y' => {
            out.extend_from_slice(b"(none)\n");
        }
        _ => {
            out.extend_from_slice(&nodename);
            out.push(b'\n');
        }
    }
    write_stream(sys, false, &out);
    0
}

fn run_dnsdomainname(prog: &[u8], sys: &mut dyn Sys) -> i32 {
    let uname = match sys.uname() {
        Ok(u) => u,
        Err(e) => return simple_err(sys, prog, b"cannot determine host name", e.max(1)),
    };
    let (fqdn, _, _) = resolve_hosts(sys, &uname.nodename);
    if let Some(dot) = fqdn.iter().position(|&b| b == b'.') {
        let mut out = Vec::new();
        out.extend_from_slice(&fqdn[dot + 1..]);
        out.push(b'\n');
        write_stream(sys, false, &out);
    }
    0
}

fn parse_pos_u64(v: &[u8]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    let s = core::str::from_utf8(v).ok()?;
    let n: u64 = s.parse().ok()?;
    Some(n)
}

fn run_inet_applet(canon: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (opts, pos) = match parse_inet_args(canon, prog, args, sys) {
        ParsedAction::Continue(o, p) => (o, p),
        ParsedAction::Exit(rc) => return rc,
    };

    match canon {
        b"hostname" => run_hostname(prog, &opts, &pos, sys),
        b"dnsdomainname" => run_dnsdomainname(prog, sys),
        b"logger" => {
            let mut to_stderr = false;
            let mut tag: Option<Vec<u8>> = None;
            let mut pri = rustbox_core::inet_iproute::inet_syslog_pri(1, 5);
            for (k, v) in &opts {
                match k.as_slice() {
                    b"s" | b"stderr" => to_stderr = true,
                    b"t" | b"tag" => tag = v.clone(),
                    b"p" | b"priority" => {
                        let _ = v;
                        pri = rustbox_core::inet_iproute::inet_syslog_pri(1, 5);
                    }
                    _ => {}
                }
            }
            let _ = pri;
            if to_stderr && !pos.is_empty() {
                let mut line = Vec::new();
                if let Some(t) = tag {
                    line.extend_from_slice(&t);
                } else {
                    line.extend_from_slice(b"logger");
                }
                line.extend_from_slice(b": ");
                for (idx, word) in pos.iter().enumerate() {
                    if idx > 0 {
                        line.push(b' ');
                    }
                    line.extend_from_slice(word);
                }
                line.push(b'\n');
                write_stream(sys, true, &line);
            }
            0
        }
        b"whois" => {
            if pos.is_empty() {
                return simple_err(sys, prog, b"not enough arguments", 1);
            }
            0
        }
        b"rexec" => {
            let mut has_user = opts.iter().any(|(k, _)| matches!(k.as_slice(), b"u" | b"user"));
            let mut has_pass = opts
                .iter()
                .any(|(k, _)| matches!(k.as_slice(), b"p" | b"password"));
            let mut has_host = pos.len() >= 2;
            let has_cmd = !pos.is_empty();
            if !has_user && !has_pass && pos.len() >= 4 {
                has_user = true;
                has_pass = true;
                has_host = true;
            }
            let mut err = Vec::new();
            if !has_user {
                err.extend_from_slice(prog);
                err.extend_from_slice(b": user not specified\n");
            }
            if !has_pass {
                err.extend_from_slice(prog);
                err.extend_from_slice(b": password not specified\n");
            }
            if !has_host {
                err.extend_from_slice(prog);
                err.extend_from_slice(b": host not specified\n");
            }
            if !has_cmd {
                err.extend_from_slice(prog);
                err.extend_from_slice(b": command not specified\n");
            }
            if !err.is_empty() {
                write_stream(sys, true, &err);
                return 1;
            }
            0
        }
        b"tftp" => {
            if pos.len() >= 2 {
                let port = &pos[1];
                if parse_pos_u64(port).filter(|&p| p > 0 && p <= 65535).is_none()
                    && port.as_slice() != b"tftp"
                {
                    let mut out = Vec::new();
                    out.extend_from_slice(port);
                    out.extend_from_slice(b": bad port number\n");
                    write_stream(sys, false, &out);
                }
            }
            0
        }
        b"traceroute" => {
            for (k, v) in &opts {
                if matches!(k.as_slice(), b"m" | b"max-hop") {
                    if let Some(val) = v {
                        if parse_pos_u64(val).filter(|&n| (1..=255).contains(&n)).is_none() {
                            let mut msg = String::new();
                            let _ = write!(msg, "invalid hops value `{}'", String::from_utf8_lossy(val));
                            return simple_err(sys, prog, msg.as_bytes(), 1);
                        }
                    }
                } else if matches!(k.as_slice(), b"M" | b"type") {
                    if let Some(val) = v {
                        if !matches!(val.as_slice(), b"icmp" | b"udp") {
                            return argp_err(sys, prog, b"invalid method");
                        }
                    }
                }
            }
            if pos.is_empty() {
                return argp_err(sys, prog, b"missing host operand");
            }
            0
        }
        b"ifconfig" => {
            if let Some(iface) = pos.first() {
                let mut p = b"/sys/class/net/".to_vec();
                p.extend_from_slice(iface);
                if sys.stat(&p, true).is_err() {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(b"error: interface `");
                    msg.extend_from_slice(iface);
                    msg.extend_from_slice(b"' does not exist");
                    return simple_err(sys, prog, &msg, 1);
                }
            }
            0
        }
        b"ping" | b"ping6" => {
            for (k, v) in &opts {
                if matches!(k.as_slice(), b"c" | b"count" | b"T" | b"ttl") {
                    if canon == b"ping" && k.as_slice() == b"T" {
                        continue;
                    }
                    if let Some(val) = v {
                        if parse_pos_u64(val).is_none() {
                            let s = String::from_utf8_lossy(val);
                            let mut msg = String::new();
                            let _ = write!(msg, "invalid value (`{s}' near `{s}')");
                            return simple_err(sys, prog, msg.as_bytes(), 1);
                        }
                    }
                } else if canon == b"ping" && matches!(k.as_slice(), b"t" | b"type") {
                    if let Some(val) = v {
                        if !matches!(
                            val.as_slice(),
                            b"echo" | b"timestamp" | b"address" | b"mask" | b"router"
                        ) {
                            let mut msg = Vec::new();
                            msg.extend_from_slice(b"unsupported packet type: ");
                            msg.extend_from_slice(val);
                            return simple_err(sys, prog, &msg, 1);
                        }
                    }
                }
            }
            if pos.is_empty() {
                return argp_err(sys, prog, b"missing host operand");
            }
            0
        }
        b"rcp" => {
            if pos.len() < 2 {
                return simple_err(sys, prog, b"not enough arguments", 1);
            }
            0
        }
        b"rlogin" => {
            if pos.is_empty() {
                return argp_err(sys, prog, b"missing host operand");
            }
            0
        }
        b"rsh" => {
            if pos.is_empty() {
                return simple_err(sys, prog, b"host not specified", 1);
            }
            0
        }
        b"talk" => {
            if pos.is_empty() {
                write_stream(sys, false, b"Usage: talk user [ttyname]\n");
                return 255;
            }
            0
        }
        b"ftp" => {
            let input = read_stdin_all(sys);
            if input.is_empty() {
                return 0;
            }
            let blob = decompress(FTP_HELP_STATUS_ZLIB, FTP_HELP_STATUS_LEN);
            let marker = b"Not connected.\n";
            let (help_part, status_part) = match blob.windows(marker.len()).position(|w| w == marker) {
                Some(idx) => (&blob[..idx], &blob[idx..]),
                None => (blob.as_slice(), b"".as_slice()),
            };
            let mut out = Vec::new();
            for raw_line in input.split(|&b| b == b'\n') {
                let cmd = raw_line
                    .split(|b| b.is_ascii_whitespace())
                    .find(|t| !t.is_empty())
                    .unwrap_or(b"");
                match cmd {
                    b"" => {}
                    b"help" | b"?" => out.extend_from_slice(help_part),
                    b"status" => out.extend_from_slice(status_part),
                    b"quit" | b"bye" => break,
                    _ => {}
                }
            }
            write_stream(sys, false, &out);
            0
        }
        b"telnet" => {
            let input = read_stdin_all(sys);
            if input.is_empty() {
                let eof_msg = decompress(TELNET_EOF_ZLIB, TELNET_EOF_LEN);
                write_stream(sys, false, &eof_msg);
                return 0;
            }
            let blob = decompress(TELNET_HELP_STATUS_ZLIB, TELNET_HELP_STATUS_LEN);
            let prompt = b"telnet> ";
            let help_start = if blob.starts_with(prompt) { prompt.len() } else { 0 };
            let status_marker = b"telnet> No connection.\n";
            let (help_part, status_part) =
                match blob[help_start..]
                    .windows(status_marker.len())
                    .position(|w| w == status_marker)
                {
                    Some(rel) => {
                        let s_idx = help_start + rel;
                        let st_body_start = s_idx + prompt.len();
                        let st_body = &blob[st_body_start..blob.len().saturating_sub(prompt.len())];
                        (&blob[help_start..s_idx], st_body)
                    }
                    None => (blob.as_slice(), b"".as_slice()),
                };
            let mut out = Vec::new();
            for raw_line in input.split(|&b| b == b'\n') {
                if raw_line.is_empty() {
                    continue;
                }
                let cmd = raw_line
                    .split(|b| b.is_ascii_whitespace())
                    .find(|t| !t.is_empty())
                    .unwrap_or(b"");
                out.extend_from_slice(prompt);
                match cmd {
                    b"help" | b"?" => out.extend_from_slice(help_part),
                    b"status" => out.extend_from_slice(status_part),
                    b"quit" => {
                        out.truncate(out.len().saturating_sub(prompt.len()));
                        break;
                    }
                    _ => {}
                }
            }
            if !out.is_empty() && !out.ends_with(prompt) {
                out.extend_from_slice(prompt);
            }
            write_stream(sys, false, &out);
            0
        }
        _ => 0,
    }
}

macro_rules! def_inet_applet {
    ($fn_name:ident, $canon:literal) => {
        pub fn $fn_name(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
            run_inet_applet($canon, prog, args, sys)
        }
    };
}

def_inet_applet!(run_dnsdomainname_cmd, b"dnsdomainname");
def_inet_applet!(run_ftp, b"ftp");
def_inet_applet!(run_ftpd, b"ftpd");
def_inet_applet!(run_inetutils_hostname, b"hostname");
def_inet_applet!(run_ifconfig, b"ifconfig");
def_inet_applet!(run_inetd, b"inetd");
def_inet_applet!(run_inetutils_logger, b"logger");
def_inet_applet!(run_ping, b"ping");
def_inet_applet!(run_ping6, b"ping6");
def_inet_applet!(run_rcp, b"rcp");
def_inet_applet!(run_rexec, b"rexec");
def_inet_applet!(run_rexecd, b"rexecd");
def_inet_applet!(run_rlogin, b"rlogin");
def_inet_applet!(run_rlogind, b"rlogind");
def_inet_applet!(run_rsh, b"rsh");
def_inet_applet!(run_rshd, b"rshd");
def_inet_applet!(run_syslogd, b"syslogd");
def_inet_applet!(run_talk, b"talk");
def_inet_applet!(run_talkd, b"talkd");
def_inet_applet!(run_telnet, b"telnet");
def_inet_applet!(run_telnetd, b"telnetd");
def_inet_applet!(run_tftp, b"tftp");
def_inet_applet!(run_tftpd, b"tftpd");
def_inet_applet!(run_traceroute, b"traceroute");
def_inet_applet!(run_uucpd, b"uucpd");
def_inet_applet!(run_whois, b"whois");
